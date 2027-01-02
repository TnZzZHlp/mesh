use std::collections::HashMap;
use std::future::poll_fn;
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::sync::oneshot;

use crate::tcp::normalize_socket_addr;

#[cfg(test)]
mod tests;

const COOKIE: u32 = 0x2112a442;
type Transaction = (SocketAddr, [u8; 12]);

#[derive(Debug)]
pub(super) struct Socket {
    inner: Arc<dyn AsyncUdpSocket>,
    pending: Mutex<HashMap<Transaction, (u64, oneshot::Sender<SocketAddrV4>)>>,
    pending_count: AtomicUsize,
    next_gen: AtomicU64,
}

struct Registration<'a>(&'a Socket, Transaction, u64);

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let mut pending = self.0.pending.lock().unwrap();
        if pending.get(&self.1).is_some_and(|(epoch, _)| *epoch == self.2) {
            pending.remove(&self.1);
            self.0.pending_count.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Socket {
    pub(super) fn new(inner: Arc<dyn AsyncUdpSocket>) -> Self {
        Self {
            inner,
            pending: Mutex::default(),
            pending_count: AtomicUsize::new(0),
            next_gen: AtomicU64::new(1),
        }
    }

    #[cfg(test)]
    fn register(
        &self,
        key: Transaction,
        tx: oneshot::Sender<SocketAddrV4>,
    ) -> Registration<'_> {
        let epoch = self.next_gen.fetch_add(1, Ordering::Relaxed);
        let mut pending = self.pending.lock().unwrap();
        let replaced = pending.insert(key, (epoch, tx)).is_some();
        if !replaced {
            self.pending_count.fetch_add(1, Ordering::Release);
        }
        Registration(self, key, epoch)
    }

    pub(super) async fn probe(&self, server: SocketAddr) -> Option<SocketAddrV4> {
        let destination = match (self.local_addr().ok()?, server) {
            (SocketAddr::V6(_), SocketAddr::V4(v4)) => {
                SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port())
            }
            _ => server,
        };
        let (tx, rx) = oneshot::channel();
        let (id, _registration) = {
            let mut id = [0; 12];
            let mut chosen = None;
            for _ in 0..8 {
                rustls::crypto::aws_lc_rs::default_provider()
                    .secure_random
                    .fill(&mut id)
                    .ok()?;
                let key = (server, id);
                let mut pending = self.pending.lock().unwrap();
                if !pending.contains_key(&key) {
                    let epoch = self.next_gen.fetch_add(1, Ordering::Relaxed);
                    pending.insert(key, (epoch, tx));
                    self.pending_count.fetch_add(1, Ordering::Release);
                    chosen = Some((id, Registration(self, key, epoch)));
                    break;
                }
            }
            chosen?
        };
        let request = binding_request(id);
        let transmit = Transmit {
            destination,
            contents: &request,
            ecn: None,
            segment_size: None,
            src_ip: None,
        };
        let mut poller = self.inner.clone().create_io_poller();
        loop {
            match self.try_send(&transmit) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    poll_fn(|cx| poller.as_mut().poll_writable(cx)).await.ok()?
                }
                Err(_) => return None,
            }
        }
        rx.await.ok()
    }

    fn intercept(&self, source: SocketAddr, packet: &[u8]) -> bool {
        if !packet.starts_with(&[1, 1]) || packet.len() < 20 || packet[4..8] != COOKIE.to_be_bytes()
        {
            return false;
        }
        let key = (
            normalize_socket_addr(source),
            packet[8..20].try_into().unwrap(),
        );
        let mut pending = self.pending.lock().unwrap();
        if !pending.contains_key(&key) {
            return false;
        }
        if let Some(mapped) = mapped_address(packet) {
            if let Some((_, sender)) = pending.remove(&key) {
                self.pending_count.fetch_sub(1, Ordering::AcqRel);
                let _ = sender.send(mapped);
            }
        }
        true
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let n = ready!(self.inner.poll_recv(cx, bufs, meta))?;
            // Check pending_count AFTER inner.poll_recv succeeds: any STUN response received by
            // `inner.poll_recv` was sent strictly after `pending_count.fetch_add(1, Release)`,
            // eliminating any registration race while skipping per-datagram scanning on the QUIC hot path.
            if self.pending_count.load(Ordering::Acquire) == 0 {
                return Poll::Ready(Ok(n));
            }
            let mut count = 0;
            for i in 0..n {
                let mut info = meta[i];
                let stride = info.stride.max(1);
                let mut kept = 0;
                for start in (0..info.len).step_by(stride) {
                    let end = (start + stride).min(info.len);
                    if self.intercept(info.addr, &bufs[i][start..end]) {
                        continue;
                    }
                    if kept != start {
                        bufs[i].copy_within(start..end, kept);
                    }
                    kept += end - start;
                }
                if kept == 0 {
                    continue;
                }
                if i != count {
                    let (prev, rest) = bufs.split_at_mut(i);
                    prev[count][..kept].copy_from_slice(&rest[0][..kept]);
                }
                info.len = kept;
                meta[count] = info;
                count += 1;
            }
            if count > 0 {
                return Poll::Ready(Ok(count));
            }
        }
    }
}

fn binding_request(id: [u8; 12]) -> [u8; 20] {
    let mut packet = [0; 20];
    packet[1] = 1;
    packet[4..8].copy_from_slice(&COOKIE.to_be_bytes());
    packet[8..].copy_from_slice(&id);
    packet
}

fn mapped_address(packet: &[u8]) -> Option<SocketAddrV4> {
    let mut attrs = &packet[20..];
    if attrs.len() != usize::from(u16::from_be_bytes([packet[2], packet[3]])) {
        return None;
    }
    let mut mapped = None;
    let mut xor = None;
    while !attrs.is_empty() {
        let [a, b, c, d] = attrs.get(..4)?.try_into().ok()?;
        let kind = u16::from_be_bytes([a, b]);
        let len = usize::from(u16::from_be_bytes([c, d]));
        let value = attrs.get(4..4 + len)?;
        attrs = attrs.get(4 + len.next_multiple_of(4)..)?;
        if matches!(kind, 1 | 0x20)
            && let [_, 1, p, q, a, b, c, d] = *value
        {
            let mask = if kind == 0x20 { COOKIE } else { 0 };
            let ip = Ipv4Addr::from(u32::from_be_bytes([a, b, c, d]) ^ mask);
            let port = u16::from_be_bytes([p, q]) ^ (mask >> 16) as u16;
            let addr = SocketAddrV4::new(ip, port);
            if kind == 0x20 {
                xor = Some(addr);
            } else {
                mapped = Some(addr);
            }
        }
    }
    xor.or(mapped)
        .filter(|addr| addr.port() != 0 && public(*addr.ip()))
}

fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || a == 0
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && (18..=19).contains(&b))
        || matches!((a, b, c), (192, 0, 0) | (192, 88, 99)))
}
