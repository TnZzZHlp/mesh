use std::collections::BTreeSet;
use std::io;
use std::net::Ipv4Addr;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::process::Command;
use std::sync::Mutex;
use tokio::sync::{Mutex as AsyncMutex, MutexGuard};
#[cfg(target_os = "linux")]
use tun_rs::{GROTable, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

use ipnet::Ipv4Net;
use mesh_protocol::DEFAULT_INNER_MTU;
use tracing::warn;
use tun_rs::AsyncDevice;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tun_rs::DeviceBuilder;

use crate::error::TunError;
use crate::routes::{OwnedRouteTracker, check_local_route_conflict};

#[cfg(target_os = "linux")]
mod gro;
#[cfg(target_os = "linux")]
mod split;

#[derive(Debug, Clone)]
pub struct TunConfig {
    pub name: String,
    pub virtual_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub mtu: u16,
    pub skip_conflict_check: bool,
}

impl TunConfig {
    pub fn new(name: impl Into<String>, virtual_ip: Ipv4Addr, prefix_len: u8) -> Self {
        Self {
            name: name.into(),
            virtual_ip,
            prefix_len,
            mtu: DEFAULT_INNER_MTU,
            skip_conflict_check: false,
        }
    }

    pub fn network_cidr(&self) -> Result<Ipv4Net, TunError> {
        Ipv4Net::new(self.virtual_ip, self.prefix_len)
            .map(|n| n.trunc())
            .map_err(|e| TunError::Device(format!("invalid cidr: {e}")))
    }
}

pub struct RecvBatch {
    #[cfg(target_os = "linux")]
    original: Vec<u8>,
    #[cfg(target_os = "linux")]
    deferred: Option<usize>,
    buffers: Vec<Vec<u8>>,
    sizes: Vec<usize>,
    pending: std::ops::Range<usize>,
}

impl RecvBatch {
    fn new(mtu: u16, offload: bool) -> Self {
        #[cfg(target_os = "linux")]
        let count = if offload { IDEAL_BATCH_SIZE + 63 } else { 64 };
        #[cfg(not(target_os = "linux"))]
        let count = {
            let _ = offload;
            64
        };
        Self {
            #[cfg(target_os = "linux")]
            deferred: None,
            #[cfg(target_os = "linux")]
            original: if offload {
                vec![0; mesh_protocol::gso::BUFFER_LEN]
            } else {
                Vec::new()
            },
            buffers: vec![vec![0; usize::from(mtu).max(4096)]; count],
            sizes: vec![0; count],
            pending: 0..0,
        }
    }

    pub fn packets(&mut self) -> impl ExactSizeIterator<Item = &[u8]> {
        let range = std::mem::take(&mut self.pending);
        range.map(|i| &self.buffers[i][..self.sizes[i]])
    }

    #[cfg(target_os = "linux")]
    fn take_one(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let i = self.pending.start;
        let n = self.sizes[i];
        if n > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "short TUN buffer",
            ));
        }
        buf[..n].copy_from_slice(&self.buffers[i][..n]);
        self.pending.start += 1;
        Ok(n)
    }
}

#[cfg(target_os = "linux")]
struct GroWriter {
    table: GROTable,
    buffers: Vec<Vec<u8>>,
}

#[cfg(target_os = "linux")]
fn framed<'a>(
    pkt: &[u8],
    stack: &'a mut [u8; VIRTIO_NET_HDR_LEN + 2048],
) -> std::borrow::Cow<'a, [u8]> {
    let len = VIRTIO_NET_HDR_LEN + pkt.len();
    if len <= stack.len() {
        stack[VIRTIO_NET_HDR_LEN..len].copy_from_slice(pkt);
        std::borrow::Cow::Borrowed(&stack[..len])
    } else {
        let mut buf = Vec::with_capacity(len);
        buf.resize(VIRTIO_NET_HDR_LEN, 0);
        buf.extend_from_slice(pkt);
        std::borrow::Cow::Owned(buf)
    }
}

pub struct MeshTun {
    #[cfg(target_os = "linux")]
    exit_policy: Mutex<Option<Vec<Ipv4Net>>>,
    #[cfg(target_os = "windows")]
    exit_policy: Mutex<crate::windows_exit::WindowsExitState>,
    #[cfg(target_os = "windows")]
    if_index: u32,
    #[cfg(target_os = "windows")]
    if_luid: u64,
    dev: AsyncDevice,
    offload_enabled: bool,
    reader: AsyncMutex<RecvBatch>,
    #[cfg(target_os = "linux")]
    writer: AsyncMutex<Option<GroWriter>>,
    name: String,
    local_ip: Ipv4Addr,
    mtu: u16,
    owned_routes: Option<Mutex<OwnedRouteTracker>>,
    prefix_len: u8,
}

impl MeshTun {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn open(_: &TunConfig) -> Result<Self, TunError> {
        Err(TunError::Device("platform-provided TUN fd required".into()))
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn open(cfg: &TunConfig) -> Result<Self, TunError> {
        let overlay_cidr = cfg.network_cidr()?;
        if !cfg.skip_conflict_check {
            check_local_route_conflict(overlay_cidr, Some(&cfg.name))?;
        }

        let builder = || {
            let builder =
                DeviceBuilder::new()
                    .name(&cfg.name)
                    .ipv4(cfg.virtual_ip, cfg.prefix_len, None);
            // On Windows, mtu() also sets IPv6 MTU, which cannot be below 1280.
            #[cfg(target_os = "windows")]
            let builder = builder.mtu_v4(cfg.mtu);
            #[cfg(not(target_os = "windows"))]
            let builder = builder.mtu(cfg.mtu);
            builder
        };
        #[cfg(target_os = "linux")]
        let result = match builder().offload(true).build_async() {
            Ok(dev) if dev.tcp_gso() => {
                tracing::info!(udp_gso = dev.udp_gso(), "enabled TUN offload");
                Ok((dev, true))
            }
            attempt => {
                drop(attempt);
                warn!("TUN offload unavailable, retrying without virtio header");
                builder().build_async().map(|dev| (dev, false))
            }
        };
        #[cfg(not(target_os = "linux"))]
        let result = builder().build_async().map(|dev| (dev, false));
        let (dev, offload_enabled) = result
            .map_err(|e| TunError::Device(format!("failed to create TUN '{}': {e}", cfg.name)))?;

        let actual_name = dev.name().unwrap_or_else(|_| cfg.name.clone());
        #[cfg(target_os = "windows")]
        let (if_index, if_luid) = {
            let idx = dev
                .if_index()
                .map_err(|e| TunError::Device(format!("failed to query TUN if_index: {e}")))?;
            let luid = crate::windows_exit::if_index_to_luid(idx)?;
            crate::windows_exit::cleanup_stale_tun_exit_routes(idx, luid);
            (idx, luid)
        };
        #[cfg(target_os = "linux")]
        {
            let _ = Command::new("ip")
                .args(["link", "set", "dev", &actual_name, "txqueuelen", "2000"])
                .status();
        }
        tracing::info!(
            iface = %actual_name,
            ip = %cfg.virtual_ip,
            prefix = cfg.prefix_len,
            mtu = cfg.mtu,
            "opened L3 TUN interface"
        );

        Ok(Self {
            dev,
            offload_enabled,
            reader: AsyncMutex::new(RecvBatch::new(cfg.mtu, offload_enabled)),
            #[cfg(target_os = "linux")]
            writer: AsyncMutex::new(None),
            name: actual_name,
            local_ip: cfg.virtual_ip,
            mtu: cfg.mtu,
            owned_routes: Some(Mutex::new(OwnedRouteTracker::default())),
            #[cfg(target_os = "linux")]
            exit_policy: Mutex::new(None),
            #[cfg(target_os = "windows")]
            exit_policy: Mutex::new(crate::windows_exit::WindowsExitState::default()),
            #[cfg(target_os = "windows")]
            if_index,
            #[cfg(target_os = "windows")]
            if_luid,
            prefix_len: cfg.prefix_len,
        })
    }

    #[cfg(unix)]
    pub unsafe fn from_raw_fd(
        fd: std::os::fd::RawFd,
        virtual_ip: Ipv4Addr,
        prefix_len: u8,
        mtu: u16,
    ) -> Result<Self, TunError> {
        use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
        if fd < 0 {
            return Err(TunError::Device("invalid TUN fd".into()));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        TunConfig::new("external", virtual_ip, prefix_len).network_cidr()?;
        Ok(Self {
            dev: unsafe { AsyncDevice::from_fd(fd.into_raw_fd())? },
            offload_enabled: false,
            reader: AsyncMutex::new(RecvBatch::new(mtu, false)),
            #[cfg(target_os = "linux")]
            writer: AsyncMutex::new(None),
            name: "external".into(),
            local_ip: virtual_ip,
            prefix_len,
            mtu,
            owned_routes: None,
            #[cfg(target_os = "linux")]
            exit_policy: Mutex::new(None),
        })
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn local_ip(&self) -> Ipv4Addr {
        self.local_ip
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    pub fn offload_enabled(&self) -> bool {
        self.offload_enabled
    }

    pub async fn recv_batch(&self) -> io::Result<MutexGuard<'_, RecvBatch>> {
        self.recv_with_gso(|_, _| false).await
    }

    pub async fn recv_with_gso(
        &self,
        mut accept: impl FnMut(&mut Vec<u8>, usize) -> bool,
    ) -> io::Result<MutexGuard<'_, RecvBatch>> {
        #[cfg(not(target_os = "linux"))]
        let _ = &mut accept;
        let mut reader = self.reader.lock().await;
        let batch = &mut *reader;
        while batch.pending.is_empty() {
            #[cfg(target_os = "linux")]
            if self.offload_enabled {
                use mesh_protocol::gso::HEADROOM;
                let mut end = 0;
                for _ in 0..64 {
                    let n = if let Some(n) = batch.deferred.take() {
                        n
                    } else if end == 0 {
                        self.dev.recv(&mut batch.original[HEADROOM..]).await?
                    } else if let Ok(n) = self.dev.try_recv(&mut batch.original[HEADROOM..]) {
                        n
                    } else {
                        break;
                    };
                    if n >= VIRTIO_NET_HDR_LEN
                        && batch.original[HEADROOM + 1] == tun_rs::VIRTIO_NET_HDR_GSO_TCPV4
                    {
                        if end != 0 {
                            batch.deferred = Some(n);
                            break;
                        }
                        if accept(&mut batch.original, n) {
                            return Ok(reader);
                        }
                    }
                    let count = split::unpack(
                        &mut batch.original[HEADROOM..HEADROOM + n],
                        &mut batch.buffers[end..],
                        &mut batch.sizes[end..],
                    )?;
                    if batch.sizes[end..end + count]
                        .iter()
                        .all(|&n| n <= usize::from(self.mtu))
                    {
                        end += count;
                    }
                    if end >= 64 {
                        break;
                    }
                }
                batch.pending = 0..end;
                continue;
            }
            batch.sizes[0] = self.dev.recv(&mut batch.buffers[0]).await?;
            batch.pending = 0..1;
            for i in 1..batch.buffers.len() {
                let Ok(n) = self.dev.try_recv(&mut batch.buffers[i]) else {
                    break;
                };
                batch.sizes[i] = n;
                batch.pending.end += 1;
            }
        }
        Ok(reader)
    }

    pub async fn send_batch(&self, packets: &[bytes::Bytes]) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if self.offload_enabled {
            let mut remaining = packets;
            while !remaining.is_empty() {
                if remaining[0].first() == Some(&1) {
                    if !mesh_protocol::gso::valid(&remaining[0], self.mtu) {
                        return Err(io::Error::other("invalid TCP GSO packet"));
                    }
                    self.dev.send(&remaining[0]).await?;
                    remaining = &remaining[1..];
                    continue;
                }
                let mut writer = self.writer.lock().await;
                let GroWriter { table, buffers } = writer.get_or_insert_with(|| GroWriter {
                    table: GROTable::new(),
                    buffers: Vec::new(),
                });
                let n = remaining
                    .iter()
                    .take(IDEAL_BATCH_SIZE)
                    .take_while(|p| p.first() != Some(&1))
                    .count();
                let chunk = &remaining[..n];
                remaining = &remaining[n..];
                if buffers.len() < chunk.len() {
                    buffers.resize_with(chunk.len(), || {
                        Vec::with_capacity(65535 + 2 * VIRTIO_NET_HDR_LEN)
                    });
                }
                let mut chunk = chunk;
                while chunk.len() >= 3 {
                    let count = gro::tcp_train(chunk, &mut buffers[0]);
                    if count == 0 {
                        break;
                    }
                    self.dev.send(&buffers[0]).await?;
                    chunk = &chunk[count..];
                }
                if chunk.is_empty() {
                    continue;
                }
                for (buf, pkt) in buffers.iter_mut().zip(chunk) {
                    buf.clear();
                    buf.resize(VIRTIO_NET_HDR_LEN, 0);
                    buf.extend_from_slice(pkt);
                }
                self.dev
                    .send_multiple(table, &mut buffers[..chunk.len()], VIRTIO_NET_HDR_LEN)
                    .await?;
            }
            return Ok(());
        }
        for pkt in packets {
            self.dev.send(pkt).await?;
        }
        Ok(())
    }

    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize, TunError> {
        #[cfg(target_os = "linux")]
        if self.offload_enabled {
            return Ok(self.recv_batch().await?.take_one(buf)?);
        }
        Ok(self.dev.recv(buf).await?)
    }

    /// Synchronous non-blocking read from TUN for batch-draining the kernel ring per wakeup.
    #[inline]
    pub fn try_recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        #[cfg(target_os = "linux")]
        if self.offload_enabled {
            let mut read = std::pin::pin!(self.recv_batch());
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            return match read.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(batch) => batch?.take_one(buf),
                std::task::Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
            };
        }
        self.dev.try_recv(buf)
    }

    pub async fn send(&self, pkt: &[u8]) -> Result<usize, TunError> {
        #[cfg(target_os = "linux")]
        if self.offload_enabled {
            return Ok(self
                .dev
                .send(&framed(pkt, &mut [0; VIRTIO_NET_HDR_LEN + 2048]))
                .await?
                .saturating_sub(VIRTIO_NET_HDR_LEN));
        }
        Ok(self.dev.send(pkt).await?)
    }

    /// Synchronous non-blocking write to TUN for zero-hop RX fast path.
    #[inline]
    pub fn try_send(&self, pkt: &[u8]) -> std::io::Result<usize> {
        #[cfg(target_os = "linux")]
        if self.offload_enabled {
            return Ok(self
                .dev
                .try_send(&framed(pkt, &mut [0; VIRTIO_NET_HDR_LEN + 2048]))?
                .saturating_sub(VIRTIO_NET_HDR_LEN));
        }
        self.dev.try_send(pkt)
    }

    /// Reconcile OS routes for approved subnet CIDRs, checking local conflicts first
    /// and only mutating routes owned by this tool.
    pub fn reconcile_subnet_routes(&self, desired: &BTreeSet<Ipv4Net>) -> Result<(), TunError> {
        let Some(routes) = &self.owned_routes else {
            return Ok(());
        };
        let mut tracker = routes.lock().unwrap();
        let (to_add, to_remove) = tracker.diff(desired);
        for net in to_remove {
            if let Err(e) = delete_os_route(&self.name, net) {
                warn!(iface = %self.name, cidr = %net, error = %e, "failed to delete owned route");
            }
            tracker.mark_removed(net);
        }
        for net in to_add {
            check_local_route_conflict(net, Some(&self.name))?;
            install_os_route(&self.name, net)?;
            tracker.mark_added(net);
        }
        Ok(())
    }

    /// Remove every subnet route installed by this daemon (never touching default or foreign routes).
    pub fn cleanup_owned_routes(&self) {
        let Some(routes) = &self.owned_routes else {
            return;
        };
        let mut tracker = routes.lock().unwrap();
        let all: Vec<Ipv4Net> = tracker.owned_routes().iter().copied().collect();
        for net in all {
            if let Err(e) = delete_os_route(&self.name, net) {
                warn!(iface = %self.name, cidr = %net, error = %e, "failed to clean up owned route");
            }
            tracker.mark_removed(net);
        }
    }
}

pub const MESH_FWMARK: u32 = 0x5203;
pub const MESH_EXIT_TABLE: u32 = 5203;
#[cfg(target_os = "linux")]
const RULES: [&str; 3] = [
    "pref 5200 fwmark 0x5203 lookup main",
    "pref 5201 from all lookup main suppress_prefixlength 0",
    "pref 5202 from all lookup 5203",
];
#[cfg(target_os = "linux")]
fn exit_batch(iface: &str, previous: Option<&[Ipv4Net]>, nets: &[Ipv4Net]) -> String {
    let mut script = String::new();
    if previous.is_none() {
        script.push_str(&format!(
            "route replace default dev {iface} table {MESH_EXIT_TABLE}\n"
        ));
    }
    let old: BTreeSet<_> = previous.unwrap_or_default().iter().collect();
    let next: BTreeSet<_> = nets.iter().collect();
    for net in next.difference(&old) {
        script.push_str(&format!(
            "route replace throw {net} table {MESH_EXIT_TABLE}\n"
        ));
    }
    for net in old.difference(&next) {
        script.push_str(&format!("route del throw {net} table {MESH_EXIT_TABLE}\n"));
    }
    if previous.is_none() {
        for rule in RULES {
            script.push_str(&format!("rule add {rule}\n"));
        }
    }
    script
}
#[cfg(target_os = "linux")]
fn run_batch(script: &str) -> io::Result<()> {
    use std::{io::Write, process::Stdio};
    let mut child = Command::new("ip")
        .args(["-batch", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let write = child.stdin.take().unwrap().write_all(script.as_bytes());
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }
    write
}
#[cfg(target_os = "linux")]
fn clear_policy() {
    for rule in RULES.iter().rev() {
        let _ = std::process::Command::new("ip")
            .args(["rule", "del"])
            .args(rule.split_whitespace())
            .output();
    }
    let _ = std::process::Command::new("ip")
        .args(["route", "flush", "table", "5203"])
        .output();
}
impl MeshTun {
    pub fn cleanup_exit_routes(&self) {
        let _ = self.reconcile_exit_routes(false, &[]);
    }
    pub fn reconcile_exit_routes(&self, active: bool, nets: &[Ipv4Net]) -> Result<(), TunError> {
        self.reconcile_exit_routes_with_underlay(active, nets, |_| Ok(()))
    }
    pub fn reconcile_exit_routes_with_underlay<F>(
        &self,
        active: bool,
        nets: &[Ipv4Net],
        on_underlay: F,
    ) -> Result<(), TunError>
    where
        F: FnMut(Option<u32>) -> Result<(), TunError>,
    {
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let _ = (active, nets, on_underlay);
        #[cfg(target_os = "windows")]
        {
            if self.owned_routes.is_none() {
                return Ok(());
            }
            let mut state = self.exit_policy.lock().unwrap();
            state.reconcile(self.if_index, self.if_luid, active, nets, on_underlay)?;
        }
        #[cfg(target_os = "linux")]
        {
            let _ = on_underlay;
            if self.owned_routes.is_none() {
                return Ok(());
            }
            let mut state = self.exit_policy.lock().unwrap();
            if !active {
                if state.take().is_some() {
                    clear_policy()
                }
                return Ok(());
            }
            if state.as_deref() == Some(nets) {
                return Ok(());
            }
            if self.name.contains(char::is_whitespace) || self.name.contains(['\\', '#']) {
                return Err(TunError::RouteCommand("invalid interface".into()));
            }
            let script = exit_batch(&self.name, state.as_deref(), nets);
            if state.is_none() {
                clear_policy();
            }
            if let Err(err) = run_batch(&script) {
                clear_policy();
                if let Some(old) = state.take() {
                    match run_batch(&exit_batch(&self.name, None, &old)) {
                        Ok(()) => *state = Some(old),
                        Err(e) => {
                            clear_policy();
                            warn!("failed to restore exit routes: {e}");
                        }
                    }
                }
                return Err(TunError::RouteCommand(format!(
                    "ip -batch (ip-full required): {err}"
                )));
            }
            *state = Some(nets.to_vec());
        }
        Ok(())
    }
}
#[cfg(all(test, target_os = "linux"))]
#[test]
fn policy_changes_keep_default_route() {
    let old = ["1.1.8.0/24".parse().unwrap()];
    let script = exit_batch("mesh0", None, &old);
    assert!(script.starts_with(
        "route replace default dev mesh0 table 5203\nroute replace throw 1.1.8.0/24 table 5203\n"
    ));
    assert_eq!(script.matches("rule add").count(), 3);
    assert_eq!(
        exit_batch("mesh0", Some(&old), &[]),
        "route del throw 1.1.8.0/24 table 5203\n"
    );
}
impl Drop for MeshTun {
    fn drop(&mut self) {
        self.cleanup_exit_routes();
        self.cleanup_owned_routes();
    }
}

#[cfg(target_os = "linux")]
fn install_os_route(iface: &str, cidr: Ipv4Net) -> Result<(), TunError> {
    let status = Command::new("ip")
        .args(["route", "replace", &cidr.to_string(), "dev", iface])
        .status()
        .map_err(|e| TunError::RouteCommand(format!("spawn ip route replace: {e}")))?;
    if !status.success() {
        return Err(TunError::RouteCommand(format!(
            "ip route replace {cidr} dev {iface} exited with {status}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn delete_os_route(iface: &str, cidr: Ipv4Net) -> Result<(), TunError> {
    let status = Command::new("ip")
        .args(["route", "del", &cidr.to_string(), "dev", iface])
        .status()
        .map_err(|e| TunError::RouteCommand(format!("spawn ip route del: {e}")))?;
    if !status.success() {
        return Err(TunError::RouteCommand(format!(
            "ip route del {cidr} dev {iface} exited with {status}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn install_os_route(iface: &str, cidr: Ipv4Net) -> Result<(), TunError> {
    let status = Command::new("netsh")
        .args([
            "interface",
            "ipv4",
            "add",
            "route",
            &cidr.to_string(),
            iface,
            "store=active",
        ])
        .status()
        .map_err(|e| TunError::RouteCommand(format!("spawn netsh add route: {e}")))?;
    if !status.success() {
        return Err(TunError::RouteCommand(format!(
            "netsh add route {cidr} {iface} exited with {status}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn delete_os_route(iface: &str, cidr: Ipv4Net) -> Result<(), TunError> {
    let status = Command::new("netsh")
        .args([
            "interface",
            "ipv4",
            "delete",
            "route",
            &cidr.to_string(),
            iface,
            "store=active",
        ])
        .status()
        .map_err(|e| TunError::RouteCommand(format!("spawn netsh delete route: {e}")))?;
    if !status.success() {
        return Err(TunError::RouteCommand(format!(
            "netsh delete route {cidr} {iface} exited with {status}"
        )));
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn install_os_route(_iface: &str, _cidr: Ipv4Net) -> Result<(), TunError> {
    Err(TunError::RouteCommand(
        "OS route installation only implemented for Linux and Windows in v0.1".into(),
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn delete_os_route(_iface: &str, _cidr: Ipv4Net) -> Result<(), TunError> {
    Ok(())
}
