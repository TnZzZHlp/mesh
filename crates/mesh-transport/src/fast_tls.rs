use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use aws_lc_rs::aead::{
    AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use bytes::Bytes;
use mesh_protocol::{
    ControlMessage, DATA_HEADER_LEN, DataHeader, FrameKind, NodeId, validate_tcp_frame_len,
};
use rustls::client::{ClientConnectionData, UnbufferedClientConnection};
use rustls::kernel::KernelConnection;
use rustls::server::{ServerConnectionData, UnbufferedServerConnection};
use rustls::unbuffered::{ConnectionState, EncodeError, UnbufferedStatus};
use rustls::{
    ClientConfig, ConnectionTrafficSecrets, ProtocolVersion, ServerConfig, SupportedCipherSuite,
};
use socket2::SockRef;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tracing::debug;
use zeroize::Zeroize;

use crate::error::TransportError;
use crate::pki::{extract_node_id_from_cert_der, server_name_for_node};
use crate::tcp::{
    Backlog, CONTROL_QUEUE_CAP, DATA_QUEUE_CAP, DataTx, FillBatch, FrameWriter, READ_BATCH_FRAMES,
    READ_BUF_CAP, TcpDataReceiver, TcpPeerConn, TcpPeerRx, TcpRxEvent, WRITE_BUFFER_CAP,
};

const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_AEAD_TAG_LEN: usize = 16;
const TLS_MAX_PLAINTEXT_RECORD: usize = 16_384;
/// RFC 8446 §5.4: TLSInnerPlaintext (content + content_type + zeros) MUST NOT exceed 2^14 + 1.
const TLS_MAX_INNER_PLAINTEXT: usize = TLS_MAX_PLAINTEXT_RECORD + 1;
const MAX_HANDSHAKE_RECORD_PAYLOAD: usize = 18_432;
const MAX_POST_HANDSHAKE_BUF: usize = 16 * 1024;

const TLS_RECORD_ALERT: u8 = 21;
const TLS_RECORD_HANDSHAKE: u8 = 22;
const TLS_RECORD_APPDATA: u8 = 23;

const TLS_ALERT_LEVEL_WARNING: u8 = 1;
const TLS_ALERT_CLOSE_NOTIFY: u8 = 0;
const TLS_ALERT_USER_CANCELED: u8 = 90;

const TLS_HANDSHAKE_NEW_SESSION_TICKET: u8 = 4;
const TLS_HANDSHAKE_KEY_UPDATE: u8 = 24;

const TX_CIPHER_INITIAL_CAP: usize = 300 * 1024;
const TX_SCRATCH_INITIAL_CAP: usize = 16 * 1024;
const RX_CIPHER_INITIAL_CAP: usize = 256 * 1024;
const RX_CIPHER_MAX_CAP: usize = 512 * 1024;
const RX_SLAB_INITIAL_CAP: usize = 256 * 1024;
const RX_BATCH_CHANNEL_CAP: usize = 8;
const MAX_RETIRED_SLABS: usize = 12;
const MAX_HANDSHAKE_PENDING_DATA: usize = 256;
const MAX_HANDSHAKE_PENDING_BYTES: usize = 512 * 1024;
const MAX_PENDING_CONTROL_BYTES: usize = 256 * 1024;
/// Copy small batches into exact-sized `Bytes` rather than pinning a 128-512 KiB `SharedSlab`.
const SMALL_BATCH_COPY_THRESHOLD: usize = 4 * 1024;
const MAX_RX_RECORDS_PER_TURN: usize = 64;
const MAX_CONSECUTIVE_EMPTY_RECORDS: usize = 16;
const CLOSE_NOTIFY_TIMEOUT: Duration = Duration::from_secs(1);

pub(crate) fn is_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| !std::env::var_os("MESH_DISABLE_FAST_TLS").is_some_and(|v| v == "1"))
}

struct TrafficCipher {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl Drop for TrafficCipher {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl TrafficCipher {
    fn from_secrets(seq: u64, secrets: ConnectionTrafficSecrets) -> Result<Self, TransportError> {
        let (alg, key_bytes, iv_bytes): (&'static aws_lc_rs::aead::Algorithm, &[u8], &[u8]) =
            match &secrets {
                ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                    (&AES_128_GCM, key.as_ref(), iv.as_ref())
                }
                ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                    (&AES_256_GCM, key.as_ref(), iv.as_ref())
                }
                ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                    (&CHACHA20_POLY1305, key.as_ref(), iv.as_ref())
                }
                _ => {
                    return Err(TransportError::Tls(
                        "unsupported TLS 1.3 cipher suite for fast TLS".into(),
                    ));
                }
            };
        let iv: [u8; 12] = iv_bytes
            .try_into()
            .map_err(|_| TransportError::Tls("invalid TLS 1.3 IV length".into()))?;
        let unbound = UnboundKey::new(alg, key_bytes)
            .map_err(|_| TransportError::Tls("invalid TLS 1.3 AEAD key".into()))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            iv,
            seq,
        })
    }

    #[inline]
    fn next_nonce(&mut self) -> Result<Nonce, io::Error> {
        if self.seq == u64::MAX {
            return Err(io::Error::other("TLS 1.3 record sequence overflow"));
        }
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq += 1;
        Ok(Nonce::assume_unique_for_key(nonce))
    }

    /// Zero-copy out-of-place TLS 1.3 record seal directly into `out`'s spare capacity.
    #[inline]
    fn seal_record(
        &mut self,
        content_type: u8,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), io::Error> {
        debug_assert!(plaintext.len() <= TLS_MAX_PLAINTEXT_RECORD);
        let enc_len = (plaintext.len() + 1 + TLS_AEAD_TAG_LEN) as u16;
        let header = [
            TLS_RECORD_APPDATA,
            0x03,
            0x03,
            (enc_len >> 8) as u8,
            enc_len as u8,
        ];
        let nonce = self.next_nonce()?;
        out.reserve(TLS_RECORD_HEADER_LEN + usize::from(enc_len));
        out.extend_from_slice(&header);
        self.key
            .seal_out_of_place_append(
                nonce,
                Aad::from(header),
                plaintext,
                &[content_type],
                out,
            )
            .map_err(|_| io::Error::other("TLS 1.3 AEAD seal failed"))
    }

    #[inline]
    fn seal_appdata_slice(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> Result<(), io::Error> {
        while !data.is_empty() {
            let chunk_len = data.len().min(TLS_MAX_PLAINTEXT_RECORD);
            let (chunk, rest) = data.split_at(chunk_len);
            self.seal_record(TLS_RECORD_APPDATA, chunk, out)?;
            data = rest;
        }
        Ok(())
    }

    /// Zero-copy out-of-place TLS 1.3 record open directly into `out_buf` (already initialized).
    /// Returns `(inner_content_type, unpadded_payload_len)`.
    #[inline]
    fn open_record(
        &mut self,
        header: [u8; 5],
        ciphertext: &[u8],
        tag: &[u8],
        out_buf: &mut [u8],
    ) -> Result<(u8, usize), io::Error> {
        if out_buf.len() > TLS_MAX_INNER_PLAINTEXT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 inner plaintext exceeds RFC 8446 2^14 + 1 limit",
            ));
        }
        let nonce = self.next_nonce()?;
        self.key
            .open_separate_gather(nonce, Aad::from(header), ciphertext, tag, out_buf)
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 AEAD decrypt failed")
            })?;
        // RFC 8446 §5.4: strip trailing zero padding to locate the non-zero inner ContentType.
        let mut idx = out_buf.len();
        while idx > 0 {
            idx -= 1;
            let b = out_buf[idx];
            if b != 0 {
                if idx > TLS_MAX_PLAINTEXT_RECORD {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS 1.3 inner plaintext exceeds 16384 bytes",
                    ));
                }
                return Ok((b, idx));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS 1.3 record missing inner content type",
        ))
    }
}

enum KernelConn {
    Client(KernelConnection<ClientConnectionData>),
    Server(KernelConnection<ServerConnectionData>),
}

impl KernelConn {
    fn is_client(&self) -> bool {
        matches!(self, Self::Client(_))
    }

    fn update_tx_secret(&mut self) -> Result<(u64, ConnectionTrafficSecrets), rustls::Error> {
        match self {
            Self::Client(c) => c.update_tx_secret(),
            Self::Server(s) => s.update_tx_secret(),
        }
    }

    fn update_rx_secret(&mut self) -> Result<(u64, ConnectionTrafficSecrets), rustls::Error> {
        match self {
            Self::Client(c) => c.update_rx_secret(),
            Self::Server(s) => s.update_rx_secret(),
        }
    }

    fn confidentiality_limit(&self) -> u64 {
        let suite: SupportedCipherSuite = match self {
            Self::Client(c) => c.negotiated_cipher_suite(),
            Self::Server(s) => s.negotiated_cipher_suite(),
        };
        match suite {
            SupportedCipherSuite::Tls13(s) => s.common.confidentiality_limit,
            _ => 1 << 23,
        }
    }
}

struct SharedSlab {
    buf: Arc<Vec<u8>>,
    start: usize,
    end: usize,
}

impl AsRef<[u8]> for SharedSlab {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.buf[self.start..self.end]
    }
}

async fn read_one_tls_record(
    stream: &mut TcpStream,
    dst: &mut Vec<u8>,
) -> Result<(), TransportError> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    if len > MAX_HANDSHAKE_RECORD_PAYLOAD {
        return Err(TransportError::Tls(format!(
            "oversized TLS handshake record ({len} bytes)"
        )));
    }
    let start = dst.len();
    dst.reserve(5 + len);
    dst.extend_from_slice(&hdr);
    dst.resize(start + 5 + len, 0);
    stream
        .read_exact(&mut dst[start + 5..start + 5 + len])
        .await?;
    Ok(())
}

macro_rules! drive_unbuffered_handshake {
    ($stream:expr, $conn:expr, $role:literal) => {{
        async {
            let mut incoming = Vec::with_capacity(16 * 1024);
            let mut outgoing = vec![0u8; 16 * 1024];
            let mut outgoing_used = 0usize;
            loop {
                let UnbufferedStatus { discard, state } = $conn.process_tls_records(&mut incoming);
                let mut need_read = false;
                let mut done = false;
                match state {
                    Ok(ConnectionState::EncodeTlsData(mut st)) => loop {
                        match st.encode(&mut outgoing[outgoing_used..]) {
                            Ok(n) => {
                                outgoing_used += n;
                                break;
                            }
                            Err(EncodeError::InsufficientSize(is)) => {
                                outgoing.resize(outgoing_used + is.required_size, 0);
                            }
                            Err(e) => {
                                return Err(TransportError::Tls(format!(
                                    concat!("tls ", $role, " encode failed: {}"),
                                    e
                                )));
                            }
                        }
                    },
                    Ok(ConnectionState::TransmitTlsData(st)) => {
                        if outgoing_used > 0 {
                            $stream.write_all(&outgoing[..outgoing_used]).await?;
                            outgoing_used = 0;
                        }
                        st.done();
                    }
                    Ok(ConnectionState::BlockedHandshake) => {
                        need_read = true;
                    }
                    Ok(ConnectionState::WriteTraffic(_)) => {
                        done = true;
                    }
                    Ok(other) => {
                        return Err(TransportError::Tls(format!(
                            concat!("unexpected tls ", $role, " handshake state: {:?}"),
                            other
                        )));
                    }
                    Err(e) => {
                        return Err(TransportError::Tls(format!(
                            concat!("tls ", $role, " handshake failed: {}"),
                            e
                        )));
                    }
                }
                if discard > 0 {
                    incoming.drain(..discard);
                }
                if done {
                    if !incoming.is_empty() || outgoing_used != 0 {
                        return Err(TransportError::Tls(
                            "unexpected leftover TLS bytes at fast-TLS handoff".into(),
                        ));
                    }
                    break;
                }
                if need_read {
                    read_one_tls_record(&mut $stream, &mut incoming).await?;
                }
            }
            Ok::<(), TransportError>(())
        }
        .await
    }};
}

pub(crate) async fn connect_tcp_fast_tls(
    mut stream: TcpStream,
    expected_peer: NodeId,
    client_cfg: Arc<ClientConfig>,
    max_inner_mtu: u16,
) -> Result<TcpPeerConn, TransportError> {
    let server_name = server_name_for_node(&expected_peer)?;
    let mut conn = UnbufferedClientConnection::new(client_cfg, server_name)
        .map_err(|e| TransportError::Tls(format!("fast-tls client init: {e}")))?;

    drive_unbuffered_handshake!(stream, conn, "client")?;

    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(TransportError::Tls(
            "fast-TLS requires negotiated TLS 1.3".into(),
        ));
    }
    let negotiated_kx = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()));
    let peer_certs = conn
        .peer_certificates()
        .ok_or_else(|| TransportError::Cert("server presented no certificate".into()))?;
    let leaf = peer_certs
        .first()
        .ok_or_else(|| TransportError::Cert("empty peer certificate chain".into()))?;
    let actual_node_id = extract_node_id_from_cert_der(leaf.as_ref())?;
    if actual_node_id != expected_peer {
        return Err(TransportError::PeerIdentityMismatch {
            expected: expected_peer.to_hex(),
            actual: actual_node_id.to_hex(),
        });
    }

    let (secrets, kconn) = conn
        .dangerous_into_kernel_connection()
        .map_err(|e| TransportError::Tls(format!("fast-tls extract client secrets: {e}")))?;
    let tx_cipher = TrafficCipher::from_secrets(secrets.tx.0, secrets.tx.1)?;
    let rx_cipher = TrafficCipher::from_secrets(secrets.rx.0, secrets.rx.1)?;

    Ok(spawn_fast_tls_driver(
        stream,
        KernelConn::Client(kconn),
        tx_cipher,
        rx_cipher,
        actual_node_id,
        negotiated_kx,
        max_inner_mtu,
        None,
    ))
}

pub(crate) async fn accept_tcp_fast_tls(
    mut stream: TcpStream,
    server_cfg: Arc<ServerConfig>,
    max_inner_mtu: u16,
) -> Result<TcpPeerConn, TransportError> {
    let mut conn = UnbufferedServerConnection::new(server_cfg)
        .map_err(|e| TransportError::Tls(format!("fast-tls server init: {e}")))?;

    drive_unbuffered_handshake!(stream, conn, "server")?;

    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(TransportError::Tls(
            "fast-TLS requires negotiated TLS 1.3".into(),
        ));
    }
    let negotiated_kx = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()));
    let peer_certs = conn
        .peer_certificates()
        .ok_or_else(|| TransportError::Cert("client presented no certificate".into()))?;
    let leaf = peer_certs
        .first()
        .ok_or_else(|| TransportError::Cert("empty client certificate chain".into()))?;
    let peer_node_id = extract_node_id_from_cert_der(leaf.as_ref())?;

    let (secrets, kconn) = conn
        .dangerous_into_kernel_connection()
        .map_err(|e| TransportError::Tls(format!("fast-tls extract server secrets: {e}")))?;
    let tx_cipher = TrafficCipher::from_secrets(secrets.tx.0, secrets.tx.1)?;
    let rx_cipher = TrafficCipher::from_secrets(secrets.rx.0, secrets.rx.1)?;

    Ok(spawn_fast_tls_driver(
        stream,
        KernelConn::Server(kconn),
        tx_cipher,
        rx_cipher,
        peer_node_id,
        negotiated_kx,
        max_inner_mtu,
        None,
    ))
}

async fn write_all_cancelable(
    tcp: &TcpStream,
    buf: &[u8],
    fatal_rx: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    let mut written = 0usize;
    while written < buf.len() {
        if *fatal_rx.borrow() {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        match tcp.try_write(&buf[written..]) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let ready = tokio::select! {
                    biased;
                    _ = fatal_rx.changed() => return Err(io::Error::from(io::ErrorKind::BrokenPipe)),
                    r = tcp.writable() => r,
                };
                ready?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Validate RFC 8446 §4.6.1 NewSessionTicket structural framing before ignoring it.
fn validate_new_session_ticket(body: &[u8]) -> bool {
    // ticket_lifetime(4) + ticket_age_add(4) + nonce_len(1) + nonce + ticket_len(2) + ticket + ext_len(2) + ext
    if body.len() < 9 {
        return false;
    }
    let nonce_len = usize::from(body[8]);
    let after_nonce = 9 + nonce_len;
    if body.len() < after_nonce + 2 {
        return false;
    }
    let ticket_len = usize::from(u16::from_be_bytes([body[after_nonce], body[after_nonce + 1]]));
    if ticket_len == 0 {
        return false;
    }
    let after_ticket = after_nonce + 2 + ticket_len;
    if body.len() < after_ticket + 2 {
        return false;
    }
    let ext_len = usize::from(u16::from_be_bytes([body[after_ticket], body[after_ticket + 1]]));
    let ext_start = after_ticket + 2;
    if ext_start + ext_len != body.len() {
        return false;
    }
    // Validate individual RFC 8446 §4.2 Extension entries: type(2) + length(2) + data(length).
    let mut exts = &body[ext_start..];
    while !exts.is_empty() {
        if exts.len() < 4 {
            return false;
        }
        let item_len = usize::from(u16::from_be_bytes([exts[2], exts[3]]));
        if exts.len() < 4 + item_len {
            return false;
        }
        exts = &exts[4 + item_len..];
    }
    true
}

/// Reassemble and process post-handshake TLS 1.3 handshake records.
/// Enforces RFC 8446 §5.1 (non-empty records, key-change record boundaries, no interleaving)
/// and §4.6 (client-only NewSessionTicket, KeyUpdate structure).
///
/// Lock hierarchy invariant: `FastTlsDirectTx::inner` may lock `kconn` (in `send_tx_key_update`),
/// so here we ALWAYS release `kconn` BEFORE locking `tx_rekey_lock` (`direct_tx.inner`) to
/// publish `tx_rekey_requested`.
fn handle_rx_handshake_record(
    record_payload: &[u8],
    post_hs_buf: &mut Vec<u8>,
    is_client: bool,
    rx_cipher: &mut TrafficCipher,
    kconn: &Mutex<KernelConn>,
    tx_rekey_lock: Option<&Mutex<DirectTxInner>>,
    tx_rekey_requested: &AtomicBool,
    tx_rekey_notify: &Notify,
) -> io::Result<()> {
    if record_payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty TLS 1.3 post-handshake record",
        ));
    }
    if post_hs_buf.len() + record_payload.len() > MAX_POST_HANDSHAKE_BUF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "post-handshake message exceeds 16 KiB cap",
        ));
    }
    post_hs_buf.extend_from_slice(record_payload);

    let mut pos = 0usize;
    while post_hs_buf.len() - pos >= 4 {
        let msg_type = post_hs_buf[pos];
        let len = u32::from_be_bytes([
            0,
            post_hs_buf[pos + 1],
            post_hs_buf[pos + 2],
            post_hs_buf[pos + 3],
        ]) as usize;
        if len > MAX_POST_HANDSHAKE_BUF - 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized TLS 1.3 post-handshake message",
            ));
        }
        if post_hs_buf.len() - pos < 4 + len {
            break;
        }
        let body = &post_hs_buf[pos + 4..pos + 4 + len];
        pos += 4 + len;

        match msg_type {
            TLS_HANDSHAKE_NEW_SESSION_TICKET => {
                if !is_client || !validate_new_session_ticket(body) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid or server-side NewSessionTicket",
                    ));
                }
            }
            TLS_HANDSHAKE_KEY_UPDATE => {
                // RFC 8446 §5.1: KeyUpdate MUST NOT span/share a record with trailing handshake bytes.
                if body.len() != 1 || body[0] > 1 || pos != post_hs_buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed TLS 1.3 KeyUpdate or trailing bytes past key-change boundary",
                    ));
                }
                let update_requested = body[0] == 1;
                let (seq, secrets) = kconn
                    .lock()
                    .unwrap()
                    .update_rx_secret()
                    .map_err(|e| io::Error::other(format!("rustls update_rx_secret: {e}")))?;
                *rx_cipher = TrafficCipher::from_secrets(seq, secrets)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                if update_requested {
                    // Serialize `rekey_requested` publication through `direct_tx.inner` — the
                    // exact same mutex held by BOTH DirectTx and `seal_and_flush_writer_batch`
                    // before sealing any application-data record (RFC 8446 §4.6.3).
                    if let Some(lock) = tx_rekey_lock {
                        let _tx_guard = lock.lock().unwrap();
                        tx_rekey_requested.store(true, Ordering::Release);
                    } else {
                        tx_rekey_requested.store(true, Ordering::Release);
                    }
                    tx_rekey_notify.notify_one();
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected TLS 1.3 post-handshake message {other}"),
                ));
            }
        }
    }

    if pos > 0 {
        post_hs_buf.drain(..pos);
    }
    Ok(())
}

#[inline]
fn has_complete_record(buf: &[u8]) -> bool {
    buf.len() >= TLS_RECORD_HEADER_LEN
        && buf.len()
            >= TLS_RECORD_HEADER_LEN + usize::from(u16::from_be_bytes([buf[3], buf[4]]))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RxPendingMode {
    /// Normal dataplane `recv_event()`: preserves wire FIFO without selective-drop limits.
    Any,
    /// Selective `recv_control()`: bounds non-control data frames buffered before control.
    ControlOnly,
    /// Selective `recv_data()`: bounds non-data control frames buffered before data.
    DataOnly,
}

/// Parse complete framed mesh packets directly out of `slab[*plain_start..*plain_end]`
/// synchronously into wire-ordered `pending_events`, coalescing only contiguous data frames and
/// breaking batches on every control frame so strict control/data FIFO is preserved.
/// Copies small runs (`<= SMALL_BATCH_COPY_THRESHOLD`) into exact-sized `Bytes` so small
/// retained frames never pin a 128-512 KiB slab; uses zero-copy `SharedSlab` for bulk/GSO runs.
#[allow(clippy::too_many_arguments)]
fn extract_slab_frames(
    slab: &Arc<Vec<u8>>,
    plain_start: &mut usize,
    plain_end: &mut usize,
    max_inner_mtu: &AtomicU16,
    peer_node_id: NodeId,
    mode: RxPendingMode,
    data_ranges: &mut Vec<(usize, usize)>,
    pending_events: &mut VecDeque<(TcpRxEvent, usize)>,
    pending_ctrl_count: &mut usize,
    pending_ctrl_bytes: &mut usize,
    pending_data_count: &mut usize,
    pending_data_bytes: &mut usize,
) -> bool {
    let cur_mtu = max_inner_mtu.load(Ordering::Acquire);
    let base = *plain_start;
    let limit = *plain_end;
    let mut pos = base;
    let mut run_data_bytes = 0usize;
    data_ranges.clear();

    let flush_data_run = |data_ranges: &mut Vec<(usize, usize)>,
                          run_data_bytes: &mut usize,
                          pending_events: &mut VecDeque<(TcpRxEvent, usize)>,
                          pending_data_count: &mut usize,
                          pending_data_bytes: &mut usize| {
        if data_ranges.is_empty() {
            return;
        }
        let batch_bytes = *run_data_bytes;
        let batch_len = data_ranges.len();
        let mut batch = Vec::with_capacity(batch_len);
        if batch_bytes <= SMALL_BATCH_COPY_THRESHOLD {
            let buf = slab.as_slice();
            for &(s, e) in data_ranges.iter() {
                batch.push(Bytes::copy_from_slice(&buf[s..e]));
            }
        } else {
            let view_start = data_ranges[0].0;
            let view_end = data_ranges.last().unwrap().1;
            let view = Bytes::from_owner(SharedSlab {
                buf: Arc::clone(slab),
                start: view_start,
                end: view_end,
            });
            for &(s, e) in data_ranges.iter() {
                batch.push(view.slice((s - view_start)..(e - view_start)));
            }
        }
        *pending_data_count += batch_len;
        *pending_data_bytes += batch_bytes;
        pending_events.push_back((TcpRxEvent::Data(batch), batch_bytes));
        data_ranges.clear();
        *run_data_bytes = 0;
    };

    let buf = slab.as_slice();
    while limit - pos >= 2 {
        let wire_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let (prefix, frame_len) = if wire_len == 0 {
            if limit - pos < 6 {
                break;
            }
            let size = u32::from_be_bytes(buf[pos + 2..pos + 6].try_into().unwrap()) as usize;
            if !(DATA_HEADER_LEN + 1..=mesh_protocol::gso::MAX_GSO_FRAME).contains(&size) {
                return false;
            }
            (6, size)
        } else {
            (
                2,
                match validate_tcp_frame_len(wire_len, cur_mtu) {
                    Ok(n) => n,
                    Err(e) => {
                        debug!(%peer_node_id, error = %e, wire_len, "rejected oversized/invalid tcp frame length");
                        return false;
                    }
                },
            )
        };
        if limit - pos < prefix + frame_len {
            break;
        }
        let f_start = pos + prefix;
        let f_end = f_start + frame_len;
        pos = f_end;

        let frame = &buf[f_start..f_end];
        let raw = frame[0] == FrameKind::Data as u8 && frame.get(DATA_HEADER_LEN) == Some(&1);
        if prefix == 6 && !raw {
            return false;
        }
        match FrameKind::try_from(frame[0]) {
            Ok(FrameKind::Control) => {
                // Enforce selective `recv_data()` control flood limits BEFORE decoding CBOR or
                // retaining an excess control message, even when followed by data in the same slab.
                if mode == RxPendingMode::DataOnly
                    && (*pending_ctrl_count >= CONTROL_QUEUE_CAP
                        || pending_ctrl_bytes.saturating_add(frame_len) > MAX_PENDING_CONTROL_BYTES)
                {
                    debug!(%peer_node_id, "fast-TLS RX exceeded pending control bound during recv_data");
                    return false;
                }
                match ControlMessage::decode_frame(frame) {
                    Ok(msg) => {
                        // Flush any preceding contiguous data frames BEFORE this control frame
                        // so wire order (`Data A -> Control B -> Data C`) is strictly preserved.
                        flush_data_run(
                            data_ranges,
                            &mut run_data_bytes,
                            pending_events,
                            pending_data_count,
                            pending_data_bytes,
                        );
                        *pending_ctrl_count += 1;
                        *pending_ctrl_bytes += frame_len;
                        pending_events.push_back((TcpRxEvent::Control(msg), frame_len));
                    }
                    Err(e) => {
                        debug!(%peer_node_id, error = %e, "invalid control frame on tcp");
                        return false;
                    }
                }
            }
            Ok(FrameKind::Data | FrameKind::Forward | FrameKind::ForwardV2 | FrameKind::Ping) => {
                // Enforce selective `recv_control()` data flood limits BEFORE retaining excess
                // data frames, even when followed by a control message in the same slab.
                if mode == RxPendingMode::ControlOnly
                    && (pending_data_count.saturating_add(data_ranges.len())
                        >= MAX_HANDSHAKE_PENDING_DATA
                        || pending_data_bytes
                            .saturating_add(run_data_bytes)
                            .saturating_add(frame_len)
                            > MAX_HANDSHAKE_PENDING_BYTES)
                {
                    debug!(%peer_node_id, "fast-TLS RX exceeded pending data bound during recv_control");
                    return false;
                }
                if data_ranges.is_empty() {
                    data_ranges.reserve(16);
                }
                run_data_bytes += frame_len;
                data_ranges.push((f_start, f_end));
            }
            Err(e) => {
                debug!(%peer_node_id, error = %e, "unknown frame kind on tcp");
                return false;
            }
        }
    }

    flush_data_run(
        data_ranges,
        &mut run_data_bytes,
        pending_events,
        pending_data_count,
        pending_data_bytes,
    );

    *plain_start = pos;
    if *plain_start == *plain_end {
        *plain_start = 0;
        *plain_end = 0;
    }

    true
}

#[inline]
fn estimate_batch_records(writer: &FrameWriter) -> u64 {
    let mut records = 0u64;
    if !writer.batch.is_empty() {
        records += writer.batch.len().div_ceil(TLS_MAX_PLAINTEXT_RECORD) as u64;
    }
    for (_, len) in &writer.gso {
        if *len > 0 {
            records += len.div_ceil(TLS_MAX_PLAINTEXT_RECORD) as u64;
        }
    }
    records
}

pub(crate) enum DirectTxResult {
    Sent,
    FallbackQueue,
    Error(TransportError),
}

struct DirectTxInner {
    cipher: TrafficCipher,
    wire: Vec<u8>,
    wire_pos: usize,
    scratch: Vec<u8>,
    closed: bool,
}

/// Shared zero-hop fast-TLS outbound state. Allows TUN/dataplane workers to seal and non-blocking
/// write directly on their own core while L1/L2-hot whenever the queue is empty and the socket is
/// writable, seamlessly handing off partial writes, backpressure, control frames, and KeyUpdate to
/// the background TX driver task.
pub(crate) struct FastTlsDirectTx {
    tcp: Arc<TcpStream>,
    inner: Mutex<DirectTxInner>,
    rekey_requested: Arc<AtomicBool>,
    /// Held `true` by the background TX task across flush + KeyUpdate serialization + flush so
    /// direct senders never slip in between flushing `inner.wire` and constructing KeyUpdate.
    rekey_in_progress: AtomicBool,
    rekey_threshold: u64,
    flush_notify: Arc<Notify>,
    fatal_tx: watch::Sender<bool>,
    fatal_rx: watch::Receiver<bool>,
    backlog: Arc<Backlog>,
}

impl FastTlsDirectTx {
    #[inline]
    fn rekey_blocks_direct(&self) -> bool {
        self.rekey_in_progress.load(Ordering::Acquire)
            || self.rekey_requested.load(Ordering::Acquire)
    }

    #[inline]
    fn queue_is_empty(&self) -> bool {
        // Strict Acquire load order matching FrameWriter::fill_batch's Release store order
        // (`writing` stored BEFORE `bytes`/`ctrl_pending` decremented) so we never observe a
        // transient zero while a queued data or control frame is in flight.
        self.backlog.bytes.load(Ordering::Acquire) == 0
            && self.backlog.ctrl_pending.load(Ordering::Acquire) == 0
            && self.backlog.writing.load(Ordering::Acquire) == 0
            && self.backlog.direct_writing.load(Ordering::Acquire) == 0
    }

    #[inline]
    fn finish_direct_write(&self, inner: &mut DirectTxInner) -> DirectTxResult {
        while inner.wire_pos < inner.wire.len() {
            match self.tcp.try_write(&inner.wire[inner.wire_pos..]) {
                Ok(0) => {
                    inner.closed = true;
                    inner.wire.clear();
                    inner.wire_pos = 0;
                    let _ = self.fatal_tx.send(true);
                    return DirectTxResult::Error(TransportError::Closed(
                        "fast-tls direct write zero".into(),
                    ));
                }
                Ok(n) => inner.wire_pos += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let rem = inner.wire.len() - inner.wire_pos;
                    self.backlog.direct_writing.store(rem, Ordering::Release);
                    self.flush_notify.notify_one();
                    return DirectTxResult::Sent;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    inner.closed = true;
                    inner.wire.clear();
                    inner.wire_pos = 0;
                    let _ = self.fatal_tx.send(true);
                    return DirectTxResult::Error(TransportError::Closed(format!(
                        "fast-tls direct write: {e}"
                    )));
                }
            }
        }
        inner.wire.clear();
        inner.wire_pos = 0;
        DirectTxResult::Sent
    }

    /// Directly frame, seal, and non-blocking write a small IP batch (e.g. reverse TCP ACKs or
    /// non-GSO packets) on the caller's core without `mpsc` hop or pool allocation.
    pub(crate) fn try_send_ip_batch_direct(
        &self,
        packets: &[(DataHeader, &[u8])],
        limit: usize,
    ) -> DirectTxResult {
        if self.backlog.slots.is_closed() || *self.fatal_rx.borrow() {
            return DirectTxResult::Error(TransportError::Closed("tcp writer closed".into()));
        }
        let mut total_wire = 0usize;
        for (_, payload) in packets {
            let size = DATA_HEADER_LEN + payload.len();
            if size > limit {
                return DirectTxResult::Error(
                    mesh_protocol::ProtocolError::FrameTooLarge { size, limit }.into(),
                );
            }
            total_wire += 2 + size;
        }
        if total_wire > WRITE_BUFFER_CAP {
            return DirectTxResult::FallbackQueue;
        }
        if !self.queue_is_empty() || self.rekey_blocks_direct() {
            return DirectTxResult::FallbackQueue;
        }
        let Ok(mut inner) = self.inner.try_lock() else {
            return DirectTxResult::FallbackQueue;
        };
        if inner.closed || self.backlog.slots.is_closed() || *self.fatal_rx.borrow() {
            return DirectTxResult::Error(TransportError::Closed("tcp writer closed".into()));
        }
        if inner.wire_pos < inner.wire.len()
            || !self.queue_is_empty()
            || self.rekey_blocks_direct()
        {
            return DirectTxResult::FallbackQueue;
        }
        let records = total_wire.div_ceil(TLS_MAX_PLAINTEXT_RECORD) as u64;
        if inner.cipher.seq.saturating_add(records) >= self.rekey_threshold {
            return DirectTxResult::FallbackQueue;
        }

        let DirectTxInner {
            cipher,
            wire,
            wire_pos,
            scratch,
            ..
        } = &mut *inner;
        scratch.clear();
        scratch.reserve(total_wire);
        for (header, payload) in packets {
            let size = DATA_HEADER_LEN + payload.len();
            scratch.extend_from_slice(&(size as u16).to_be_bytes());
            let mut encoded = [0u8; DATA_HEADER_LEN];
            header.encode(&mut encoded);
            scratch.extend_from_slice(&encoded);
            scratch.extend_from_slice(payload);
        }
        wire.clear();
        *wire_pos = 0;
        if let Err(e) = cipher.seal_appdata_slice(scratch, wire) {
            inner.closed = true;
            inner.wire.clear();
            inner.wire_pos = 0;
            let _ = self.fatal_tx.send(true);
            return DirectTxResult::Error(TransportError::Closed(format!(
                "fast-tls direct batch seal: {e}"
            )));
        }
        self.finish_direct_write(&mut inner)
    }

    /// Directly frame, seal, and non-blocking write a single small frame (e.g. 1 TCP ACK or
    /// lane fence) on the caller's core without `mpsc` hop or futex wakeup.
    pub(crate) fn try_send_frame_direct(&self, frame: &[u8], max_len: usize) -> DirectTxResult {
        if frame.is_empty() || frame.len() > max_len || frame.len() > usize::from(u16::MAX) {
            // Defer invalid/oversized frames to FrameWriter so fatal validation & accounting
            // behavior matches the queued path identically.
            return DirectTxResult::FallbackQueue;
        }
        if self.backlog.slots.is_closed() || *self.fatal_rx.borrow() {
            return DirectTxResult::Error(TransportError::Closed("tcp writer closed".into()));
        }
        if !self.queue_is_empty() || self.rekey_blocks_direct() {
            return DirectTxResult::FallbackQueue;
        }
        let Ok(mut inner) = self.inner.try_lock() else {
            return DirectTxResult::FallbackQueue;
        };
        if inner.closed || self.backlog.slots.is_closed() || *self.fatal_rx.borrow() {
            return DirectTxResult::Error(TransportError::Closed("tcp writer closed".into()));
        }
        if inner.wire_pos < inner.wire.len()
            || !self.queue_is_empty()
            || self.rekey_blocks_direct()
        {
            return DirectTxResult::FallbackQueue;
        }
        let total_wire = 2 + frame.len();
        let records = total_wire.div_ceil(TLS_MAX_PLAINTEXT_RECORD) as u64;
        if inner.cipher.seq.saturating_add(records) >= self.rekey_threshold {
            return DirectTxResult::FallbackQueue;
        }

        let DirectTxInner {
            cipher,
            wire,
            wire_pos,
            scratch,
            ..
        } = &mut *inner;
        scratch.clear();
        scratch.reserve(total_wire);
        scratch.extend_from_slice(&(frame.len() as u16).to_be_bytes());
        scratch.extend_from_slice(frame);
        wire.clear();
        *wire_pos = 0;
        if let Err(e) = cipher.seal_appdata_slice(scratch, wire) {
            inner.closed = true;
            inner.wire.clear();
            inner.wire_pos = 0;
            let _ = self.fatal_tx.send(true);
            return DirectTxResult::Error(TransportError::Closed(format!(
                "fast-tls direct frame seal: {e}"
            )));
        }
        self.finish_direct_write(&mut inner)
    }
}

/// Flush any buffered ciphertext in `direct.inner.wire[wire_pos..]` without holding the mutex
/// across `.await`.
async fn flush_pending_wire(
    direct: &FastTlsDirectTx,
    update_direct_writing: bool,
    fatal_rx: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    loop {
        let done = {
            let mut inner = direct.inner.lock().unwrap();
            if inner.closed {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            while inner.wire_pos < inner.wire.len() {
                match direct.tcp.try_write(&inner.wire[inner.wire_pos..]) {
                    Ok(0) => {
                        inner.closed = true;
                        inner.wire.clear();
                        inner.wire_pos = 0;
                        if update_direct_writing {
                            direct.backlog.direct_writing.store(0, Ordering::Release);
                        }
                        return Err(io::Error::from(io::ErrorKind::WriteZero));
                    }
                    Ok(n) => inner.wire_pos += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if update_direct_writing {
                            direct
                                .backlog
                                .direct_writing
                                .store(inner.wire.len() - inner.wire_pos, Ordering::Release);
                        }
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        inner.closed = true;
                        inner.wire.clear();
                        inner.wire_pos = 0;
                        if update_direct_writing {
                            direct.backlog.direct_writing.store(0, Ordering::Release);
                        }
                        return Err(e);
                    }
                }
            }
            if inner.wire_pos >= inner.wire.len() {
                inner.wire.clear();
                inner.wire_pos = 0;
                if update_direct_writing {
                    direct.backlog.direct_writing.store(0, Ordering::Release);
                }
                true
            } else {
                false
            }
        };
        if done {
            return Ok(());
        }
        tokio::select! {
            biased;
            _ = fatal_rx.changed() => return Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            r = direct.tcp.writable() => {
                r?;
            }
        }
    }
}

enum SealOutcome {
    Flushed,
    NeedRekey,
}

/// Seal and flush an entire `FrameWriter` batch (`writer.batch` + all `writer.gso` slices) into
/// one contiguous `inner.wire` and issue a single `tcp.try_write`, recycling GSO buffers right
/// after sealing and clearing `backlog.writing = 0` atomically under `inner` lock upon completion.
///
/// Re-checks `direct.rekey_requested` and `rekey_threshold` UNDER `direct.inner` lock before
/// sealing a single byte, returning `Ok(SealOutcome::NeedRekey)` with `writer` intact so a
/// concurrent peer `KeyUpdate(1)` can NEVER race ahead of queued application-data sealing.
async fn seal_and_flush_writer_batch(
    direct: &FastTlsDirectTx,
    writer: &mut FrameWriter,
    fatal_rx: &mut watch::Receiver<bool>,
) -> io::Result<SealOutcome> {
    let upcoming_records = estimate_batch_records(writer);
    let completed = {
        let mut inner = direct.inner.lock().unwrap();
        if inner.closed {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        if direct.rekey_requested.load(Ordering::Acquire)
            || (inner.cipher.seq > 0
                && inner.cipher.seq.saturating_add(upcoming_records) >= direct.rekey_threshold)
            || inner.cipher.seq >= direct.rekey_threshold
        {
            return Ok(SealOutcome::NeedRekey);
        }
        debug_assert_eq!(inner.wire_pos, inner.wire.len());
        inner.wire.clear();
        inner.wire_pos = 0;
        let mut seal_err = None;
        {
            let DirectTxInner { cipher, wire, .. } = &mut *inner;
            if !writer.batch.is_empty() {
                if let Err(e) = cipher.seal_appdata_slice(&writer.batch, wire) {
                    seal_err = Some(e);
                }
            }
            if seal_err.is_none() {
                for (buf, len) in &writer.gso {
                    if let Err(e) = cipher.seal_appdata_slice(&buf[..*len], wire) {
                        seal_err = Some(e);
                        break;
                    }
                }
            }
        }
        // Recycle GSO buffers immediately once sealed — before socket write!
        if !writer.gso.is_empty() {
            let mut pool = writer.backlog.gso.lock().unwrap();
            for (buf, _) in writer.gso.drain(..) {
                if pool.len() < 32 {
                    pool.push(buf);
                }
            }
        }
        writer.batch.clear();
        writer.offset = 0;
        if let Some(e) = seal_err {
            inner.closed = true;
            inner.wire.clear();
            inner.wire_pos = 0;
            return Err(e);
        }
        while inner.wire_pos < inner.wire.len() {
            match direct.tcp.try_write(&inner.wire[inner.wire_pos..]) {
                Ok(0) => {
                    inner.closed = true;
                    inner.wire.clear();
                    inner.wire_pos = 0;
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                Ok(n) => inner.wire_pos += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    inner.closed = true;
                    inner.wire.clear();
                    inner.wire_pos = 0;
                    return Err(e);
                }
            }
        }
        if inner.wire_pos >= inner.wire.len() {
            inner.wire.clear();
            inner.wire_pos = 0;
            direct.backlog.writing.store(0, Ordering::Release);
            true
        } else {
            false
        }
    };
    if completed {
        return Ok(SealOutcome::Flushed);
    }
    flush_pending_wire(direct, false, fatal_rx).await?;
    {
        let _guard = direct.inner.lock().unwrap();
        direct.backlog.writing.store(0, Ordering::Release);
    }
    Ok(SealOutcome::Flushed)
}

async fn send_tx_key_update(
    direct: &FastTlsDirectTx,
    kconn_tx: &Mutex<KernelConn>,
    fatal_rx: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    struct RekeyGuard<'a>(&'a AtomicBool);
    impl Drop for RekeyGuard<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    // Establish exclusive rekey ownership BEFORE flushing or clearing `rekey_requested`, so no
    // concurrent DirectTx can slip in between flush completion and KeyUpdate serialization.
    direct.rekey_in_progress.store(true, Ordering::Release);
    let _rekey_guard = RekeyGuard(&direct.rekey_in_progress);

    loop {
        flush_pending_wire(direct, true, fatal_rx).await?;
        let mut inner = direct.inner.lock().unwrap();
        if inner.closed {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        // If a DirectTx acquired `inner` just before `rekey_in_progress` became visible and left
        // partial ciphertext, never discard it — loop and finish flushing first!
        if inner.wire_pos < inner.wire.len() {
            drop(inner);
            continue;
        }
        inner.wire.clear();
        inner.wire_pos = 0;
        // Clear any pending peer KeyUpdate(1) request under the same serialized rekey transition
        // right before emitting our KeyUpdate response.
        direct.rekey_requested.store(false, Ordering::Release);
        // RFC 8446 §4.6.3: Handshake(KeyUpdate=24, len=1, update_not_requested=0)
        const KEY_UPDATE_NOT_REQUESTED: [u8; 5] = [TLS_HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0];
        let DirectTxInner { cipher, wire, .. } = &mut *inner;
        cipher.seal_record(TLS_RECORD_HANDSHAKE, &KEY_UPDATE_NOT_REQUESTED, wire)?;
        let (seq, secrets) = kconn_tx
            .lock()
            .unwrap()
            .update_tx_secret()
            .map_err(|e| io::Error::other(format!("rustls update_tx_secret: {e}")))?;
        inner.cipher = TrafficCipher::from_secrets(seq, secrets)
            .map_err(|e| io::Error::other(e.to_string()))?;
        direct
            .backlog
            .direct_writing
            .store(inner.wire.len(), Ordering::Release);
        break;
    }
    flush_pending_wire(direct, true, fatal_rx).await
}

/// Zero-hop fast-TLS 1.3 receiver polled directly by `PeerSession` / lane loops on the same core
/// that injects decrypted GSO/IP frames into TUN, eliminating the RX `mpsc` channel hop, futex
/// wakeups, and multi-megabyte slab cache blowout.
pub(crate) struct FastTlsRx {
    tcp_rx: Arc<TcpStream>,
    peer_node_id: NodeId,
    is_client: bool,
    rx_cipher: TrafficCipher,
    kconn: Arc<Mutex<KernelConn>>,
    direct_tx: Arc<FastTlsDirectTx>,
    tx_rekey_notify: Arc<Notify>,
    rx_mtu: Arc<AtomicU16>,
    fatal_rx: watch::Receiver<bool>,
    fatal_tx: watch::Sender<bool>,
    cipher_buf: Vec<u8>,
    cipher_pos: usize,
    cipher_len: usize,
    slab_size: usize,
    slab: Arc<Vec<u8>>,
    plain_start: usize,
    plain_end: usize,
    retired: VecDeque<Arc<Vec<u8>>>,
    data_ranges: Vec<(usize, usize)>,
    /// Wire-ordered pending events `(event, wire_bytes)` so `Data -> Control -> Data` FIFO order
    /// is preserved strictly across single-turn extractions and handshake/compat helpers.
    pending_events: VecDeque<(TcpRxEvent, usize)>,
    pending_ctrl_count: usize,
    pending_ctrl_bytes: usize,
    pending_data_count: usize,
    pending_data_bytes: usize,
    post_hs_buf: Vec<u8>,
    consecutive_empty_records: usize,
    tcp_eof: bool,
    graceful_eof: bool,
    done: bool,
    yield_before_next: bool,
}

impl Drop for FastTlsRx {
    fn drop(&mut self) {
        if !self.graceful_eof {
            let _ = self.fatal_tx.send(true);
        }
    }
}

impl FastTlsRx {
    fn clear_pending(&mut self) {
        self.pending_events.clear();
        self.pending_ctrl_count = 0;
        self.pending_ctrl_bytes = 0;
        self.pending_data_count = 0;
        self.pending_data_bytes = 0;
    }

    fn pop_front_event(&mut self) -> Option<TcpRxEvent> {
        let (ev, bytes) = self.pending_events.pop_front()?;
        match &ev {
            TcpRxEvent::Control(_) => {
                self.pending_ctrl_count = self.pending_ctrl_count.saturating_sub(1);
                self.pending_ctrl_bytes = self.pending_ctrl_bytes.saturating_sub(bytes);
            }
            TcpRxEvent::Data(frames) => {
                self.pending_data_count = self.pending_data_count.saturating_sub(frames.len());
                self.pending_data_bytes = self.pending_data_bytes.saturating_sub(bytes);
            }
        }
        Some(ev)
    }

    fn pop_first_control(&mut self) -> Option<ControlMessage> {
        let pos = self
            .pending_events
            .iter()
            .position(|(ev, _)| matches!(ev, TcpRxEvent::Control(_)))?;
        let (ev, bytes) = self.pending_events.remove(pos)?;
        self.pending_ctrl_count = self.pending_ctrl_count.saturating_sub(1);
        self.pending_ctrl_bytes = self.pending_ctrl_bytes.saturating_sub(bytes);
        match ev {
            TcpRxEvent::Control(msg) => Some(msg),
            TcpRxEvent::Data(_) => unreachable!(),
        }
    }

    fn pop_first_data_frame(&mut self) -> Option<Bytes> {
        let pos = self
            .pending_events
            .iter()
            .position(|(ev, _)| matches!(ev, TcpRxEvent::Data(v) if !v.is_empty()))?;
        let (frame, empty) = {
            let (ev, bytes) = &mut self.pending_events[pos];
            let TcpRxEvent::Data(frames) = ev else {
                unreachable!()
            };
            let frame = frames.remove(0);
            let flen = frame.len();
            *bytes = bytes.saturating_sub(flen);
            self.pending_data_count = self.pending_data_count.saturating_sub(1);
            self.pending_data_bytes = self.pending_data_bytes.saturating_sub(flen);
            (frame, frames.is_empty())
        };
        if empty {
            self.pending_events.remove(pos);
        }
        Some(frame)
    }

    pub(crate) async fn wait_fatal(&mut self) {
        if *self.fatal_rx.borrow() {
            return;
        }
        let _ = self.fatal_rx.changed().await;
    }

    pub(crate) async fn recv_control(&mut self) -> Result<ControlMessage, TransportError> {
        loop {
            if self.pending_data_count > MAX_HANDSHAKE_PENDING_DATA
                || self.pending_data_bytes > MAX_HANDSHAKE_PENDING_BYTES
            {
                self.graceful_eof = false;
                self.done = true;
                self.clear_pending();
                let _ = self.fatal_tx.send(true);
                return Err(TransportError::Closed(
                    "unexpected data flood before control handshake".into(),
                ));
            }
            if let Some(msg) = self.pop_first_control() {
                return Ok(msg);
            }
            if self.done {
                return Err(TransportError::Closed("tcp control reader closed".into()));
            }
            if self.yield_before_next {
                self.yield_before_next = false;
                tokio::task::yield_now().await;
            }
            if !self.step_rx(RxPendingMode::ControlOnly).await {
                self.done = true;
                if self.pending_data_count > MAX_HANDSHAKE_PENDING_DATA
                    || self.pending_data_bytes > MAX_HANDSHAKE_PENDING_BYTES
                {
                    self.graceful_eof = false;
                    self.clear_pending();
                    let _ = self.fatal_tx.send(true);
                    return Err(TransportError::Closed(
                        "unexpected data flood before control handshake".into(),
                    ));
                }
                if let Some(msg) = self.pop_first_control() {
                    return Ok(msg);
                }
                return Err(TransportError::Closed("tcp control reader closed".into()));
            }
        }
    }

    pub(crate) async fn recv_data(&mut self) -> Option<Bytes> {
        loop {
            if self.pending_ctrl_count > CONTROL_QUEUE_CAP
                || self.pending_ctrl_bytes > MAX_PENDING_CONTROL_BYTES
            {
                self.graceful_eof = false;
                self.done = true;
                self.clear_pending();
                let _ = self.fatal_tx.send(true);
                return None;
            }
            if let Some(frame) = self.pop_first_data_frame() {
                return Some(frame);
            }
            if self.done {
                return None;
            }
            if self.yield_before_next {
                self.yield_before_next = false;
                tokio::task::yield_now().await;
            }
            if !self.step_rx(RxPendingMode::DataOnly).await {
                self.done = true;
                if self.pending_ctrl_count > CONTROL_QUEUE_CAP
                    || self.pending_ctrl_bytes > MAX_PENDING_CONTROL_BYTES
                {
                    self.graceful_eof = false;
                    self.clear_pending();
                    let _ = self.fatal_tx.send(true);
                    return None;
                }
                return self.pop_first_data_frame();
            }
        }
    }

    /// Cancel-safe single-event receive for direct dataplane loops.
    /// Strictly preserves wire FIFO order across control and data boundaries.
    pub(crate) async fn recv_event(&mut self) -> Option<TcpRxEvent> {
        loop {
            if let Some(ev) = self.pop_front_event() {
                return Some(ev);
            }
            if self.done {
                return None;
            }
            if self.yield_before_next {
                self.yield_before_next = false;
                tokio::task::yield_now().await;
            }
            if !self.step_rx(RxPendingMode::Any).await {
                self.done = true;
                return self.pop_front_event();
            }
        }
    }

    fn ensure_slab(&mut self, need: usize) {
        let tail_len = self.plain_end - self.plain_start;
        let unique = Arc::strong_count(&self.slab) == 1;
        if unique && tail_len == 0 && self.slab.len() >= need {
            self.plain_start = 0;
            self.plain_end = 0;
            return;
        }
        if unique && self.slab.len() - self.plain_end >= need {
            return;
        }
        if tail_len > 16 * 1024 && self.slab_size < READ_BUF_CAP * 2 {
            self.slab_size = READ_BUF_CAP * 2;
        }
        let target_len = self.slab_size.max(tail_len + need);
        let mut next = self
            .retired
            .iter()
            .rposition(|s| Arc::strong_count(s) == 1 && s.len() >= target_len)
            .and_then(|idx| self.retired.remove(idx))
            .unwrap_or_else(|| Arc::new(vec![0u8; target_len]));
        if tail_len > 0 {
            let dst = Arc::get_mut(&mut next).unwrap();
            dst[..tail_len].copy_from_slice(&self.slab[self.plain_start..self.plain_end]);
        }
        let old = std::mem::replace(&mut self.slab, next);
        while self.retired.len() >= MAX_RETIRED_SLABS {
            self.retired.pop_front();
        }
        self.retired.push_back(old);
        self.plain_start = 0;
        self.plain_end = tail_len;
    }

    /// Execute one read + decrypt + frame-extraction turn. Returns `true` to keep running or
    /// `false` on graceful close_notify / fatal error / TX cancellation.
    /// Every `.await` point is strictly cancel-safe.
    async fn step_rx(&mut self, mode: RxPendingMode) -> bool {
        if *self.fatal_rx.borrow() {
            self.graceful_eof = false;
            return false;
        }

        // Compact leftover ciphertext tail only if necessary.
        if self.cipher_pos == self.cipher_len {
            self.cipher_pos = 0;
            self.cipher_len = 0;
        } else if self.cipher_buf.len() - self.cipher_len < 64 * 1024 {
            let rem = self.cipher_len - self.cipher_pos;
            self.cipher_buf.copy_within(self.cipher_pos..self.cipher_len, 0);
            self.cipher_pos = 0;
            self.cipher_len = rem;
            if !self.tcp_eof
                && !has_complete_record(&self.cipher_buf[self.cipher_pos..self.cipher_len])
                && self.cipher_buf.len() - self.cipher_len < TLS_MAX_INNER_PLAINTEXT + 64
            {
                let new_cap = (self.cipher_buf.len() * 2).min(RX_CIPHER_MAX_CAP);
                if new_cap <= self.cipher_buf.len() {
                    debug!(peer_node_id = %self.peer_node_id, "fast-TLS RX cipher_buf cap reached");
                    self.graceful_eof = false;
                    let _ = self.fatal_tx.send(true);
                    return false;
                }
                self.cipher_buf.resize(new_cap, 0);
            }
        }

        // Drain available ciphertext from kernel socket unless EOF was already observed or
        // enough buffered ciphertext (~256 KiB, up to 4 GSO packets) is already waiting.
        let mut read_bytes = 0usize;
        let mut hard_err = false;
        if !self.tcp_eof && self.cipher_len - self.cipher_pos < 224 * 1024 {
            for _ in 0..8 {
                if self.cipher_buf.len() - self.cipher_len < 32 * 1024 {
                    break;
                }
                match self.tcp_rx.try_read(&mut self.cipher_buf[self.cipher_len..]) {
                    Ok(0) => {
                        self.tcp_eof = true;
                        break;
                    }
                    Ok(n) => {
                        self.cipher_len += n;
                        read_bytes += n;
                        if self.cipher_len - self.cipher_pos >= 224 * 1024 {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if has_complete_record(&self.cipher_buf[self.cipher_pos..self.cipher_len]) {
                            break;
                        }
                        let ok = tokio::select! {
                            biased;
                            _ = self.fatal_rx.changed() => false,
                            r = self.tcp_rx.readable() => r.is_ok(),
                        };
                        if !ok {
                            self.graceful_eof = false;
                            let _ = self.fatal_tx.send(true);
                            return false;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        debug!(peer_node_id = %self.peer_node_id, error = %e, "fast-TLS RX read error");
                        hard_err = true;
                        break;
                    }
                }
            }
        }

        // Decrypt up to MAX_RX_RECORDS_PER_TURN complete TLS 1.3 records directly into `slab`,
        // yielding early as soon as a complete 64 KiB GSO frame is ready so plaintext stays L2-hot
        // all the way into `write(tun)`.
        let mut records_this_turn = 0usize;
        let mut saw_close_notify = false;
        while records_this_turn < MAX_RX_RECORDS_PER_TURN
            && self.cipher_len - self.cipher_pos >= TLS_RECORD_HEADER_LEN
        {
            let hdr: [u8; 5] = self.cipher_buf[self.cipher_pos..self.cipher_pos + 5]
                .try_into()
                .unwrap();
            let rec_type = hdr[0];
            let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            // Post-handshake: only encrypted ApplicationData (0x17) records are valid,
            // and RFC 8446 §5.4 limits TLSInnerPlaintext to 2^14 + 1 bytes.
            if rec_type != TLS_RECORD_APPDATA
                || hdr[1] != 0x03
                || hdr[2] != 0x03
                || rec_len < 1 + TLS_AEAD_TAG_LEN
                || rec_len > TLS_MAX_INNER_PLAINTEXT + TLS_AEAD_TAG_LEN
            {
                debug!(peer_node_id = %self.peer_node_id, rec_type, rec_len, "invalid TLS 1.3 record header");
                hard_err = true;
                break;
            }
            if self.cipher_len - self.cipher_pos < TLS_RECORD_HEADER_LEN + rec_len {
                break;
            }
            let ct_len = rec_len - TLS_AEAD_TAG_LEN;
            self.ensure_slab(ct_len);
            let ct_start = self.cipher_pos + TLS_RECORD_HEADER_LEN;
            let tag_start = ct_start + ct_len;
            let out_slice =
                &mut Arc::get_mut(&mut self.slab).unwrap()[self.plain_end..self.plain_end + ct_len];
            match self.rx_cipher.open_record(
                hdr,
                &self.cipher_buf[ct_start..tag_start],
                &self.cipher_buf[tag_start..tag_start + TLS_AEAD_TAG_LEN],
                out_slice,
            ) {
                Ok((TLS_RECORD_APPDATA, payload_len)) => {
                    if !self.post_hs_buf.is_empty() {
                        debug!(peer_node_id = %self.peer_node_id, "interleaved appdata during fragmented post-handshake message");
                        hard_err = true;
                        break;
                    }
                    if payload_len == 0 {
                        self.consecutive_empty_records += 1;
                        if self.consecutive_empty_records > MAX_CONSECUTIVE_EMPTY_RECORDS {
                            debug!(peer_node_id = %self.peer_node_id, "excessive consecutive empty TLS 1.3 records");
                            hard_err = true;
                            break;
                        }
                    } else {
                        self.consecutive_empty_records = 0;
                        self.plain_end += payload_len;
                    }
                    self.cipher_pos = tag_start + TLS_AEAD_TAG_LEN;
                    records_this_turn += 1;
                    // Cap per-turn decrypted plaintext at ~224 KiB so the 256 KiB slab stays
                    // L3-resident while still coalescing 3-4 GSO frames per turn (fewer syscalls).
                    if self.plain_end - self.plain_start >= 224 * 1024 {
                        break;
                    }
                }
                Ok((TLS_RECORD_ALERT, payload_len)) => {
                    if !self.post_hs_buf.is_empty() {
                        debug!(peer_node_id = %self.peer_node_id, "interleaved alert during fragmented post-handshake message");
                        hard_err = true;
                        break;
                    }
                    let alert = &self.slab[self.plain_end..self.plain_end + payload_len];
                    self.cipher_pos = tag_start + TLS_AEAD_TAG_LEN;
                    // RFC 8446 §6.1: Alert is strictly 2 bytes; close_notify is [1, 0],
                    // and user_canceled [1, 90] is an ignorable warning before closure.
                    if alert == [TLS_ALERT_LEVEL_WARNING, TLS_ALERT_CLOSE_NOTIFY] {
                        saw_close_notify = true;
                        break;
                    } else if alert == [TLS_ALERT_LEVEL_WARNING, TLS_ALERT_USER_CANCELED] {
                        records_this_turn += 1;
                        self.consecutive_empty_records += 1;
                        if self.consecutive_empty_records > MAX_CONSECUTIVE_EMPTY_RECORDS {
                            debug!(peer_node_id = %self.peer_node_id, "excessive user_canceled / empty TLS 1.3 records");
                            hard_err = true;
                            break;
                        }
                    } else {
                        debug!(peer_node_id = %self.peer_node_id, ?alert, "fatal or malformed TLS 1.3 alert received");
                        hard_err = true;
                        break;
                    }
                }
                Ok((TLS_RECORD_HANDSHAKE, payload_len)) => {
                    let hs = self.slab[self.plain_end..self.plain_end + payload_len].to_vec();
                    self.cipher_pos = tag_start + TLS_AEAD_TAG_LEN;
                    records_this_turn += 1;
                    self.consecutive_empty_records = 0;
                    if let Err(e) = handle_rx_handshake_record(
                        &hs,
                        &mut self.post_hs_buf,
                        self.is_client,
                        &mut self.rx_cipher,
                        &self.kconn,
                        Some(&self.direct_tx.inner),
                        &self.direct_tx.rekey_requested,
                        &self.tx_rekey_notify,
                    ) {
                        debug!(peer_node_id = %self.peer_node_id, error = %e, "fast-TLS RX handshake error");
                        hard_err = true;
                        break;
                    }
                }
                Ok((other, _)) => {
                    debug!(peer_node_id = %self.peer_node_id, other, "unexpected TLS 1.3 inner content type");
                    hard_err = true;
                    break;
                }
                Err(e) => {
                    debug!(peer_node_id = %self.peer_node_id, error = %e, "fast-TLS RX decrypt error");
                    hard_err = true;
                    break;
                }
            }
        }

        if hard_err {
            // RFC 8446 §6.2: terminate immediately on fatal TLS errors and propagate to TX.
            self.graceful_eof = false;
            self.clear_pending();
            let _ = self.fatal_tx.send(true);
            return false;
        }

        if self.plain_end > self.plain_start
            && !extract_slab_frames(
                &self.slab,
                &mut self.plain_start,
                &mut self.plain_end,
                &self.rx_mtu,
                self.peer_node_id,
                mode,
                &mut self.data_ranges,
                &mut self.pending_events,
                &mut self.pending_ctrl_count,
                &mut self.pending_ctrl_bytes,
                &mut self.pending_data_count,
                &mut self.pending_data_bytes,
            )
        {
            self.graceful_eof = false;
            self.clear_pending();
            let _ = self.fatal_tx.send(true);
            return false;
        }

        if saw_close_notify {
            // Authenticated closure is only clean if no partial mesh frame or trailing
            // post-handshake bytes remain unconsumed.
            self.graceful_eof = self.plain_start == self.plain_end && self.post_hs_buf.is_empty();
            if !self.graceful_eof {
                let _ = self.fatal_tx.send(true);
            }
            return false;
        }

        if self.tcp_eof && !has_complete_record(&self.cipher_buf[self.cipher_pos..self.cipher_len]) {
            // Unauthenticated raw TCP EOF without close_notify (after exhausting all buffered
            // complete records) is a truncation/unclean close.
            debug!(peer_node_id = %self.peer_node_id, "fast-TLS RX unexpected EOF without close_notify");
            self.graceful_eof = false;
            let _ = self.fatal_tx.send(true);
            return false;
        }

        if records_this_turn >= MAX_RX_RECORDS_PER_TURN {
            self.yield_before_next = true;
        } else if !self.tcp_eof
            && read_bytes == 0
            && records_this_turn == 0
            && !has_complete_record(&self.cipher_buf[self.cipher_pos..self.cipher_len])
        {
            let ok = tokio::select! {
                biased;
                _ = self.fatal_rx.changed() => false,
                r = self.tcp_rx.readable() => r.is_ok(),
            };
            if !ok {
                self.graceful_eof = false;
                let _ = self.fatal_tx.send(true);
                return false;
            }
        }

        true
    }
}

/// Compatibility bridge for `TcpPeerConn::split()` (channel-based `TcpPeerReceiver`).
pub(crate) fn spawn_rx_bridge(
    mut rx: FastTlsRx,
) -> (mpsc::Receiver<ControlMessage>, TcpDataReceiver) {
    let (ctrl_in_tx, ctrl_rx) = mpsc::channel::<ControlMessage>(CONTROL_QUEUE_CAP);
    let (data_in_tx, batches) = mpsc::channel::<Vec<Bytes>>(RX_BATCH_CHANNEL_CAP);
    let mut fatal_rx = rx.fatal_rx.clone();
    let fatal_tx = rx.fatal_tx.clone();
    tokio::spawn(async move {
        let drive = async {
            while let Some(ev) = rx.recv_event().await {
                match ev {
                    TcpRxEvent::Control(msg) => {
                        if ctrl_in_tx.send(msg).await.is_err() {
                            rx.graceful_eof = false;
                            return;
                        }
                    }
                    TcpRxEvent::Data(frames) => {
                        for chunk in frames.chunks(READ_BATCH_FRAMES) {
                            if data_in_tx.send(chunk.to_vec()).await.is_err() {
                                rx.graceful_eof = false;
                                return;
                            }
                        }
                    }
                }
            }
        };
        tokio::select! {
            biased;
            _ = fatal_rx.changed() => { let _ = fatal_tx.send(true); }
            _ = data_in_tx.closed() => { let _ = fatal_tx.send(true); }
            _ = ctrl_in_tx.closed() => { let _ = fatal_tx.send(true); }
            _ = drive => {}
        }
    });
    (
        ctrl_rx,
        TcpDataReceiver {
            batches,
            pending: Default::default(),
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn spawn_fast_tls_driver(
    stream: TcpStream,
    kconn: KernelConn,
    tx_cipher: TrafficCipher,
    rx_cipher: TrafficCipher,
    peer_node_id: NodeId,
    negotiated_kx: Option<String>,
    max_inner_mtu: u16,
    rekey_threshold_override: Option<u64>,
) -> TcpPeerConn {
    let is_client = kconn.is_client();
    let rekey_threshold = rekey_threshold_override
        .unwrap_or_else(|| (kconn.confidentiality_limit() / 2).clamp(1, 1 << 23));
    #[cfg(target_os = "linux")]
    let socket = SockRef::from(&stream).try_clone().ok().map(Arc::new);
    let tcp = Arc::new(stream);
    let kconn = Arc::new(Mutex::new(kconn));

    let backlog = Arc::new(Backlog {
        #[cfg(target_os = "linux")]
        socket: socket.as_ref().map(Arc::downgrade).unwrap_or_default(),
        pool: Default::default(),
        gso: Default::default(),
        slots: Semaphore::new(DATA_QUEUE_CAP),
        bytes: AtomicUsize::new(0),
        writing: AtomicUsize::new(0),
        direct_writing: AtomicUsize::new(0),
        ctrl_pending: AtomicUsize::new(0),
        publish_state: AtomicUsize::new(0),
        fast_mode: AtomicBool::new(false),
        #[cfg(target_os = "linux")]
        applied_fast_lowat: Mutex::new(None),
    });

    let (ctrl_tx, control) = mpsc::channel(CONTROL_QUEUE_CAP);
    let (tx, data) = mpsc::channel(DATA_QUEUE_CAP);
    let data_tx = DataTx {
        tx,
        backlog: backlog.clone(),
        _alive: None,
    };
    let shared_mtu = Arc::new(AtomicU16::new(max_inner_mtu));

    // Only FATAL failures (or consumer dropping RX early) broadcast on `fatal_tx`;
    // graceful TLS half-close (`close_notify`) keeps the opposite direction running.
    let (fatal_tx, mut fatal_rx_tx) = watch::channel(false);
    let fatal_rx_for_rx = fatal_tx.subscribe();
    let tx_rekey_requested = Arc::new(AtomicBool::new(false));
    let tx_rekey_notify = Arc::new(Notify::new());
    let flush_notify = Arc::new(Notify::new());

    let direct_tx = Arc::new(FastTlsDirectTx {
        tcp: tcp.clone(),
        inner: Mutex::new(DirectTxInner {
            cipher: tx_cipher,
            wire: Vec::with_capacity(TX_CIPHER_INITIAL_CAP),
            wire_pos: 0,
            scratch: Vec::with_capacity(TX_SCRATCH_INITIAL_CAP),
            closed: false,
        }),
        rekey_requested: tx_rekey_requested.clone(),
        rekey_in_progress: AtomicBool::new(false),
        rekey_threshold,
        flush_notify: flush_notify.clone(),
        fatal_tx: fatal_tx.clone(),
        fatal_rx: fatal_tx.subscribe(),
        backlog: backlog.clone(),
    });

    // Background TX driver task: handles backpressure flushes left by direct TX, queued control
    // & data batches, RFC 8446 KeyUpdate, and graceful close_notify half-close.
    {
        let direct = direct_tx.clone();
        let kconn_tx = kconn.clone();
        let fatal_tx_from_tx = fatal_tx.clone();
        let rekey_req = tx_rekey_requested.clone();
        let rekey_not = tx_rekey_notify.clone();
        let flush_not = flush_notify.clone();
        let mut writer = FrameWriter::new(control, data, shared_mtu.clone(), backlog.clone());
        #[cfg(target_os = "linux")]
        let _socket_guard = socket;
        tokio::spawn(async move {
            #[cfg(target_os = "linux")]
            let _keep_socket = _socket_guard;
            let mut clean_eof = false;
            loop {
                if *fatal_rx_tx.borrow() {
                    break;
                }
                if direct.backlog.direct_writing.load(Ordering::Acquire) > 0 {
                    if let Err(e) = flush_pending_wire(&direct, true, &mut fatal_rx_tx).await {
                        debug!(%peer_node_id, error = %e, "fast-TLS TX direct flush failed");
                        break;
                    }
                }
                let seq_needs_rekey = {
                    let inner = direct.inner.lock().unwrap();
                    inner.closed || inner.cipher.seq >= rekey_threshold
                };
                if rekey_req.load(Ordering::Acquire) || seq_needs_rekey {
                    if let Err(e) = send_tx_key_update(&direct, &kconn_tx, &mut fatal_rx_tx).await {
                        debug!(%peer_node_id, error = %e, "fast-TLS TX KeyUpdate failed");
                        break;
                    }
                }

                let fill = tokio::select! {
                    biased;
                    _ = fatal_rx_tx.changed() => break,
                    _ = flush_not.notified() => continue,
                    _ = rekey_not.notified() => continue,
                    res = poll_fn(|cx| writer.fill_batch(cx)) => res,
                };
                match fill {
                    FillBatch::Ready => {}
                    FillBatch::Closed => {
                        clean_eof = true;
                        break;
                    }
                    FillBatch::InvalidFrame => {
                        debug!(%peer_node_id, "fast-TLS TX rejected invalid outbound frame");
                        break;
                    }
                }

                // Always drain any partial direct-TX ciphertext first to preserve strict FIFO.
                if let Err(e) = flush_pending_wire(&direct, true, &mut fatal_rx_tx).await {
                    debug!(%peer_node_id, error = %e, "fast-TLS TX pre-batch flush failed");
                    break;
                }

                // Serialize peer-requested KeyUpdate(1) AND confidentiality limit UNDER
                // `direct.inner` lock inside `seal_and_flush_writer_batch` (RFC 8446 §4.6.3):
                // if a KeyUpdate(1) arrives right before sealing begins, `writer` stays intact,
                // we emit `KeyUpdate(0)` + rotate keys, and then seal `writer` under the new key!
                let mut batch_failed = false;
                loop {
                    match seal_and_flush_writer_batch(&direct, &mut writer, &mut fatal_rx_tx).await
                    {
                        Ok(SealOutcome::Flushed) => break,
                        Ok(SealOutcome::NeedRekey) => {
                            if let Err(e) =
                                send_tx_key_update(&direct, &kconn_tx, &mut fatal_rx_tx).await
                            {
                                debug!(%peer_node_id, error = %e, "fast-TLS TX pre-batch KeyUpdate failed");
                                batch_failed = true;
                                break;
                            }
                        }
                        Err(e) => {
                            debug!(%peer_node_id, error = %e, "fast-TLS TX batch write failed");
                            batch_failed = true;
                            break;
                        }
                    }
                }
                if batch_failed {
                    break;
                }
            }

            if clean_eof && !*fatal_rx_tx.borrow() {
                // Drain any final direct-TX partial write before sealing close_notify, re-checking
                // under `direct.inner` lock so no concurrent partial ciphertext is ever discarded.
                let close_bytes = loop {
                    if flush_pending_wire(&direct, true, &mut fatal_rx_tx)
                        .await
                        .is_err()
                    {
                        break None;
                    }
                    let mut inner = direct.inner.lock().unwrap();
                    if inner.closed {
                        break None;
                    }
                    if inner.wire_pos < inner.wire.len() {
                        drop(inner);
                        continue;
                    }
                    inner.closed = true;
                    let mut close_wire = Vec::with_capacity(64);
                    break inner
                        .cipher
                        .seal_record(
                            TLS_RECORD_ALERT,
                            &[TLS_ALERT_LEVEL_WARNING, TLS_ALERT_CLOSE_NOTIFY],
                            &mut close_wire,
                        )
                        .ok()
                        .map(|()| close_wire);
                };
                if let Some(close_wire) = close_bytes {
                    let sent_close = tokio::time::timeout(
                        CLOSE_NOTIFY_TIMEOUT,
                        write_all_cancelable(&direct.tcp, &close_wire, &mut fatal_rx_tx),
                    )
                    .await
                    .is_ok_and(|r| r.is_ok());
                    if sent_close {
                        let _ = SockRef::from(&*direct.tcp).shutdown(std::net::Shutdown::Write);
                    } else {
                        debug!(%peer_node_id, "fast-TLS TX failed to transmit complete close_notify");
                        let _ = fatal_tx_from_tx.send(true);
                    }
                } else {
                    let _ = fatal_tx_from_tx.send(true);
                }
            } else {
                {
                    let mut inner = direct.inner.lock().unwrap();
                    inner.closed = true;
                    inner.wire.clear();
                    inner.wire_pos = 0;
                }
                let _ = fatal_tx_from_tx.send(true);
            }
            writer.backlog.writing.store(0, Ordering::Release);
            writer.backlog.direct_writing.store(0, Ordering::Release);
        });
    }

    let rx = Box::new(FastTlsRx {
        tcp_rx: tcp,
        peer_node_id,
        is_client,
        rx_cipher,
        kconn,
        direct_tx: direct_tx.clone(),
        tx_rekey_notify,
        rx_mtu: shared_mtu.clone(),
        fatal_rx: fatal_rx_for_rx,
        fatal_tx,
        cipher_buf: vec![0u8; RX_CIPHER_INITIAL_CAP],
        cipher_pos: 0,
        cipher_len: 0,
        slab_size: RX_SLAB_INITIAL_CAP,
        slab: Arc::new(vec![0u8; RX_SLAB_INITIAL_CAP]),
        plain_start: 0,
        plain_end: 0,
        retired: VecDeque::with_capacity(MAX_RETIRED_SLABS),
        data_ranges: Vec::with_capacity(64),
        pending_events: VecDeque::with_capacity(16),
        pending_ctrl_count: 0,
        pending_ctrl_bytes: 0,
        pending_data_count: 0,
        pending_data_bytes: 0,
        post_hs_buf: Vec::new(),
        consecutive_empty_records: 0,
        tcp_eof: false,
        graceful_eof: false,
        done: false,
        yield_before_next: false,
    });

    TcpPeerConn {
        dial: None,
        peer_node_id,
        negotiated_kx,
        max_inner_mtu: shared_mtu,
        ctrl_tx,
        data_tx,
        rx: TcpPeerRx::FastTls(rx),
        backlog,
        direct_tx: Some(direct_tx),
        fast_tls: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ALPN_MESH_DATA, NetworkCa, accept_tls_stream, build_client_config,
        build_client_config_with_provider, build_server_config,
        classic_only_crypto_provider_for_test, connect_tls_stream, node_dns_name,
    };
    use mesh_protocol::{
        DEFAULT_INNER_MTU, DataHeader, DeviceIdentity, ProbePing, decode_data_frame,
        encode_data_datagram,
    };

    async fn make_fast_tls_pair(
        bind_addr: &str,
        client_rekey_override: Option<u64>,
        server_rekey_override: Option<u64>,
    ) -> Option<(TcpPeerConn, TcpPeerConn, NodeId, NodeId)> {
        let ca = NetworkCa::generate("fast-tls-pair").unwrap();
        let a = DeviceIdentity::from_secret_bytes([21; 32]);
        let b = DeviceIdentity::from_secret_bytes([22; 32]);
        let server_cfg =
            build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
        let client_cfg =
            build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();
        let listener = tokio::net::TcpListener::bind(bind_addr).await.ok()?;
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut conn = UnbufferedServerConnection::new(server_cfg).unwrap();
            drive_unbuffered_handshake!(s, conn, "server").unwrap();
            let kx = conn
                .negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name()));
            let leaf = conn.peer_certificates().unwrap()[0].clone();
            let peer_id = extract_node_id_from_cert_der(leaf.as_ref()).unwrap();
            let (sec, kconn) = conn.dangerous_into_kernel_connection().unwrap();
            let tx = TrafficCipher::from_secrets(sec.tx.0, sec.tx.1).unwrap();
            let rx = TrafficCipher::from_secrets(sec.rx.0, sec.rx.1).unwrap();
            spawn_fast_tls_driver(
                s,
                KernelConn::Server(kconn),
                tx,
                rx,
                peer_id,
                kx,
                DEFAULT_INNER_MTU,
                server_rekey_override,
            )
        });

        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut c_conn = UnbufferedClientConnection::new(
            client_cfg,
            server_name_for_node(&b.node_id()).unwrap(),
        )
        .unwrap();
        drive_unbuffered_handshake!(c, c_conn, "client").unwrap();
        let kx = c_conn
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()));
        let (sec, kconn) = c_conn.dangerous_into_kernel_connection().unwrap();
        let tx = TrafficCipher::from_secrets(sec.tx.0, sec.tx.1).unwrap();
        let rx = TrafficCipher::from_secrets(sec.rx.0, sec.rx.1).unwrap();
        let cli = spawn_fast_tls_driver(
            c,
            KernelConn::Client(kconn),
            tx,
            rx,
            b.node_id(),
            kx,
            DEFAULT_INNER_MTU,
            client_rekey_override,
        );
        let srv = srv_task.await.unwrap();
        Some((cli, srv, a.node_id(), b.node_id()))
    }

    #[tokio::test]
    async fn fast_tls_roundtrip_v4_v6_and_gso() {
        for bind_addr in ["127.0.0.1:0", "[::1]:0"] {
            let Some((cli, srv, _, _)) = make_fast_tls_pair(bind_addr, None, None).await else {
                continue;
            };
            assert!(cli.is_fast_tls());
            assert!(srv.is_fast_tls());
            assert_eq!(cli.negotiated_kx(), Some("X25519MLKEM768"));
            assert_eq!(srv.negotiated_kx(), Some("X25519MLKEM768"));

            let (a_tx, mut a_rx) = cli.split();
            let (b_tx, mut b_rx) = srv.split();

            let payload = vec![0x45u8; 1280];
            let frame = encode_data_datagram(
                &DataHeader::new(0, 100, 7, 1),
                &payload,
                DEFAULT_INNER_MTU,
            )
            .unwrap();
            a_tx.try_send_data(frame).unwrap();
            a_tx.send_control(&ControlMessage::ProbePing(ProbePing {
                probe_id: 9,
                tx_mono_us: 123,
            }))
            .await
            .unwrap();
            b_tx.send_control(&ControlMessage::ProbePing(ProbePing {
                probe_id: 10,
                tx_mono_us: 456,
            }))
            .await
            .unwrap();

            let got = b_rx.data_rx.recv().await.unwrap();
            let (hdr, body) = decode_data_frame(&got, DEFAULT_INNER_MTU).unwrap();
            assert_eq!(hdr.packet_seq, 100);
            assert_eq!(body, payload.as_slice());
            assert!(matches!(
                b_rx.ctrl_rx.recv().await,
                Some(ControlMessage::ProbePing(ProbePing { probe_id: 9, .. }))
            ));
            assert!(matches!(
                a_rx.ctrl_rx.recv().await,
                Some(ControlMessage::ProbePing(ProbePing { probe_id: 10, .. }))
            ));
        }
    }

    #[tokio::test]
    async fn fast_tls_interoperates_bidirectionally_with_tokio_rustls() {
        let ca = NetworkCa::generate("fast-tls-interop").unwrap();
        let a = DeviceIdentity::from_secret_bytes([31; 32]);
        let b = DeviceIdentity::from_secret_bytes([32; 32]);
        let server_cfg =
            build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
        let client_cfg =
            build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();

        // Case 1: fast-TLS client <-> tokio_rustls server
        {
            let std_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = std_listener.local_addr().unwrap();
            let srv_cfg = server_cfg.clone();
            let srv_task = tokio::spawn(async move {
                let (s, _) = std_listener.accept().await.unwrap();
                accept_tls_stream(s, srv_cfg, DEFAULT_INNER_MTU)
                    .await
                    .unwrap()
            });
            let raw = TcpStream::connect(addr).await.unwrap();
            let cli =
                connect_tcp_fast_tls(raw, b.node_id(), client_cfg.clone(), DEFAULT_INNER_MTU)
                    .await
                    .unwrap();
            let srv = srv_task.await.unwrap();
            assert!(cli.is_fast_tls());
            assert!(!srv.is_fast_tls());

            let (a_tx, mut a_rx) = cli.split();
            let (b_tx, mut b_rx) = srv.split();
            for seq in 0..128u64 {
                let f = encode_data_datagram(
                    &DataHeader::new(0, seq, 1, seq),
                    &[seq as u8; 1100],
                    DEFAULT_INNER_MTU,
                )
                .unwrap();
                a_tx.try_send_data(f.clone()).unwrap();
                b_tx.try_send_data(f).unwrap();
            }
            for seq in 0..128u64 {
                let f1 = b_rx.data_rx.recv().await.unwrap();
                let f2 = a_rx.data_rx.recv().await.unwrap();
                assert_eq!(
                    decode_data_frame(&f1, DEFAULT_INNER_MTU)
                        .unwrap()
                        .0
                        .packet_seq,
                    seq
                );
                assert_eq!(
                    decode_data_frame(&f2, DEFAULT_INNER_MTU)
                        .unwrap()
                        .0
                        .packet_seq,
                    seq
                );
            }
        }

        // Case 2: tokio_rustls client <-> fast-TLS server
        {
            let std_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = std_listener.local_addr().unwrap();
            let srv_task = tokio::spawn(async move {
                let (s, _) = std_listener.accept().await.unwrap();
                accept_tcp_fast_tls(s, server_cfg, DEFAULT_INNER_MTU)
                    .await
                    .unwrap()
            });
            let raw = TcpStream::connect(addr).await.unwrap();
            let cli = connect_tls_stream(raw, b.node_id(), client_cfg, DEFAULT_INNER_MTU)
                .await
                .unwrap();
            let srv = srv_task.await.unwrap();
            assert!(!cli.is_fast_tls());
            assert!(srv.is_fast_tls());

            let (a_tx, mut a_rx) = cli.split();
            let (b_tx, mut b_rx) = srv.split();
            for seq in 0..128u64 {
                let f = encode_data_datagram(
                    &DataHeader::new(0, seq, 1, seq),
                    &[seq as u8; 1100],
                    DEFAULT_INNER_MTU,
                )
                .unwrap();
                a_tx.try_send_data(f.clone()).unwrap();
                b_tx.try_send_data(f).unwrap();
            }
            for seq in 0..128u64 {
                let f1 = b_rx.data_rx.recv().await.unwrap();
                let f2 = a_rx.data_rx.recv().await.unwrap();
                assert_eq!(
                    decode_data_frame(&f1, DEFAULT_INNER_MTU)
                        .unwrap()
                        .0
                        .packet_seq,
                    seq
                );
                assert_eq!(
                    decode_data_frame(&f2, DEFAULT_INNER_MTU)
                        .unwrap()
                        .0
                        .packet_seq,
                    seq
                );
            }
        }
    }

    /// Exercises the ACTUAL production driver's automatic confidentiality-limit KeyUpdate
    /// across multiple rotations in both directions!
    #[tokio::test]
    async fn fast_tls_driver_automatic_key_update_rotations() {
        let (cli, srv, _, _) = make_fast_tls_pair("127.0.0.1:0", Some(4), Some(4))
            .await
            .unwrap();
        let (a_tx, mut a_rx) = cli.split();
        let (b_tx, mut b_rx) = srv.split();

        let total = 200u64;
        let send_a = async {
            for seq in 0..total {
                let f = encode_data_datagram(
                    &DataHeader::new(0, seq, 1, seq),
                    &[(seq & 0xff) as u8; 1200],
                    DEFAULT_INNER_MTU,
                )
                .unwrap();
                a_tx.data_tx.send(f).await.unwrap();
            }
        };
        let send_b = async {
            for seq in 0..total {
                let f = encode_data_datagram(
                    &DataHeader::new(0, seq, 2, seq),
                    &[((seq + 7) & 0xff) as u8; 1200],
                    DEFAULT_INNER_MTU,
                )
                .unwrap();
                b_tx.data_tx.send(f).await.unwrap();
            }
        };
        let recv_b = async {
            for seq in 0..total {
                let got = b_rx.data_rx.recv().await.unwrap();
                let (hdr, body) = decode_data_frame(&got, DEFAULT_INNER_MTU).unwrap();
                assert_eq!(hdr.packet_seq, seq);
                assert_eq!(body[0], (seq & 0xff) as u8);
            }
        };
        let recv_a = async {
            for seq in 0..total {
                let got = a_rx.data_rx.recv().await.unwrap();
                let (hdr, body) = decode_data_frame(&got, DEFAULT_INNER_MTU).unwrap();
                assert_eq!(hdr.packet_seq, seq);
                assert_eq!(body[0], ((seq + 7) & 0xff) as u8);
            }
        };

        tokio::time::timeout(
            Duration::from_secs(10),
            async { tokio::join!(send_a, send_b, recv_a, recv_b) },
        )
        .await
        .unwrap();
    }

    /// P1-2, P1-3, P1-4: dropping sender after enqueuing data drains ALL accepted frames,
    /// sends complete close_notify, and preserves the opposite direction's half-close responses.
    #[tokio::test]
    async fn fast_tls_half_close_drains_outbound_and_preserves_opposite_direction() {
        let (cli, srv, _, _) = make_fast_tls_pair("127.0.0.1:0", None, None)
            .await
            .unwrap();
        let (a_tx, mut a_rx) = cli.split();
        let (b_tx, mut b_rx) = srv.split();

        for seq in 0..64u64 {
            let f = encode_data_datagram(
                &DataHeader::new(0, seq, 1, seq),
                &[seq as u8; 1000],
                DEFAULT_INNER_MTU,
            )
            .unwrap();
            a_tx.try_send_data(f).unwrap();
        }
        // Immediately drop `a_tx` (both control and data channels close while 64 frames are queued!).
        drop(a_tx);

        // Server MUST receive all 64 frames cleanly, then observe clean EOF (None).
        tokio::time::timeout(Duration::from_secs(5), async {
            for seq in 0..64u64 {
                let got = b_rx.data_rx.recv().await.expect("missing drained frame");
                let (hdr, _) = decode_data_frame(&got, DEFAULT_INNER_MTU).unwrap();
                assert_eq!(hdr.packet_seq, seq);
            }
            assert!(b_rx.data_rx.recv().await.is_none());
            assert!(b_rx.ctrl_rx.recv().await.is_none());

            // Opposite direction (B -> A) MUST still work after B received A's close_notify!
            let reply = encode_data_datagram(
                &DataHeader::new(0, 999, 2, 0),
                &[0xaa; 200],
                DEFAULT_INNER_MTU,
            )
            .unwrap();
            b_tx.try_send_data(reply).unwrap();
            drop(b_tx);

            let got_reply = a_rx
                .data_rx
                .recv()
                .await
                .expect("half-closed peer reply lost");
            assert_eq!(
                decode_data_frame(&got_reply, DEFAULT_INNER_MTU)
                    .unwrap()
                    .0
                    .packet_seq,
                999
            );
            assert!(a_rx.data_rx.recv().await.is_none());
        })
        .await
        .unwrap();
    }

    /// P1-1 + P2-7: TX fatal error (oversized/invalid outbound frame) cancels a backpressured RX
    /// task AND reconciles abandoned queue accounting to zero.
    #[tokio::test]
    async fn fast_tls_tx_fatal_cancels_backpressured_rx_and_reconciles_backlog() {
        let (cli, srv, _, _) = make_fast_tls_pair("127.0.0.1:0", None, None)
            .await
            .unwrap();
        let (a_tx, mut a_rx) = cli.split();
        let (b_tx, b_rx) = srv.split();

        // Saturate a_rx's inbound data channel by flooding from b_tx without reading a_rx.
        let payload = vec![0x55u8; 1000];
        let mut seq = 0u64;
        while a_rx.data_rx.batches.capacity() > 0 && seq < 4096 {
            let f = encode_data_datagram(&DataHeader::new(0, seq, 1, seq), &payload, DEFAULT_INNER_MTU)
                .unwrap();
            let _ = b_tx.data_tx.send(f).await;
            seq += 1;
            if seq % 32 == 0 {
                tokio::task::yield_now().await;
            }
        }
        assert_eq!(a_rx.data_rx.batches.capacity(), 0);

        // Trigger a fatal TX error on A via an empty (invalid) frame, followed by valid queued
        // items that will be abandoned when the writer exits.
        a_tx.try_send_data(Bytes::new()).unwrap();
        for extra in 0..16u64 {
            let f = encode_data_datagram(
                &DataHeader::new(0, 10_000 + extra, 1, 10_000 + extra),
                &[0xaa; 600],
                DEFAULT_INNER_MTU,
            )
            .unwrap();
            let _ = a_tx.try_send_data(f);
        }

        // A's backpressured RX task MUST be cancelled promptly (closing ctrl_rx) even though
        // a_rx.data_rx is still full and un-drained!
        tokio::time::timeout(Duration::from_secs(3), async {
            while a_rx.ctrl_rx.recv().await.is_some() {}
        })
        .await
        .expect("backpressured RX task did not exit after fatal TX error");

        // Both buffered_bytes and queue_len_approx MUST reconcile to 0 after writer termination.
        assert_eq!(a_tx.buffered_bytes(), 0);
        assert_eq!(a_tx.queue_len_approx(), 0);
        // Drain b_rx cleanly so task exits.
        drop(b_tx);
        drop(b_rx.data_rx);
    }

    /// P1-A (re-review): TCP EOF arriving with >64 buffered complete TLS records plus close_notify
    /// must drain ALL records across turns and still classify closure as graceful half-close.
    #[tokio::test]
    async fn fast_tls_eof_drains_over_64_buffered_records_and_close_notify() {
        let ca = NetworkCa::generate("fast-tls-eof-burst").unwrap();
        let a = DeviceIdentity::from_secret_bytes([71; 32]);
        let b = DeviceIdentity::from_secret_bytes([72; 32]);
        let server_cfg =
            build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
        let client_cfg =
            build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            accept_tcp_fast_tls(s, server_cfg, DEFAULT_INNER_MTU)
                .await
                .unwrap()
        });

        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut conn = UnbufferedClientConnection::new(
            client_cfg,
            rustls::pki_types::ServerName::try_from(node_dns_name(&b.node_id())).unwrap(),
        )
        .unwrap();
        drive_unbuffered_handshake!(c, conn, "client").unwrap();
        let (sec, _kconn) = conn.dangerous_into_kernel_connection().unwrap();
        let mut c_tx = TrafficCipher::from_secrets(sec.tx.0, sec.tx.1).unwrap();
        let mut c_rx = TrafficCipher::from_secrets(sec.rx.0, sec.rx.1).unwrap();

        let srv = srv_task.await.unwrap();
        let (srv_tx, mut srv_rx) = srv.split();

        // Pack 75 distinct TLS 1.3 appdata records + user_canceled warning + close_notify into one
        // contiguous buffer and immediately half-close client TX (TCP FIN) so server reads all 77
        // records + EOF before draining across the 64-record per-turn cap.
        let mut wire = Vec::with_capacity(64 * 1024);
        let total = 75u64;
        for seq in 0..total {
            let frame = encode_data_datagram(
                &DataHeader::new(0, seq, 1, seq),
                &[(seq & 0xff) as u8; 64],
                DEFAULT_INNER_MTU,
            )
            .unwrap();
            let mut framed = Vec::with_capacity(2 + frame.len());
            framed.extend_from_slice(&(frame.len() as u16).to_be_bytes());
            framed.extend_from_slice(&frame);
            c_tx.seal_record(TLS_RECORD_APPDATA, &framed, &mut wire)
                .unwrap();
        }
        // RFC 8446 §6.1: ignorable user_canceled warning before close_notify.
        c_tx.seal_record(
            TLS_RECORD_ALERT,
            &[TLS_ALERT_LEVEL_WARNING, TLS_ALERT_USER_CANCELED],
            &mut wire,
        )
        .unwrap();
        c_tx.seal_record(
            TLS_RECORD_ALERT,
            &[TLS_ALERT_LEVEL_WARNING, TLS_ALERT_CLOSE_NOTIFY],
            &mut wire,
        )
        .unwrap();
        c.write_all(&wire).await.unwrap();
        socket2::SockRef::from(&c)
            .shutdown(std::net::Shutdown::Write)
            .unwrap();

        // Verify server delivers all 75 frames cleanly across turns and closes RX gracefully.
        tokio::time::timeout(Duration::from_secs(5), async {
            for seq in 0..total {
                let got = srv_rx
                    .data_rx
                    .recv()
                    .await
                    .expect("buffered record dropped at TCP EOF");
                let (hdr, body) = decode_data_frame(&got, DEFAULT_INNER_MTU).unwrap();
                assert_eq!(hdr.packet_seq, seq);
                assert_eq!(body[0], (seq & 0xff) as u8);
            }
            assert!(srv_rx.data_rx.recv().await.is_none());

            // Opposite TX direction on server MUST remain alive after graceful half-close!
            let reply = encode_data_datagram(
                &DataHeader::new(0, 777, 2, 777),
                b"still-open-after-eof-burst",
                DEFAULT_INNER_MTU,
            )
            .unwrap();
            srv_tx.data_tx.send(reply).await.unwrap();
            let mut hdr = [0u8; 5];
            c.read_exact(&mut hdr).await.unwrap();
            let rlen = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            let mut ct_tag = vec![0u8; rlen];
            c.read_exact(&mut ct_tag).await.unwrap();
            let ct_len = rlen - TLS_AEAD_TAG_LEN;
            let mut plain = vec![0u8; ct_len];
            let (ty, n) = c_rx
                .open_record(hdr, &ct_tag[..ct_len], &ct_tag[ct_len..], &mut plain)
                .unwrap();
            assert_eq!(ty, TLS_RECORD_APPDATA);
            let flen = usize::from(u16::from_be_bytes([plain[0], plain[1]]));
            assert_eq!(2 + flen, n);
            let (rh, rb) = decode_data_frame(&plain[2..2 + flen], DEFAULT_INNER_MTU).unwrap();
            assert_eq!(rh.packet_seq, 777);
            assert_eq!(rb, b"still-open-after-eof-burst");
        })
        .await
        .unwrap();
    }

    /// P1-B (re-review): fatal RX TLS error must propagate to TX immediately even when inbound
    /// data_rx is saturated and un-drained.
    #[tokio::test]
    async fn fast_tls_rx_fatal_propagates_to_tx_under_rx_backpressure() {
        let ca = NetworkCa::generate("fast-tls-rx-fatal").unwrap();
        let a = DeviceIdentity::from_secret_bytes([81; 32]);
        let b = DeviceIdentity::from_secret_bytes([82; 32]);
        let server_cfg =
            build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
        let client_cfg =
            build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            accept_tcp_fast_tls(s, server_cfg, DEFAULT_INNER_MTU)
                .await
                .unwrap()
        });

        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut conn = UnbufferedClientConnection::new(
            client_cfg,
            rustls::pki_types::ServerName::try_from(node_dns_name(&b.node_id())).unwrap(),
        )
        .unwrap();
        drive_unbuffered_handshake!(c, conn, "client").unwrap();
        let (sec, _kconn) = conn.dangerous_into_kernel_connection().unwrap();
        let mut c_tx = TrafficCipher::from_secrets(sec.tx.0, sec.tx.1).unwrap();

        let srv = srv_task.await.unwrap();
        let (srv_tx, srv_rx) = srv.split();

        // Saturate srv_rx.data_rx to exact full capacity (0) one batch at a time without leaving
        // an extra unconsumed batch blocking `data_in_tx.send()` before the test burst arrives.
        let mut seq = 0u64;
        while srv_rx.data_rx.batches.capacity() > 0 && seq < 64 {
            let before = srv_rx.data_rx.batches.capacity();
            let f = encode_data_datagram(
                &DataHeader::new(0, seq, 1, seq),
                &[0x33u8; 1000],
                DEFAULT_INNER_MTU,
            )
            .unwrap();
            let mut framed = Vec::with_capacity(2 + f.len());
            framed.extend_from_slice(&(f.len() as u16).to_be_bytes());
            framed.extend_from_slice(&f);
            let mut wire = Vec::new();
            c_tx.seal_record(TLS_RECORD_APPDATA, &framed, &mut wire)
                .unwrap();
            c.write_all(&wire).await.unwrap();
            seq += 1;
            tokio::time::timeout(Duration::from_secs(2), async {
                while srv_rx.data_rx.batches.capacity() == before {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
        assert_eq!(srv_rx.data_rx.batches.capacity(), 0);

        // Send a valid appdata record followed immediately by a corrupted TLS record (bad tag).
        let mut wire = Vec::new();
        let f = encode_data_datagram(
            &DataHeader::new(0, seq, 1, seq),
            &[0x44u8; 100],
            DEFAULT_INNER_MTU,
        )
        .unwrap();
        let mut framed = Vec::with_capacity(2 + f.len());
        framed.extend_from_slice(&(f.len() as u16).to_be_bytes());
        framed.extend_from_slice(&f);
        c_tx.seal_record(TLS_RECORD_APPDATA, &framed, &mut wire)
            .unwrap();
        let bad_start = wire.len();
        c_tx.seal_record(TLS_RECORD_APPDATA, b"corrupt-me", &mut wire)
            .unwrap();
        let last = wire.len() - 1;
        wire[last] ^= 0xff;
        assert!(last > bad_start);
        c.write_all(&wire).await.unwrap();

        // Even while srv_rx.data_rx stays saturated & un-drained, srv_tx MUST close promptly!
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let probe = encode_data_datagram(
                    &DataHeader::new(0, 1, 1, 1),
                    b"ping",
                    DEFAULT_INNER_MTU,
                )
                .unwrap();
                if srv_tx.try_send_data(probe).is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("server TX did not terminate promptly after fatal RX error under backpressure");
        assert_eq!(srv_tx.buffered_bytes(), 0);
        assert_eq!(srv_tx.queue_len_approx(), 0);
    }

    /// P2-1, P2-2, P2-3, P2-4: protocol hardening unit tests for post-handshake CCS rejection,
    /// excessive inner padding rejection, fragmented NST reassembly, KeyUpdate record boundary,
    /// and strict alert validation.
    #[tokio::test]
    async fn fast_tls_protocol_validation_hardening() {
        let ca = NetworkCa::generate("fast-tls-hardening").unwrap();
        let a = DeviceIdentity::from_secret_bytes([61; 32]);
        let b = DeviceIdentity::from_secret_bytes([62; 32]);
        let server_cfg =
            build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
        let client_cfg =
            build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut conn = UnbufferedServerConnection::new(server_cfg).unwrap();
            drive_unbuffered_handshake!(s, conn, "server").unwrap();
            let (sec, kconn) = conn.dangerous_into_kernel_connection().unwrap();
            (
                TrafficCipher::from_secrets(sec.tx.0, sec.tx.1).unwrap(),
                TrafficCipher::from_secrets(sec.rx.0, sec.rx.1).unwrap(),
                Mutex::new(KernelConn::Server(kconn)),
            )
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut c_conn = UnbufferedClientConnection::new(
            client_cfg,
            server_name_for_node(&b.node_id()).unwrap(),
        )
        .unwrap();
        drive_unbuffered_handshake!(c, c_conn, "client").unwrap();
        let (c_sec, c_kconn) = c_conn.dangerous_into_kernel_connection().unwrap();
        let mut c_rx = TrafficCipher::from_secrets(c_sec.rx.0, c_sec.rx.1).unwrap();
        let c_kconn = Mutex::new(KernelConn::Client(c_kconn));
        let (_s_tx, mut s_rx, s_kconn) = srv_task.await.unwrap();

        // 1. P2-2: open_record rejects inner plaintext > 2^14 + 1 (16385 bytes).
        let mut oversized = vec![0u8; TLS_MAX_INNER_PLAINTEXT + 1];
        assert!(
            s_rx.open_record([0x17, 0x03, 0x03, 0, 0], &[], &[0; 16], &mut oversized)
                .is_err()
        );

        // 2. P2-3: fragmented NewSessionTicket across two handshake records succeeds on client,
        //    but is rejected on server!
        let mut nst = vec![TLS_HANDSHAKE_NEW_SESSION_TICKET, 0, 0, 17];
        nst.extend_from_slice(&[0, 0, 0, 60]); // lifetime
        nst.extend_from_slice(&[1, 2, 3, 4]); // age_add
        nst.push(2); // nonce_len
        nst.extend_from_slice(&[0xaa, 0xbb]); // nonce
        nst.extend_from_slice(&[0, 2]); // ticket_len
        nst.extend_from_slice(&[0xcc, 0xdd]); // ticket
        nst.extend_from_slice(&[0, 0]); // ext_len
        let req = AtomicBool::new(false);
        let notify = Notify::new();
        let mut post_hs = Vec::new();
        // Fragmented in two chunks on client -> OK!
        handle_rx_handshake_record(&nst[..7], &mut post_hs, true, &mut c_rx, &c_kconn, None, &req, &notify)
            .unwrap();
        assert!(!post_hs.is_empty());
        handle_rx_handshake_record(&nst[7..], &mut post_hs, true, &mut c_rx, &c_kconn, None, &req, &notify)
            .unwrap();
        assert!(post_hs.is_empty());

        // Same NST sent to server -> MUST fail!
        let mut srv_hs = Vec::new();
        assert!(
            handle_rx_handshake_record(&nst, &mut srv_hs, false, &mut s_rx, &s_kconn, None, &req, &notify)
                .is_err()
        );

        // NST with malformed/truncated individual extension entry -> MUST fail!
        let mut bad_nst_body = Vec::new();
        bad_nst_body.extend_from_slice(&3600u32.to_be_bytes());
        bad_nst_body.extend_from_slice(&12345u32.to_be_bytes());
        bad_nst_body.push(2);
        bad_nst_body.extend_from_slice(&[1, 2]);
        bad_nst_body.extend_from_slice(&4u16.to_be_bytes());
        bad_nst_body.extend_from_slice(b"tick");
        // Aggregate ext_len = 5, but first extension header claims item_len = 4 (needs 8 bytes)!
        bad_nst_body.extend_from_slice(&5u16.to_be_bytes());
        bad_nst_body.extend_from_slice(&[0x00, 0x2a, 0x00, 0x04, 0x00]);
        assert!(!validate_new_session_ticket(&bad_nst_body));

        // Empty handshake record -> MUST fail!
        let mut empty_hs = Vec::new();
        assert!(
            handle_rx_handshake_record(&[], &mut empty_hs, true, &mut c_rx, &c_kconn, None, &req, &notify)
                .is_err()
        );

        // KeyUpdate followed by trailing bytes in the same record -> MUST fail!
        let mut ku_plus_trailing = vec![TLS_HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0, 0];
        let mut ku_hs = Vec::new();
        assert!(
            handle_rx_handshake_record(
                &ku_plus_trailing,
                &mut ku_hs,
                false,
                &mut s_rx,
                &s_kconn,
                None,
                &req,
                &notify
            )
            .is_err()
        );
        ku_plus_trailing.truncate(5);
        // Clean KeyUpdate at record boundary -> succeeds!
        let mut ku_ok = Vec::new();
        handle_rx_handshake_record(
            &ku_plus_trailing,
            &mut ku_ok,
            false,
            &mut s_rx,
            &s_kconn,
            None,
            &req,
            &notify,
        )
        .unwrap();
        assert!(ku_ok.is_empty());

        // Verify valid client TX seal + server RX open after key rotation
        let (seq, sec) = c_kconn.lock().unwrap().update_tx_secret().unwrap();
        let mut c_tx = TrafficCipher::from_secrets(seq, sec).unwrap();
        let mut wire = Vec::new();
        c_tx.seal_record(TLS_RECORD_APPDATA, b"ok-after-ku", &mut wire)
            .unwrap();
        let hdr: [u8; 5] = wire[..5].try_into().unwrap();
        let ct_len = wire.len() - 5 - 16;
        let mut plain = vec![0u8; ct_len];
        let (ty, n) = s_rx
            .open_record(hdr, &wire[5..5 + ct_len], &wire[5 + ct_len..], &mut plain)
            .unwrap();
        assert_eq!(ty, TLS_RECORD_APPDATA);
        assert_eq!(&plain[..n], b"ok-after-ku");
    }

    #[tokio::test]
    async fn fast_tls_rejects_classic_x25519_client() {
        let ca = NetworkCa::generate("fast-tls-pq").unwrap();
        let a = DeviceIdentity::from_secret_bytes([51; 32]);
        let b = DeviceIdentity::from_secret_bytes([52; 32]);
        let server_cfg =
            build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
        let classic_client = build_client_config_with_provider(
            &ca.issue_member_cert(&a).unwrap(),
            ALPN_MESH_DATA,
            classic_only_crypto_provider_for_test(),
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            accept_tcp_fast_tls(s, server_cfg, DEFAULT_INNER_MTU).await
        });
        let raw = TcpStream::connect(addr).await.unwrap();
        assert!(
            connect_tcp_fast_tls(raw, b.node_id(), classic_client, DEFAULT_INNER_MTU)
                .await
                .is_err()
        );
        assert!(srv.await.unwrap().is_err());
    }

    /// Round 2: verify zero-hop `split_direct()` + direct TX (`try_send_gso_validated`,
    /// `try_send_ip_batch`, `try_send_data`), interleaved `send_control`, automatic KeyUpdate
    /// across DirectTx, and partial-write/backpressure FIFO preservation + graceful half-close.
    #[tokio::test]
    async fn fast_tls_zero_hop_direct_tx_rx_gso_batch_rekey_and_fifo() {
        let (cli, srv, _, _) = make_fast_tls_pair("127.0.0.1:0", Some(5), Some(5))
            .await
            .unwrap();
        let (a_tx, mut a_rx) = cli.split_direct();
        let (b_tx, mut b_rx) = srv.split_direct();
        assert!(a_tx.supports_direct_tx());
        assert!(b_tx.supports_direct_tx());

        // 1. Direct IP batch + direct single frame + interleaved control + KeyUpdate rotations.
        let send_task = async {
            let mut expected_data = 0u64;
            for round in 0..30u64 {
                if round % 5 == 0 {
                    a_tx.send_control(&ControlMessage::ProbePing(ProbePing {
                        probe_id: round,
                        tx_mono_us: round * 10,
                    }))
                    .await
                    .unwrap();
                }
                let p1 = vec![(round & 0xff) as u8; 52];
                let p2 = vec![((round + 1) & 0xff) as u8; 900];
                let batch = [
                    (DataHeader::new(0, expected_data, 1, expected_data), p1.as_slice()),
                    (
                        DataHeader::new(0, expected_data + 1, 1, expected_data + 1),
                        p2.as_slice(),
                    ),
                ];
                a_tx.try_send_ip_batch(&batch).unwrap();
                expected_data += 2;

                let single = encode_data_datagram(
                    &DataHeader::new(0, expected_data, 1, expected_data),
                    &[0x77; 60],
                    DEFAULT_INNER_MTU,
                )
                .unwrap();
                a_tx.try_send_data(single).unwrap();
                expected_data += 1;
            }
            // Also send 4 full 48 KiB TCPv4 GSO buffers via direct TX (triggering multiple rekeys).
            let mut gso_buf = vec![0u8; mesh_protocol::gso::BUFFER_LEN];
            for g in 0..4u64 {
                let raw = &mut gso_buf[mesh_protocol::gso::HEADROOM..];
                let segs = 40usize;
                let mss = 1200usize;
                let total_ip = 40 + segs * mss;
                let n = 10 + total_ip;
                raw[..n].fill(0);
                raw[0] = 1; // VIRTIO_NET_HDR_F_NEEDS_CSUM
                raw[1] = 1; // VIRTIO_NET_HDR_GSO_TCPV4
                raw[2..4].copy_from_slice(&(40u16).to_le_bytes());
                raw[4..6].copy_from_slice(&(mss as u16).to_le_bytes());
                raw[6..8].copy_from_slice(&(20u16).to_le_bytes());
                raw[8..10].copy_from_slice(&(16u16).to_le_bytes());
                let ip = &mut raw[10..n];
                ip[0] = 0x45;
                ip[2..4].copy_from_slice(&(total_ip as u16).to_be_bytes());
                ip[8] = 64;
                ip[9] = 6;
                ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
                ip[16..20].copy_from_slice(&[10, 0, 0, 2]);
                ip[20..22].copy_from_slice(&1234u16.to_be_bytes());
                ip[22..24].copy_from_slice(&5678u16.to_be_bytes());
                ip[32] = 0x50;
                ip[40..].fill((g as u8).wrapping_add(0x10));
                let validated =
                    mesh_protocol::gso::ValidatedGso::new_with_v6(&mut gso_buf, n, DEFAULT_INNER_MTU, false)
                        .unwrap();
                a_tx.try_send_gso_validated(
                    DataHeader::new(0, expected_data, 2, g),
                    validated,
                )
                .unwrap();
                expected_data += 1;
            }
            drop(a_tx); // Graceful close_notify half-close!
            expected_data
        };

        let recv_task = async {
            let mut got_ctrl = 0usize;
            let mut got_data = 0u64;
            while let Some(ev) = b_rx.recv_event().await {
                match ev {
                    TcpRxEvent::Control(ControlMessage::ProbePing(_)) => got_ctrl += 1,
                    TcpRxEvent::Control(other) => panic!("unexpected ctrl: {other:?}"),
                    TcpRxEvent::Data(frames) => {
                        for f in frames {
                            let hdr = DataHeader::decode(&f).unwrap();
                            assert_eq!(hdr.packet_seq, got_data, "out-of-order FIFO on direct TX/RX");
                            got_data += 1;
                        }
                    }
                }
            }
            (got_ctrl, got_data)
        };

        let (expected_data, (got_ctrl, got_data)) =
            tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(send_task, recv_task) })
                .await
                .unwrap();
        assert_eq!(got_ctrl, 6);
        assert_eq!(got_data, expected_data);

        // Opposite direction (B -> A) MUST still work after A's graceful close_notify!
        let reply = encode_data_datagram(
            &DataHeader::new(0, 42, 9, 42),
            b"b-still-alive-direct",
            DEFAULT_INNER_MTU,
        )
        .unwrap();
        b_tx.try_send_data(reply).unwrap();
        drop(b_tx);
        let ev = tokio::time::timeout(Duration::from_secs(5), a_rx.recv_event())
            .await
            .unwrap()
            .expect("expected reply on direct RX");
        match ev {
            TcpRxEvent::Data(frames) => {
                assert_eq!(frames.len(), 1);
                let (h, body) = decode_data_frame(&frames[0], DEFAULT_INNER_MTU).unwrap();
                assert_eq!(h.packet_seq, 42);
                assert_eq!(body, b"b-still-alive-direct");
            }
            TcpRxEvent::Control(_) => panic!("expected data"),
        }
        assert!(a_rx.recv_event().await.is_none());
    }

    /// F1: KeyUpdate racing a partial direct write must flush the partial ciphertext completely
    /// before emitting KeyUpdate, block concurrent direct writes while rekeying, and never discard
    /// accepted direct ciphertext.
    #[tokio::test]
    async fn fast_tls_key_update_preserves_partial_direct_ciphertext() {
        let ca = NetworkCa::generate("fast-tls-f1-rekey").unwrap();
        let a = DeviceIdentity::from_secret_bytes([91; 32]);
        let b = DeviceIdentity::from_secret_bytes([92; 32]);
        let server_cfg =
            build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
        let client_cfg =
            build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut conn = UnbufferedServerConnection::new(server_cfg).unwrap();
            drive_unbuffered_handshake!(s, conn, "server").unwrap();
            let (sec, kconn) = conn.dangerous_into_kernel_connection().unwrap();
            (
                s,
                TrafficCipher::from_secrets(sec.rx.0, sec.rx.1).unwrap(),
                Mutex::new(KernelConn::Server(kconn)),
            )
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut c_conn = UnbufferedClientConnection::new(
            client_cfg,
            rustls::pki_types::ServerName::try_from(node_dns_name(&b.node_id())).unwrap(),
        )
        .unwrap();
        drive_unbuffered_handshake!(c, c_conn, "client").unwrap();
        let (c_sec, c_kconn) = c_conn.dangerous_into_kernel_connection().unwrap();
        let mut c_tx = TrafficCipher::from_secrets(c_sec.tx.0, c_sec.tx.1).unwrap();
        let c_kconn = Mutex::new(KernelConn::Client(c_kconn));
        let (mut s, mut s_rx, s_kconn) = srv_task.await.unwrap();

        // Simulate a partial direct write: write first 10 bytes to the TCP socket and leave the
        // remaining ciphertext bytes in `direct.inner.wire[10..]`.
        let mut rec1 = Vec::new();
        c_tx.seal_record(TLS_RECORD_APPDATA, b"partial-direct-record-must-survive", &mut rec1)
            .unwrap();
        c.write_all(&rec1[..10]).await.unwrap();

        let backlog = Arc::new(Backlog {
            #[cfg(target_os = "linux")]
            socket: Default::default(),
            pool: Default::default(),
            gso: Default::default(),
            slots: Semaphore::new(DATA_QUEUE_CAP),
            bytes: AtomicUsize::new(0),
            writing: AtomicUsize::new(0),
            direct_writing: AtomicUsize::new(rec1.len() - 10),
            ctrl_pending: AtomicUsize::new(0),
            publish_state: AtomicUsize::new(0),
            fast_mode: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            applied_fast_lowat: Mutex::new(None),
        });
        let (fatal_tx, mut fatal_rx) = watch::channel(false);
        let direct = Arc::new(FastTlsDirectTx {
            tcp: Arc::new(c),
            inner: Mutex::new(DirectTxInner {
                cipher: c_tx,
                wire: rec1.clone(),
                wire_pos: 10,
                scratch: Vec::new(),
                closed: false,
            }),
            rekey_requested: Arc::new(AtomicBool::new(true)),
            rekey_in_progress: AtomicBool::new(false),
            rekey_threshold: 1000,
            flush_notify: Arc::new(Notify::new()),
            fatal_tx,
            fatal_rx: fatal_rx.clone(),
            backlog,
        });

        // While rekey_requested is true (and during rekey_in_progress), DirectTx MUST fall back!
        assert!(matches!(
            direct.try_send_frame_direct(b"blocked-during-rekey", 1280),
            DirectTxResult::FallbackQueue
        ));

        // Execute KeyUpdate: must finish flushing rec1[10..], then emit KeyUpdate, then rotate!
        send_tx_key_update(&direct, &c_kconn, &mut fatal_rx)
            .await
            .unwrap();
        assert!(!direct.rekey_requested.load(Ordering::Acquire));
        assert!(!direct.rekey_in_progress.load(Ordering::Acquire));
        assert_eq!(direct.backlog.direct_writing.load(Ordering::Acquire), 0);

        // Now send a post-rekey frame via DirectTx under the NEW key.
        assert!(matches!(
            direct.try_send_frame_direct(b"post-rekey-ok", 1280),
            DirectTxResult::Sent
        ));

        // Server MUST decrypt: (1) complete rec1, (2) KeyUpdate, (3) post-rekey frame!
        async fn read_rec(s: &mut TcpStream) -> ([u8; 5], Vec<u8>) {
            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).await.unwrap();
            let rlen = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            let mut body = vec![0u8; rlen];
            s.read_exact(&mut body).await.unwrap();
            (hdr, body)
        }
        let (h1, b1) = read_rec(&mut s).await;
        let ct1 = b1.len() - TLS_AEAD_TAG_LEN;
        let mut p1 = vec![0u8; ct1];
        let (t1, n1) = s_rx.open_record(h1, &b1[..ct1], &b1[ct1..], &mut p1).unwrap();
        assert_eq!(t1, TLS_RECORD_APPDATA);
        assert_eq!(&p1[..n1], b"partial-direct-record-must-survive");

        let (h2, b2) = read_rec(&mut s).await;
        let ct2 = b2.len() - TLS_AEAD_TAG_LEN;
        let mut p2 = vec![0u8; ct2];
        let (t2, n2) = s_rx.open_record(h2, &b2[..ct2], &b2[ct2..], &mut p2).unwrap();
        assert_eq!(t2, TLS_RECORD_HANDSHAKE);
        let mut post_hs = Vec::new();
        handle_rx_handshake_record(
            &p2[..n2],
            &mut post_hs,
            false,
            &mut s_rx,
            &s_kconn,
            None,
            &AtomicBool::new(false),
            &Notify::new(),
        )
        .unwrap();

        let (h3, b3) = read_rec(&mut s).await;
        let ct3 = b3.len() - TLS_AEAD_TAG_LEN;
        let mut p3 = vec![0u8; ct3];
        let (t3, n3) = s_rx.open_record(h3, &b3[..ct3], &b3[ct3..], &mut p3).unwrap();
        assert_eq!(t3, TLS_RECORD_APPDATA);
        let flen = usize::from(u16::from_be_bytes([p3[0], p3[1]]));
        assert_eq!(&p3[2..2 + flen], b"post-rekey-ok");
        assert_eq!(2 + flen, n3);
    }

    /// F2: Coalesced `Data A -> Control B -> Data C` inside a SINGLE TLS 1.3 record must be
    /// delivered in exact wire FIFO order: `Data([A])`, `Control(B)`, `Data([C])`.
    #[tokio::test]
    async fn fast_tls_zero_hop_preserves_control_data_wire_fifo() {
        let ca = NetworkCa::generate("fast-tls-f2-fifo").unwrap();
        let a = DeviceIdentity::from_secret_bytes([93; 32]);
        let b = DeviceIdentity::from_secret_bytes([94; 32]);
        let server_cfg =
            build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
        let client_cfg =
            build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            accept_tcp_fast_tls(s, server_cfg, DEFAULT_INNER_MTU)
                .await
                .unwrap()
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut c_conn = UnbufferedClientConnection::new(
            client_cfg,
            rustls::pki_types::ServerName::try_from(node_dns_name(&b.node_id())).unwrap(),
        )
        .unwrap();
        drive_unbuffered_handshake!(c, c_conn, "client").unwrap();
        let (c_sec, _c_kconn) = c_conn.dangerous_into_kernel_connection().unwrap();
        let mut c_tx = TrafficCipher::from_secrets(c_sec.tx.0, c_sec.tx.1).unwrap();

        let srv = srv_task.await.unwrap();
        let (_srv_tx, mut srv_rx) = srv.split_direct();

        // Pack Data(seq=1) + Control(ProbePing(77)) + Data(seq=2) into ONE single TLS record!
        let d1 = encode_data_datagram(&DataHeader::new(0, 1, 1, 1), b"first", DEFAULT_INNER_MTU)
            .unwrap();
        let ctrl = ControlMessage::ProbePing(ProbePing {
            probe_id: 77,
            tx_mono_us: 88,
        })
        .encode_frame()
        .unwrap();
        let d2 = encode_data_datagram(&DataHeader::new(0, 2, 1, 2), b"second", DEFAULT_INNER_MTU)
            .unwrap();
        let mut plain = Vec::new();
        for f in [&d1[..], &ctrl[..], &d2[..]] {
            plain.extend_from_slice(&(f.len() as u16).to_be_bytes());
            plain.extend_from_slice(f);
        }
        let mut wire = Vec::new();
        c_tx.seal_record(TLS_RECORD_APPDATA, &plain, &mut wire)
            .unwrap();
        c.write_all(&wire).await.unwrap();

        tokio::time::timeout(Duration::from_secs(3), async {
            match srv_rx.recv_event().await.unwrap() {
                TcpRxEvent::Data(frames) => {
                    assert_eq!(frames.len(), 1);
                    let (h, body) = decode_data_frame(&frames[0], DEFAULT_INNER_MTU).unwrap();
                    assert_eq!(h.packet_seq, 1);
                    assert_eq!(body, b"first");
                }
                other => panic!("expected Data(1) first, got {:?}", std::mem::discriminant(&other)),
            }
            match srv_rx.recv_event().await.unwrap() {
                TcpRxEvent::Control(ControlMessage::ProbePing(p)) => assert_eq!(p.probe_id, 77),
                other => panic!("expected Control(77) second, got {:?}", std::mem::discriminant(&other)),
            }
            match srv_rx.recv_event().await.unwrap() {
                TcpRxEvent::Data(frames) => {
                    assert_eq!(frames.len(), 1);
                    let (h, body) = decode_data_frame(&frames[0], DEFAULT_INNER_MTU).unwrap();
                    assert_eq!(h.packet_seq, 2);
                    assert_eq!(body, b"second");
                }
                other => panic!("expected Data(2) third, got {:?}", std::mem::discriminant(&other)),
            }
        })
        .await
        .unwrap();
    }

    /// F4: Control-only flood while receiver only awaits `recv_data()` must hit the pending-control
    /// bound and close cleanly instead of growing memory unboundedly.
    #[tokio::test]
    async fn fast_tls_recv_data_bounds_pending_controls() {
        let (mut cli, srv, _, _) = make_fast_tls_pair("127.0.0.1:0", None, None)
            .await
            .unwrap();
        let (b_tx, _b_rx) = srv.split_direct();
        let flood = tokio::spawn(async move {
            for i in 0..200u64 {
                if b_tx
                    .send_control(&ControlMessage::ProbePing(ProbePing {
                        probe_id: i,
                        tx_mono_us: i,
                    }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let res = tokio::time::timeout(Duration::from_secs(5), cli.recv_data())
            .await
            .expect("recv_data hung on control flood");
        assert!(res.is_err());
        let _ = flood.await;
    }

    /// F8: Writer shutdown while control senders are blocked waiting for `ctrl_tx` capacity must
    /// reconcile `ctrl_pending` cleanly to 0 without underflowing to `usize::MAX`.
    #[tokio::test]
    async fn fast_tls_ctrl_pending_reconciles_without_underflow_on_shutdown() {
        let (cli, srv, _, _) = make_fast_tls_pair("127.0.0.1:0", None, None)
            .await
            .unwrap();
        let backlog = cli.backlog.clone();
        let (a_tx, _a_rx) = cli.split_direct();
        let (b_tx, b_rx) = srv.split_direct();

        // Shrink loopback buffers and push data without reading on peer so the TX driver parks
        // cleanly in `tcp.writable().await` (`writing > 0 || direct_writing > 0`), causing
        // `DirectTx` to fall back to `ctrl_tx` while `FrameWriter` is not draining `ctrl_tx`.
        let _ = SockRef::from(&*a_tx.direct_tx.as_ref().unwrap().tcp).set_send_buffer_size(8192);
        let _ = SockRef::from(&*b_tx.direct_tx.as_ref().unwrap().tcp).set_recv_buffer_size(8192);
        let payload = vec![0xABu8; 1024];
        let mut frame = vec![0u8; DATA_HEADER_LEN + payload.len()];
        frame[DATA_HEADER_LEN..].copy_from_slice(&payload);
        for seq in 0..32_768u64 {
            let header = DataHeader::new(0, seq, 1, seq);
            let hdr_buf: &mut [u8; DATA_HEADER_LEN] =
                (&mut frame[..DATA_HEADER_LEN]).try_into().unwrap();
            header.encode(hdr_buf);
            let _ = a_tx.try_send_data(Bytes::copy_from_slice(&frame));
            let stalled = backlog.writing.load(Ordering::Acquire) > 0
                || backlog.direct_writing.load(Ordering::Acquire) > 0;
            if stalled && backlog.bytes.load(Ordering::Acquire) > 64 * 1024 {
                break;
            }
            if seq % 32 == 31 {
                tokio::task::yield_now().await;
            }
        }
        assert!(
            backlog.writing.load(Ordering::Acquire) > 0
                || backlog.direct_writing.load(Ordering::Acquire) > 0,
            "expected TX driver parked under socket backpressure"
        );

        // Saturate `ctrl_tx` AND park 4 extra senders inside `ctrl_tx.send().await` holding
        // `CtrlPendingGuard`s.
        let total_ctrl = CONTROL_QUEUE_CAP + 4;
        let mut waiters = Vec::with_capacity(total_ctrl);
        for i in 0..total_ctrl {
            let tx = a_tx.clone();
            waiters.push(tokio::spawn(async move {
                tx.send_control(&ControlMessage::ProbePing(ProbePing {
                    probe_id: i as u64,
                    tx_mono_us: 0,
                }))
                .await
            }));
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while backlog.ctrl_pending.load(Ordering::Acquire) < total_ctrl {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("control waiters never reached CONTROL_QUEUE_CAP + 4");

        // Trigger fatal TX shutdown while the 4 extra senders are still blocked in `send_control`:
        // closing the peer socket wakes `tcp.writable().await` with EPIPE/ECONNRESET so the TX
        // driver exits and drops `FrameWriter` concurrently with the unblocked waiters.
        drop(b_rx);
        drop(b_tx);

        tokio::time::timeout(Duration::from_secs(5), async {
            for h in waiters {
                let _ = h.await;
            }
        })
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !backlog.slots.is_closed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let pending = backlog.ctrl_pending.load(Ordering::Acquire);
        assert_eq!(pending, 0, "ctrl_pending leaked or underflowed: {pending}");
    }

    /// R1: Even after `FrameWriter` has already dequeued a queued batch (post-`fill_batch`,
    /// pre-sealing window), a peer-requested `KeyUpdate(1)` serialized via `direct.inner` MUST
    /// cause `seal_and_flush_writer_batch` to yield `NeedRekey` with `writer` intact so
    /// `KeyUpdate(0)` is emitted BEFORE the queued batch is sealed under the new key!
    #[tokio::test]
    async fn fast_tls_queued_batch_yields_to_peer_key_update_before_sealing() {
        let ca = NetworkCa::generate("r1-rekey").unwrap();
        let a = DeviceIdentity::from_secret_bytes([93; 32]);
        let b = DeviceIdentity::from_secret_bytes([94; 32]);
        let server_cfg =
            build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
        let client_cfg =
            build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut conn = UnbufferedServerConnection::new(server_cfg).unwrap();
            drive_unbuffered_handshake!(s, conn, "server").unwrap();
            let (sec, kconn) = conn.dangerous_into_kernel_connection().unwrap();
            (
                s,
                TrafficCipher::from_secrets(sec.rx.0, sec.rx.1).unwrap(),
                Mutex::new(KernelConn::Server(kconn)),
            )
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut c_conn = UnbufferedClientConnection::new(
            client_cfg,
            rustls::pki_types::ServerName::try_from(node_dns_name(&b.node_id())).unwrap(),
        )
        .unwrap();
        drive_unbuffered_handshake!(c, c_conn, "client").unwrap();
        let (c_sec, c_kconn) = c_conn.dangerous_into_kernel_connection().unwrap();
        let c_tx = TrafficCipher::from_secrets(c_sec.tx.0, c_sec.tx.1).unwrap();
        let mut c_rx = TrafficCipher::from_secrets(c_sec.rx.0, c_sec.rx.1).unwrap();
        let c_kconn = Mutex::new(KernelConn::Client(c_kconn));
        let (mut s, mut s_rx, s_kconn) = srv_task.await.unwrap();

        let backlog = Arc::new(Backlog {
            #[cfg(target_os = "linux")]
            socket: Default::default(),
            pool: Default::default(),
            gso: Default::default(),
            slots: Semaphore::new(DATA_QUEUE_CAP),
            bytes: AtomicUsize::new(0),
            writing: AtomicUsize::new(16),
            direct_writing: AtomicUsize::new(0),
            ctrl_pending: AtomicUsize::new(0),
            publish_state: AtomicUsize::new(0),
            fast_mode: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            applied_fast_lowat: Mutex::new(None),
        });
        let (_ctrl_tx, ctrl_rx) = mpsc::channel(CONTROL_QUEUE_CAP);
        let (_data_tx, data_rx) = mpsc::channel(DATA_QUEUE_CAP);
        let mut writer = FrameWriter::new(
            ctrl_rx,
            data_rx,
            Arc::new(AtomicU16::new(DEFAULT_INNER_MTU)),
            backlog.clone(),
        );
        // Simulate an already-dequeued batch sitting in `writer.batch` (post-`fill_batch`).
        let payload = b"queued-after-key-update";
        writer
            .batch
            .extend_from_slice(&(payload.len() as u16).to_be_bytes());
        writer.batch.extend_from_slice(payload);
        let saved_batch = writer.batch.clone();

        let (fatal_tx, mut fatal_rx) = watch::channel(false);
        let rekey_notify = Arc::new(Notify::new());
        let direct = Arc::new(FastTlsDirectTx {
            tcp: Arc::new(c),
            inner: Mutex::new(DirectTxInner {
                cipher: c_tx,
                wire: Vec::new(),
                wire_pos: 0,
                scratch: Vec::new(),
                closed: false,
            }),
            rekey_requested: Arc::new(AtomicBool::new(false)),
            rekey_in_progress: AtomicBool::new(false),
            rekey_threshold: 1000,
            flush_notify: Arc::new(Notify::new()),
            fatal_tx,
            fatal_rx: fatal_rx.clone(),
            backlog: backlog.clone(),
        });

        // Simulate RX processing a peer KeyUpdate(update_requested = 1) right before TX seals!
        let mut post_hs_buf = Vec::new();
        handle_rx_handshake_record(
            &[TLS_HANDSHAKE_KEY_UPDATE, 0, 0, 1, 1],
            &mut post_hs_buf,
            true,
            &mut c_rx,
            &c_kconn,
            Some(&direct.inner),
            &direct.rekey_requested,
            &rekey_notify,
        )
        .unwrap();

        // 1. seal_and_flush_writer_batch MUST yield NeedRekey without modifying `writer.batch`!
        let outcome = seal_and_flush_writer_batch(&direct, &mut writer, &mut fatal_rx)
            .await
            .unwrap();
        assert!(matches!(outcome, SealOutcome::NeedRekey));
        assert_eq!(writer.batch, saved_batch);

        // 2. Execute KeyUpdate(0), then retry sealing the retained batch under the NEW key.
        send_tx_key_update(&direct, &c_kconn, &mut fatal_rx)
            .await
            .unwrap();
        let outcome2 = seal_and_flush_writer_batch(&direct, &mut writer, &mut fatal_rx)
            .await
            .unwrap();
        assert!(matches!(outcome2, SealOutcome::Flushed));
        assert!(writer.batch.is_empty());

        // 3. Server MUST receive KeyUpdate(0) FIRST (old key) and queued batch SECOND (new key)!
        async fn read_rec(s: &mut TcpStream) -> ([u8; 5], Vec<u8>) {
            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).await.unwrap();
            let rlen = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            let mut body = vec![0u8; rlen];
            s.read_exact(&mut body).await.unwrap();
            (hdr, body)
        }
        let (h1, b1) = read_rec(&mut s).await;
        let ct1 = b1.len() - TLS_AEAD_TAG_LEN;
        let mut p1 = vec![0u8; ct1];
        let (t1, n1) = s_rx.open_record(h1, &b1[..ct1], &b1[ct1..], &mut p1).unwrap();
        assert_eq!(t1, TLS_RECORD_HANDSHAKE);
        assert_eq!(&p1[..n1], &[TLS_HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0]);
        let (seq, sec) = s_kconn.lock().unwrap().update_rx_secret().unwrap();
        s_rx = TrafficCipher::from_secrets(seq, sec).unwrap();

        let (h2, b2) = read_rec(&mut s).await;
        let ct2 = b2.len() - TLS_AEAD_TAG_LEN;
        let mut p2 = vec![0u8; ct2];
        let (t2, n2) = s_rx.open_record(h2, &b2[..ct2], &b2[ct2..], &mut p2).unwrap();
        assert_eq!(t2, TLS_RECORD_APPDATA);
        assert_eq!(&p2[..n2], saved_batch.as_ref());
    }

    /// R2: Mixed flood in a single TLS record (`Control × 129 -> Data` during `recv_data()`, and
    /// `Data × 257 -> Control` during `recv_control()`) MUST be rejected BEFORE returning the
    /// trailing matching event or decoding excess controls.
    #[tokio::test]
    async fn fast_tls_selective_recv_rejects_single_turn_mixed_flood() {
        let ca = NetworkCa::generate("r2-mixed").unwrap();
        let a = DeviceIdentity::from_secret_bytes([95; 32]);
        let b = DeviceIdentity::from_secret_bytes([96; 32]);
        let server_cfg =
            build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
        let client_cfg =
            build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();

        // Part A: Control × (CONTROL_QUEUE_CAP + 1) -> Data in ONE write => recv_data() rejects!
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv_cfg = server_cfg.clone();
            let srv_task = tokio::spawn(async move {
                let (s, _) = listener.accept().await.unwrap();
                accept_tcp_fast_tls(s, srv_cfg, DEFAULT_INNER_MTU).await.unwrap()
            });
            let mut c = TcpStream::connect(addr).await.unwrap();
            let mut c_conn = UnbufferedClientConnection::new(
                client_cfg.clone(),
                rustls::pki_types::ServerName::try_from(node_dns_name(&b.node_id())).unwrap(),
            )
            .unwrap();
            drive_unbuffered_handshake!(c, c_conn, "client").unwrap();
            let (c_sec, _c_kconn) = c_conn.dangerous_into_kernel_connection().unwrap();
            let mut c_tx = TrafficCipher::from_secrets(c_sec.tx.0, c_sec.tx.1).unwrap();
            let mut srv_conn = srv_task.await.unwrap();

            let mut plain = Vec::new();
            for i in 0..=(CONTROL_QUEUE_CAP as u64) {
                let ctrl = ControlMessage::ProbePing(ProbePing {
                    probe_id: i,
                    tx_mono_us: i,
                })
                .encode_frame()
                .unwrap();
                plain.extend_from_slice(&(ctrl.len() as u16).to_be_bytes());
                plain.extend_from_slice(&ctrl);
            }
            let d = encode_data_datagram(
                &DataHeader::new(0, 1, 1, 1),
                b"trailing-data",
                DEFAULT_INNER_MTU,
            )
            .unwrap();
            plain.extend_from_slice(&(d.len() as u16).to_be_bytes());
            plain.extend_from_slice(&d);
            let mut wire = Vec::new();
            c_tx.seal_appdata_slice(&plain, &mut wire).unwrap();
            c.write_all(&wire).await.unwrap();

            let res = tokio::time::timeout(Duration::from_secs(3), srv_conn.recv_data())
                .await
                .expect("recv_data hung on mixed control flood");
            assert!(
                res.is_err(),
                "recv_data must reject Control × (CAP+1) -> Data instead of returning trailing Data"
            );
        }

        // Part B: Data × (MAX_HANDSHAKE_PENDING_DATA + 1) -> Control in ONE write => recv_control() rejects!
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv_task = tokio::spawn(async move {
                let (s, _) = listener.accept().await.unwrap();
                accept_tcp_fast_tls(s, server_cfg, DEFAULT_INNER_MTU)
                    .await
                    .unwrap()
            });
            let mut c = TcpStream::connect(addr).await.unwrap();
            let mut c_conn = UnbufferedClientConnection::new(
                client_cfg,
                rustls::pki_types::ServerName::try_from(node_dns_name(&b.node_id())).unwrap(),
            )
            .unwrap();
            drive_unbuffered_handshake!(c, c_conn, "client").unwrap();
            let (c_sec, _c_kconn) = c_conn.dangerous_into_kernel_connection().unwrap();
            let mut c_tx = TrafficCipher::from_secrets(c_sec.tx.0, c_sec.tx.1).unwrap();
            let mut srv_conn = srv_task.await.unwrap();

            let mut plain = Vec::new();
            for i in 0..=(MAX_HANDSHAKE_PENDING_DATA as u64) {
                let d = encode_data_datagram(
                    &DataHeader::new(0, i, 1, i),
                    b"x",
                    DEFAULT_INNER_MTU,
                )
                .unwrap();
                plain.extend_from_slice(&(d.len() as u16).to_be_bytes());
                plain.extend_from_slice(&d);
            }
            let ctrl = ControlMessage::ProbePing(ProbePing {
                probe_id: 999,
                tx_mono_us: 999,
            })
            .encode_frame()
            .unwrap();
            plain.extend_from_slice(&(ctrl.len() as u16).to_be_bytes());
            plain.extend_from_slice(&ctrl);
            let mut wire = Vec::new();
            c_tx.seal_appdata_slice(&plain, &mut wire).unwrap();
            c.write_all(&wire).await.unwrap();

            let res = tokio::time::timeout(Duration::from_secs(3), srv_conn.recv_control())
                .await
                .expect("recv_control hung on mixed data flood");
            assert!(
                res.is_err(),
                "recv_control must reject Data × (CAP+1) -> Control instead of returning trailing Control"
            );
        }
    }

    /// R3: Outstanding Tokio `mpsc::Permit` reservations for both control and data items that
    /// publish AFTER `FrameWriter::drop` has closed & drained its channels MUST still reconcile
    /// `ctrl_pending`, `backlog.bytes`, and `backlog.slots` back to exact zero / full capacity!
    #[tokio::test]
    async fn fast_tls_outstanding_mpsc_permits_reconcile_after_writer_drop() {
        let backlog = Arc::new(Backlog {
            #[cfg(target_os = "linux")]
            socket: Default::default(),
            pool: Default::default(),
            gso: Default::default(),
            slots: Semaphore::new(DATA_QUEUE_CAP),
            bytes: AtomicUsize::new(0),
            writing: AtomicUsize::new(0),
            direct_writing: AtomicUsize::new(0),
            ctrl_pending: AtomicUsize::new(0),
            publish_state: AtomicUsize::new(0),
            fast_mode: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            applied_fast_lowat: Mutex::new(None),
        });
        let (ctrl_tx, ctrl_rx) = mpsc::channel(CONTROL_QUEUE_CAP);
        let (data_tx_ch, data_rx) = mpsc::channel(DATA_QUEUE_CAP);
        let writer = FrameWriter::new(
            ctrl_rx,
            data_rx,
            Arc::new(AtomicU16::new(DEFAULT_INNER_MTU)),
            backlog.clone(),
        );

        // 1. Acquire outstanding channel permits BEFORE FrameWriter drops.
        let ctrl_permit = ctrl_tx.reserve().await.unwrap();
        let data_slot = backlog.slots.acquire().await.unwrap();
        let data_permit = data_tx_ch.reserve().await.unwrap();

        // 2. Drop FrameWriter: closes & drains both channels while permits are still outstanding!
        drop(writer);

        // 3. Preempted senders now resume and publish through their previously reserved permits
        //    while surviving sender handles (`ctrl_tx`, `data_tx_ch`) remain alive!
        let qc = crate::tcp::QueuedControl::new(Bytes::from_static(b"late-ctrl"), backlog.clone());
        assert!(backlog.publish_control(ctrl_permit, qc).is_err());

        let payload = Bytes::from_static(b"late-data-frame");
        let len = payload.len() + 2;
        assert!(
            backlog
                .publish_data(
                    data_permit,
                    data_slot,
                    crate::tcp::TxItem::One(payload),
                    1,
                    len,
                )
                .is_err()
        );

        // 4. Even with `ctrl_tx` and `data_tx_ch` STILL ALIVE, all counters reconcile to exact 0!
        assert_eq!(backlog.ctrl_pending.load(Ordering::Acquire), 0);
        assert_eq!(backlog.bytes.load(Ordering::Acquire), 0);
        assert_eq!(backlog.slots.available_permits(), DATA_QUEUE_CAP);
        drop((ctrl_tx, data_tx_ch));
    }
}
