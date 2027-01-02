use std::collections::BTreeSet;
use std::io;
use std::net::Ipv4Addr;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use tokio::sync::{Mutex as AsyncMutex, MutexGuard};
#[cfg(target_os = "linux")]
use tun_rs::{GROTable, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use mesh_protocol::DEFAULT_INNER_MTU;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use mesh_protocol::IPV6_MIN_MTU;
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
    pub ips: Vec<IpNet>,
    pub mtu: u16,
    pub skip_conflict_check: bool,
}

impl TunConfig {
    pub fn new(name: impl Into<String>, virtual_ip: Ipv4Addr, prefix_len: u8) -> Self {
        let ips = Ipv4Net::new(virtual_ip, prefix_len)
            .map(|n| vec![IpNet::V4(n)])
            .unwrap_or_default();
        Self {
            name: name.into(),
            ips,
            mtu: DEFAULT_INNER_MTU,
            skip_conflict_check: false,
        }
    }

    pub fn with_ips(name: impl Into<String>, ips: Vec<IpNet>, mtu: u16) -> Self {
        Self {
            name: name.into(),
            ips,
            mtu,
            skip_conflict_check: false,
        }
    }

    pub fn primary_v4(&self) -> Option<Ipv4Net> {
        self.ips.iter().find_map(|n| match n {
            IpNet::V4(v4) => Some(*v4),
            IpNet::V6(_) => None,
        })
    }

    pub fn primary_v6(&self) -> Option<Ipv6Net> {
        self.ips.iter().find_map(|n| match n {
            IpNet::V6(v6) => Some(*v6),
            IpNet::V4(_) => None,
        })
    }

    pub fn has_v6(&self) -> bool {
        self.ips.iter().any(|n| matches!(n, IpNet::V6(_)))
    }

    pub fn virtual_ip(&self) -> Ipv4Addr {
        self.primary_v4()
            .map(|n| n.addr())
            .unwrap_or(Ipv4Addr::UNSPECIFIED)
    }

    pub fn prefix_len(&self) -> u8 {
        self.primary_v4().map(|n| n.prefix_len()).unwrap_or(0)
    }

    pub fn network_cidr(&self) -> Result<Ipv4Net, TunError> {
        self.primary_v4()
            .map(|n| n.trunc())
            .ok_or_else(|| TunError::Device("no IPv4 address configured on TUN".into()))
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

#[cfg(target_os = "linux")]
#[derive(Default)]
struct LinuxExitPolicy {
    v4: Option<Vec<Ipv4Net>>,
    v6: Option<Vec<Ipv6Net>>,
}

pub struct MeshTun {
    detached: AtomicBool,
    #[cfg(target_os = "linux")]
    exit_policy: Mutex<LinuxExitPolicy>,
    #[cfg(target_os = "windows")]
    exit_policy: Mutex<crate::windows_exit::WindowsExitState>,
    #[cfg(target_os = "windows")]
    if_index: u32,
    #[cfg(target_os = "windows")]
    if_luid: u64,
    dev: AsyncDevice,
    #[cfg(target_os = "linux")]
    extra_devs: Vec<AsyncDevice>,
    #[cfg(target_os = "linux")]
    extra_queues_detached: AtomicBool,
    offload_enabled: bool,
    reader: AsyncMutex<RecvBatch>,
    #[cfg(target_os = "linux")]
    extra_readers: Vec<AsyncMutex<RecvBatch>>,
    #[cfg(target_os = "linux")]
    writer: AsyncMutex<Option<GroWriter>>,
    name: String,
    local_ips: Mutex<Vec<IpNet>>,
    ips_dirty: AtomicBool,
    mtu: AtomicU16,
    mtu_lock: Mutex<()>,
    skip_conflict_check: bool,
    owned_routes: Option<Mutex<OwnedRouteTracker>>,
}

#[cfg(target_os = "linux")]
impl MeshTun {
    pub fn handover_routes(&self) -> (Vec<IpNet>, Option<Vec<Ipv4Net>>, Option<Vec<Ipv6Net>>) {
        let policy = self.exit_policy.lock().unwrap();
        (
            self.owned_routes
                .as_ref()
                .map(|r| r.lock().unwrap().owned_routes().iter().copied().collect())
                .unwrap_or_default(),
            policy.v4.clone(),
            policy.v6.clone(),
        )
    }
    pub fn inherit_routes(
        &self,
        routes: &[IpNet],
        exit_v4: Option<Vec<Ipv4Net>>,
        exit_v6: Option<Vec<Ipv6Net>>,
    ) {
        if let Some(tracker) = &self.owned_routes {
            let mut tracker = tracker.lock().unwrap();
            for net in routes {
                tracker.mark_added(*net);
            }
        }
        let mut policy = self.exit_policy.lock().unwrap();
        policy.v4 = exit_v4;
        policy.v6 = exit_v6;
    }
    pub fn detach_extra_queues(&self) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        if self.extra_devs.is_empty()
            || self.extra_queues_detached.swap(true, Ordering::AcqRel)
        {
            return Ok(());
        }
        // Linux TUNSETQUEUE = _IOW('T', 217, int) = 0x400454d9, IFF_DETACH_QUEUE = 0x0400.
        const TUNSETQUEUE: libc::c_ulong = 0x4004_54d9;
        const IFF_DETACH_QUEUE: libc::c_short = 0x0400;
        for q in &self.extra_devs {
            let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
            ifr.ifr_ifru.ifru_flags = IFF_DETACH_QUEUE;
            if unsafe { libc::ioctl(q.as_raw_fd(), TUNSETQUEUE as _, &ifr) } < 0 {
                self.extra_queues_detached.store(false, Ordering::Release);
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
    pub fn detach_for_handover(&self) {
        let _ = self.detach_extra_queues();
        self.detached.store(true, Ordering::Release)
    }
    pub fn handover_fd(&self) -> i32 {
        use std::os::fd::AsRawFd;
        self.dev.as_raw_fd()
    }
    pub fn prepare_fd_for_handover(&self) -> Result<i32, TunError> {
        self.detach_extra_queues()?;
        let fd = self.handover_fd();
        Self::set_cloexec(fd, false)?;
        Ok(fd)
    }
    fn set_cloexec(fd: i32, on: bool) -> io::Result<()> {
        let flags = if on { libc::FD_CLOEXEC } else { 0 };
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub fn from_inherited_fd(
        raw_fd: i32,
        cfg: &TunConfig,
        offload_enabled: bool,
    ) -> Result<Self, TunError> {
        if raw_fd < 3 {
            return Err(io::Error::other("invalid inherited descriptor").into());
        }
        Self::set_cloexec(raw_fd, true)?;
        let dev = unsafe { AsyncDevice::from_fd(raw_fd)? };
        if dev.name()? != cfg.name {
            return Err(io::Error::other("wrong TUN name").into());
        }
        let target_queues = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 4);
        let mut extra_devs = Vec::new();
        let mut extra_readers = Vec::new();
        for _ in 1..target_queues {
            match dev.try_clone() {
                Ok(q) => {
                    extra_devs.push(q);
                    extra_readers.push(AsyncMutex::new(RecvBatch::new(cfg.mtu, offload_enabled)));
                }
                Err(_) => break,
            }
        }
        Ok(Self {
            dev,
            extra_devs,
            extra_queues_detached: AtomicBool::new(false),
            detached: AtomicBool::new(false),
            offload_enabled,
            reader: AsyncMutex::new(RecvBatch::new(cfg.mtu, offload_enabled)),
            extra_readers,
            writer: AsyncMutex::new(None),
            name: cfg.name.clone(),
            local_ips: Mutex::new(cfg.ips.clone()),
            ips_dirty: AtomicBool::new(false),
            mtu: AtomicU16::new(cfg.mtu),
            mtu_lock: Mutex::new(()),
            skip_conflict_check: cfg.skip_conflict_check,
            owned_routes: Some(Mutex::new(OwnedRouteTracker::default())),
            exit_policy: Mutex::new(LinuxExitPolicy::default()),
        })
    }
}
impl MeshTun {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn open(_: &TunConfig) -> Result<Self, TunError> {
        Err(TunError::Device("platform-provided TUN fd required".into()))
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn open(cfg: &TunConfig) -> Result<Self, TunError> {
        if !cfg.skip_conflict_check {
            for &ip_net in &cfg.ips {
                check_local_route_conflict(ip_net.trunc(), Some(&cfg.name))?;
            }
        }

        let effective_mtu = if cfg.has_v6() {
            cfg.mtu.max(IPV6_MIN_MTU)
        } else {
            cfg.mtu
        };
        let first_v4 = cfg.primary_v4();
        let first_v6 = cfg.primary_v6();

        let builder = || {
            let mut builder = DeviceBuilder::new().name(&cfg.name);
            if let Some(v4) = first_v4 {
                builder = builder.ipv4(v4.addr(), v4.prefix_len(), None);
            }
            if let Some(v6) = first_v6 {
                builder = builder.ipv6(v6.addr(), v6.prefix_len());
            }
            // On Windows, mtu() also sets IPv6 MTU, which cannot be below 1280.
            #[cfg(target_os = "windows")]
            let builder = if cfg.has_v6() {
                builder.mtu(effective_mtu)
            } else {
                builder.mtu_v4(effective_mtu)
            };
            #[cfg(not(target_os = "windows"))]
            let builder = builder.mtu(effective_mtu);
            builder
        };
        #[cfg(target_os = "linux")]
        let target_queues = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 4);
        #[cfg(target_os = "linux")]
        let result = {
            let mq_attempt = if target_queues > 1 {
                Some(builder().offload(true).multi_queue(true).build_async())
            } else {
                None
            };
            match mq_attempt {
                Some(Ok(dev)) if dev.tcp_gso() => {
                    tracing::info!(
                        udp_gso = dev.udp_gso(),
                        queues = target_queues,
                        "enabled multi-queue TUN offload"
                    );
                    Ok((dev, true, true))
                }
                attempt => {
                    drop(attempt);
                    match builder().offload(true).build_async() {
                        Ok(dev) if dev.tcp_gso() => {
                            tracing::info!(udp_gso = dev.udp_gso(), "enabled TUN offload");
                            Ok((dev, true, false))
                        }
                        attempt => {
                            drop(attempt);
                            warn!("TUN offload unavailable, retrying without virtio header");
                            builder().build_async().map(|dev| (dev, false, false))
                        }
                    }
                }
            }
        };
        #[cfg(not(target_os = "linux"))]
        let result = builder().build_async().map(|dev| (dev, false, false));
        let (dev, offload_enabled, multi_queue) = result
            .map_err(|e| TunError::Device(format!("failed to create TUN '{}': {e}", cfg.name)))?;
        #[cfg(not(target_os = "linux"))]
        let _ = multi_queue;
        #[cfg(target_os = "linux")]
        let (extra_devs, extra_readers) = {
            let mut devs = Vec::new();
            let mut readers = Vec::new();
            if multi_queue {
                for _ in 1..target_queues {
                    match dev.try_clone() {
                        Ok(q) => {
                            devs.push(q);
                            readers
                                .push(AsyncMutex::new(RecvBatch::new(effective_mtu, offload_enabled)));
                        }
                        Err(e) => {
                            warn!(error = %e, "failed to clone TUN multi-queue fd");
                            break;
                        }
                    }
                }
            }
            (devs, readers)
        };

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
        // Add any additional IPv4/IPv6 addresses beyond the primary ones configured on DeviceBuilder.
        let mut applied_ips = Vec::with_capacity(cfg.ips.len());
        for &ip_net in &cfg.ips {
            let already_set =
                Some(ip_net) == first_v4.map(IpNet::V4) || Some(ip_net) == first_v6.map(IpNet::V6);
            if already_set {
                applied_ips.push(ip_net);
            } else {
                add_tun_address(&dev, &actual_name, ip_net)?;
                applied_ips.push(ip_net);
            }
        }
        tracing::info!(
            iface = %actual_name,
            ips = ?applied_ips,
            mtu = effective_mtu,
            "opened dual-stack L3 TUN interface"
        );

        Ok(Self {
            dev,
            #[cfg(target_os = "linux")]
            extra_devs,
            #[cfg(target_os = "linux")]
            extra_queues_detached: AtomicBool::new(false),
            detached: AtomicBool::new(false),
            offload_enabled,
            reader: AsyncMutex::new(RecvBatch::new(effective_mtu, offload_enabled)),
            #[cfg(target_os = "linux")]
            extra_readers,
            #[cfg(target_os = "linux")]
            writer: AsyncMutex::new(None),
            name: actual_name,
            local_ips: Mutex::new(applied_ips),
            ips_dirty: AtomicBool::new(false),
            mtu: AtomicU16::new(effective_mtu),
            mtu_lock: Mutex::new(()),
            skip_conflict_check: cfg.skip_conflict_check,
            owned_routes: Some(Mutex::new(OwnedRouteTracker::default())),
            #[cfg(target_os = "linux")]
            exit_policy: Mutex::new(LinuxExitPolicy::default()),
            #[cfg(target_os = "windows")]
            exit_policy: Mutex::new(crate::windows_exit::WindowsExitState::default()),
            #[cfg(target_os = "windows")]
            if_index,
            #[cfg(target_os = "windows")]
            if_luid,
        })
    }

    #[cfg(unix)]
    pub unsafe fn from_raw_fd(
        fd: std::os::fd::RawFd,
        virtual_ip: Ipv4Addr,
        prefix_len: u8,
        mtu: u16,
    ) -> Result<Self, TunError> {
        let ips = if virtual_ip.is_unspecified() {
            Vec::new()
        } else {
            vec![IpNet::V4(Ipv4Net::new(virtual_ip, prefix_len).map_err(
                |e| TunError::Device(format!("invalid cidr: {e}")),
            )?)]
        };
        unsafe { Self::from_raw_fd_ips(fd, ips, mtu) }
    }

    #[cfg(unix)]
    pub unsafe fn from_raw_fd_ips(
        fd: std::os::fd::RawFd,
        ips: Vec<IpNet>,
        mtu: u16,
    ) -> Result<Self, TunError> {
        use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
        if fd < 0 {
            return Err(TunError::Device("invalid TUN fd".into()));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self {
            detached: AtomicBool::new(false),
            dev: unsafe { AsyncDevice::from_fd(fd.into_raw_fd())? },
            #[cfg(target_os = "linux")]
            extra_devs: Vec::new(),
            #[cfg(target_os = "linux")]
            extra_queues_detached: AtomicBool::new(false),
            offload_enabled: false,
            reader: AsyncMutex::new(RecvBatch::new(mtu, false)),
            #[cfg(target_os = "linux")]
            extra_readers: Vec::new(),
            #[cfg(target_os = "linux")]
            writer: AsyncMutex::new(None),
            name: "external".into(),
            local_ips: Mutex::new(ips),
            ips_dirty: AtomicBool::new(false),
            mtu: AtomicU16::new(mtu),
            mtu_lock: Mutex::new(()),
            skip_conflict_check: true,
            owned_routes: None,
            #[cfg(target_os = "linux")]
            exit_policy: Mutex::new(LinuxExitPolicy::default()),
        })
    }

    pub fn local_ips(&self) -> Vec<IpNet> {
        self.local_ips.lock().unwrap().clone()
    }

    pub fn ips_dirty(&self) -> bool {
        self.ips_dirty.load(Ordering::Acquire)
    }

    pub fn prefix_len(&self) -> u8 {
        self.local_ips
            .lock()
            .unwrap()
            .iter()
            .find_map(|n| match n {
                IpNet::V4(v4) => Some(v4.prefix_len()),
                IpNet::V6(_) => None,
            })
            .unwrap_or(0)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn local_ip(&self) -> Ipv4Addr {
        self.local_ips
            .lock()
            .unwrap()
            .iter()
            .find_map(|n| match n {
                IpNet::V4(v4) => Some(v4.addr()),
                IpNet::V6(_) => None,
            })
            .unwrap_or(Ipv4Addr::UNSPECIFIED)
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn reconcile_ips(&self, desired: &[IpNet]) -> Result<(), TunError> {
        *self.local_ips.lock().unwrap() = desired.to_vec();
        Ok(())
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    /// Hot-reload the local TUN interface IPv4/IPv6 addresses without recreating the TUN fd.
    /// Handles prefix-only changes safely (remove old prefix before adding new prefix) and
    /// checks local interface conflicts before adding new addresses.
    pub fn reconcile_ips(&self, desired: &[IpNet]) -> Result<(), TunError> {
        if self.owned_routes.is_none() {
            // Platform-provided fd (Android/iOS): just record state; caller recreates VpnService.
            *self.local_ips.lock().unwrap() = desired.to_vec();
            return Ok(());
        }
        let mut current = self.local_ips.lock().unwrap();
        if current.as_slice() == desired && !self.ips_dirty.load(Ordering::Acquire) {
            return Ok(());
        }
        let old_set: BTreeSet<IpNet> = current.iter().copied().collect();
        let new_set: BTreeSet<IpNet> = desired.iter().copied().collect();

        // 1. Validate local conflicts for all newly added prefixes first (fail before mutating).
        if !self.skip_conflict_check {
            for &net in new_set.difference(&old_set) {
                check_local_route_conflict(net.trunc(), Some(&self.name))?;
            }
        }

        // Mark dirty before any kernel mutation so rollback/partial failures can never be
        // masked by the equality fast path; cleared only after full verification succeeds (M-01).
        self.ips_dirty.store(true, Ordering::Release);

        // 2. For prefix-only changes (same host IP, different prefix), remove old prefix first
        //    so removing old cannot delete the newly added address. Roll back on failure.
        let new_addrs: BTreeSet<std::net::IpAddr> = new_set.iter().map(IpNet::addr).collect();
        let mut removed_early: Vec<IpNet> = Vec::new();
        for &old in old_set.difference(&new_set) {
            if new_addrs.contains(&old.addr()) {
                if let Err(err) = remove_tun_address(&self.dev, &self.name, old) {
                    for &prev in &removed_early {
                        if !current.contains(&prev)
                            && add_tun_address(&self.dev, &self.name, prev).is_ok()
                        {
                            current.push(prev);
                        }
                    }
                    return Err(err);
                }
                current.retain(|x| *x != old);
                removed_early.push(old);
            }
        }

        // 3. Add all new addresses incrementally; on failure, first remove partially-added new
        //    addresses (avoiding same-IP dual-prefix conflicts), then restore early-removed prefixes.
        let mut added_new: Vec<IpNet> = Vec::new();
        for &net in new_set.difference(&old_set) {
            if let Err(err) = add_tun_address(&self.dev, &self.name, net) {
                for &added in added_new.iter().rev() {
                    if remove_tun_address(&self.dev, &self.name, added).is_ok() {
                        current.retain(|x| *x != added);
                    }
                }
                for &old in &removed_early {
                    if !current.contains(&old)
                        && add_tun_address(&self.dev, &self.name, old).is_ok()
                    {
                        current.push(old);
                    }
                }
                return Err(err);
            }
            if !current.contains(&net) {
                current.push(net);
            }
            added_new.push(net);
        }

        // 4. Remove remaining obsolete addresses.
        let mut remove_err: Option<TunError> = None;
        for &old in old_set.difference(&new_set) {
            if removed_early.contains(&old) {
                continue;
            }
            match remove_tun_address(&self.dev, &self.name, old) {
                Ok(()) => current.retain(|x| *x != old),
                Err(e) => {
                    warn!(iface = %self.name, ip = %old, error = %e, "failed to remove old TUN IP");
                    if remove_err.is_none() {
                        remove_err = Some(e);
                    }
                }
            }
        }
        // On Linux with promote_secondaries=0, deleting a primary IPv4 can drop both obsolete and
        // desired secondary IPv4s in the same subnet. Always verify actual kernel addresses even
        // after a remove_err: treat confirmed-absent obsolete addresses as removed, re-add any
        // missing desired addresses, and keep ips_dirty=true until kernel state matches desired.
        #[cfg(target_os = "linux")]
        {
            let ifaces = match if_addrs::get_if_addrs() {
                Ok(ifaces) => ifaces,
                Err(e) => {
                    self.ips_dirty.store(true, Ordering::Release);
                    return Err(TunError::Device(format!(
                        "failed to verify kernel addresses on {}: {e}",
                        self.name
                    )));
                }
            };
            let present: BTreeSet<std::net::IpAddr> = ifaces
                .into_iter()
                .filter(|i| i.name == self.name)
                .map(|i| i.ip())
                .collect();
            // Drop any obsolete IP from `current` that is confirmed absent from the kernel.
            current.retain(|x| new_set.contains(x) || present.contains(&x.addr()));
            let obsolete_still_present = current.iter().any(|x| !new_set.contains(x));
            let mut missing_err: Option<TunError> = None;
            for &net in desired {
                if !present.contains(&net.addr()) {
                    if let Err(e) = add_tun_address(&self.dev, &self.name, net) {
                        current.retain(|x| *x != net);
                        if missing_err.is_none() {
                            missing_err = Some(e);
                        }
                    } else if !current.contains(&net) {
                        current.push(net);
                    }
                }
            }
            if obsolete_still_present {
                self.ips_dirty.store(true, Ordering::Release);
                return Err(remove_err.unwrap_or_else(|| {
                    TunError::Device(format!("obsolete address still present on {}", self.name))
                }));
            }
            if let Some(err) = missing_err {
                self.ips_dirty.store(true, Ordering::Release);
                return Err(err);
            }
        }
        #[cfg(not(target_os = "linux"))]
        if let Some(err) = remove_err {
            self.ips_dirty.store(true, Ordering::Release);
            return Err(err);
        }
        *current = desired.to_vec();
        self.ips_dirty.store(false, Ordering::Release);
        tracing::info!(iface = %self.name, ips = ?desired, "hot-updated TUN addresses");
        Ok(())
    }

    pub fn mtu(&self) -> u16 {
        self.mtu.load(Ordering::Acquire)
    }

    pub fn set_mtu(&self, mtu: u16) -> Result<(), TunError> {
        let _guard = self.mtu_lock.lock().unwrap();
        let current = self.mtu.load(Ordering::Acquire);
        if current == mtu {
            return Ok(());
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if self.owned_routes.is_some() {
            set_tun_mtu(&self.dev, &self.name, mtu)?;
        }
        self.mtu.store(mtu, Ordering::Release);
        tracing::info!(iface = %self.name, mtu, "hot-updated TUN MTU");
        Ok(())
    }

    pub fn offload_enabled(&self) -> bool {
        self.offload_enabled
    }

    pub fn queue_count(&self) -> usize {
        #[cfg(target_os = "linux")]
        {
            1 + self.extra_devs.len()
        }
        #[cfg(not(target_os = "linux"))]
        {
            1
        }
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn queue_dev(&self, queue: usize) -> &AsyncDevice {
        if queue == 0 || self.extra_devs.is_empty() {
            &self.dev
        } else {
            let idx = queue % (1 + self.extra_devs.len());
            if idx == 0 {
                &self.dev
            } else {
                &self.extra_devs[idx - 1]
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn queue_index_for_packet(&self, pkt: &[u8]) -> usize {
        let total = 1 + self.extra_devs.len();
        if total <= 1 {
            return 0;
        }
        queue_index_for_ip(mesh_protocol::gso::ip_payload(pkt), total)
    }

    pub async fn recv_batch(&self) -> io::Result<MutexGuard<'_, RecvBatch>> {
        self.recv_with_gso(|_, _| false).await
    }

    pub async fn recv_with_gso(
        &self,
        accept: impl FnMut(&mut Vec<u8>, usize) -> bool,
    ) -> io::Result<MutexGuard<'_, RecvBatch>> {
        self.recv_with_gso_on(0, accept).await
    }

    pub async fn recv_with_gso_on(
        &self,
        queue: usize,
        mut accept: impl FnMut(&mut Vec<u8>, usize) -> bool,
    ) -> io::Result<MutexGuard<'_, RecvBatch>> {
        #[cfg(not(target_os = "linux"))]
        let _ = (&mut accept, queue);
        #[cfg(target_os = "linux")]
        let (dev, reader_lock) = if queue == 0 || queue > self.extra_devs.len() {
            (&self.dev, &self.reader)
        } else {
            (&self.extra_devs[queue - 1], &self.extra_readers[queue - 1])
        };
        #[cfg(not(target_os = "linux"))]
        let (dev, reader_lock) = (&self.dev, &self.reader);
        let mut reader = reader_lock.lock().await;
        let batch = &mut *reader;
        while batch.pending.is_empty() {
            #[cfg(target_os = "linux")]
            if self.offload_enabled {
                use mesh_protocol::gso::HEADROOM;
                let mut end = 0;
                let mut gso_accepted = 0usize;
                let mut gso_bytes = 0usize;
                for _ in 0..64 {
                    let n = if let Some(n) = batch.deferred.take() {
                        n
                    } else if end == 0 && gso_accepted == 0 {
                        dev.recv(&mut batch.original[HEADROOM..]).await?
                    } else if let Ok(n) = dev.try_recv(&mut batch.original[HEADROOM..]) {
                        n
                    } else {
                        break;
                    };
                    if n >= VIRTIO_NET_HDR_LEN
                        && matches!(
                            batch.original[HEADROOM + 1],
                            tun_rs::VIRTIO_NET_HDR_GSO_TCPV4 | tun_rs::VIRTIO_NET_HDR_GSO_TCPV6
                        )
                    {
                        if end != 0 {
                            batch.deferred = Some(n);
                            break;
                        }
                        if accept(&mut batch.original, n) {
                            gso_accepted += 1;
                            gso_bytes += n;
                            if gso_accepted >= 16 || gso_bytes >= 512 * 1024 {
                                return Ok(reader);
                            }
                            continue;
                        }
                    }
                    let count = match split::unpack(
                        &mut batch.original[HEADROOM..HEADROOM + n],
                        &mut batch.buffers[end..],
                        &mut batch.sizes[end..],
                    ) {
                        Ok(count) => count,
                        Err(err) => {
                            tracing::debug!(error = %err, bytes = n, "dropped malformed TUN offload packet");
                            continue;
                        }
                    };
                    let cur_mtu = self.mtu.load(Ordering::Relaxed);
                    if batch.sizes[end..end + count]
                        .iter()
                        .all(|&n| n <= usize::from(cur_mtu))
                    {
                        end += count;
                    }
                    if end >= 64 {
                        break;
                    }
                }
                if gso_accepted > 0 && end == 0 {
                    return Ok(reader);
                }
                batch.pending = 0..end;
                continue;
            }
            batch.sizes[0] = dev.recv(&mut batch.buffers[0]).await?;
            batch.pending = 0..1;
            for i in 1..batch.buffers.len() {
                let Ok(n) = dev.try_recv(&mut batch.buffers[i]) else {
                    break;
                };
                batch.sizes[i] = n;
                batch.pending.end += 1;
            }
        }
        Ok(reader)
    }

    /// Synchronously write leading TCP GSO packets directly to TUN without async/Box overhead.
    /// Stops at the first non-GSO packet, `WouldBlock`, or hard error and always returns the
    /// exact count of already-injected packets alongside any hard error so callers never
    /// duplicate an already-delivered prefix.
    #[inline]
    pub fn try_send_gso_batch(&self, packets: &[bytes::Bytes]) -> (usize, Option<io::Error>) {
        #[cfg(target_os = "linux")]
        if self.offload_enabled {
            let cur_mtu = self.mtu.load(Ordering::Relaxed);
            let mut sent = 0;
            for pkt in packets {
                if pkt.first() != Some(&1) {
                    break;
                }
                if !mesh_protocol::gso::valid(pkt, cur_mtu) {
                    return (sent, Some(io::Error::other("invalid TCP GSO packet")));
                }
                let dev = self.queue_dev(self.queue_index_for_packet(pkt));
                match dev.try_send(pkt) {
                    Ok(_) => sent += 1,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return (sent, Some(e)),
                }
            }
            return (sent, None);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = packets;
        (0, None)
    }

    pub async fn send_batch(&self, packets: &[bytes::Bytes]) -> io::Result<()> {
        match self.send_batch_counted(packets).await {
            (_, None) => Ok(()),
            (_, Some(e)) => Err(e),
        }
    }

    /// Write a batch of packets to TUN, returning `(delivered_packets, first_error)` so callers
    /// can maintain exact drop telemetry even on mid-batch errors.
    pub async fn send_batch_counted(&self, packets: &[bytes::Bytes]) -> (usize, Option<io::Error>) {
        let mut delivered = 0usize;
        #[cfg(target_os = "linux")]
        if self.offload_enabled {
            let mut remaining = packets;
            let mut stack = [0u8; VIRTIO_NET_HDR_LEN + 2048];
            while !remaining.is_empty() {
                if remaining[0].first() == Some(&1) {
                    let cur_mtu = self.mtu.load(Ordering::Relaxed);
                    if !mesh_protocol::gso::valid(&remaining[0], cur_mtu) {
                        return (delivered, Some(io::Error::other("invalid TCP GSO packet")));
                    }
                    let dev = self.queue_dev(self.queue_index_for_packet(&remaining[0]));
                    let res = match dev.try_send(&remaining[0]) {
                        Ok(_) => Ok(()),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            dev.send(&remaining[0]).await.map(|_| ())
                        }
                        Err(e) => Err(e),
                    };
                    if let Err(e) = res {
                        return (delivered, Some(e));
                    }
                    delivered += 1;
                    remaining = &remaining[1..];
                    continue;
                }
                // Pure TCP ACKs / tiny control packets (<= 80B, covering IPv4 + IPv6 TCP ACKs
                // with 12-byte timestamp options) cannot be GRO-coalesced; bypass GROTable lock
                // and heap buffers while preserving flow-consistent queue hashing.
                if remaining[0].len() <= 80 {
                    let frame = framed(&remaining[0], &mut stack);
                    let dev = self.queue_dev(self.queue_index_for_packet(&remaining[0]));
                    let res = match dev.try_send(&frame) {
                        Ok(_) => Ok(()),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            dev.send(&frame).await.map(|_| ())
                        }
                        Err(e) => Err(e),
                    };
                    if let Err(e) = res {
                        return (delivered, Some(e));
                    }
                    delivered += 1;
                    remaining = &remaining[1..];
                    continue;
                }
                let q = self.queue_index_for_packet(&remaining[0]);
                let dev = self.queue_dev(q);
                let mut writer = self.writer.lock().await;
                let GroWriter { table, buffers } = writer.get_or_insert_with(|| GroWriter {
                    table: GROTable::new(),
                    buffers: Vec::new(),
                });
                let n = remaining
                    .iter()
                    .take(IDEAL_BATCH_SIZE)
                    .take_while(|p| {
                        p.first() != Some(&1)
                            && p.len() > 80
                            && self.queue_index_for_packet(p) == q
                    })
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
                    let res = match dev.try_send(&buffers[0]) {
                        Ok(_) => Ok(()),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            dev.send(&buffers[0]).await.map(|_| ())
                        }
                        Err(e) => Err(e),
                    };
                    if let Err(e) = res {
                        return (delivered, Some(e));
                    }
                    delivered += count;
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
                if let Err(e) = dev
                    .send_multiple(table, &mut buffers[..chunk.len()], VIRTIO_NET_HDR_LEN)
                    .await
                {
                    return (delivered, Some(e));
                }
                delivered += chunk.len();
            }
            return (delivered, None);
        }
        for pkt in packets {
            if let Err(e) = self.dev.send(pkt).await {
                return (delivered, Some(e));
            }
            delivered += 1;
        }
        (delivered, None)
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
            let dev = self.queue_dev(self.queue_index_for_packet(pkt));
            return Ok(dev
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
            let dev = self.queue_dev(self.queue_index_for_packet(pkt));
            return Ok(dev
                .try_send(&framed(pkt, &mut [0; VIRTIO_NET_HDR_LEN + 2048]))?
                .saturating_sub(VIRTIO_NET_HDR_LEN));
        }
        self.dev.try_send(pkt)
    }

    /// Reconcile OS routes for approved subnet CIDRs (IPv4 & IPv6) and cross-subnet peer host routes,
    /// checking local conflicts first and only mutating routes owned by this tool.
    pub fn reconcile_subnet_routes(&self, desired: &BTreeSet<IpNet>) -> Result<(), TunError> {
        let Some(routes) = &self.owned_routes else {
            return Ok(());
        };
        let mut tracker = routes.lock().unwrap();
        let (to_add, to_remove) = tracker.diff(desired);
        let mut first_err: Option<TunError> = None;
        for net in to_remove {
            match delete_os_route(&self.name, net) {
                Ok(()) => tracker.mark_removed(net),
                Err(e) => {
                    warn!(iface = %self.name, cidr = %net, error = %e, "failed to delete owned route; keeping ownership for retry");
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        for net in to_add {
            if !self.skip_conflict_check {
                if let Err(e) = check_local_route_conflict(net, Some(&self.name)) {
                    warn!(iface = %self.name, cidr = %net, error = %e, "route conflicts with local interface; skipping");
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                    continue;
                }
            }
            match install_os_route(&self.name, net) {
                Ok(()) => tracker.mark_added(net),
                Err(e) => {
                    warn!(iface = %self.name, cidr = %net, error = %e, "failed to install owned route; continuing");
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    /// Remove every subnet route installed by this daemon (never touching default or foreign routes).
    pub fn cleanup_owned_routes(&self) {
        if self.detached.load(Ordering::Acquire) {
            return;
        }
        let Some(routes) = &self.owned_routes else {
            return;
        };
        let mut tracker = routes.lock().unwrap();
        let all: Vec<IpNet> = tracker.owned_routes().iter().copied().collect();
        for net in all {
            match delete_os_route(&self.name, net) {
                Ok(()) => tracker.mark_removed(net),
                Err(e) => {
                    warn!(iface = %self.name, cidr = %net, error = %e, "failed to clean up owned route");
                }
            }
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
fn exit_batch<N: Copy + Ord + std::fmt::Display>(
    iface: &str,
    previous: Option<&[N]>,
    nets: &[N],
) -> String {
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
fn run_batch(family_flag: &str, script: &str) -> io::Result<()> {
    use std::{io::Write, process::Stdio};
    let mut child = Command::new("ip")
        .args([family_flag, "-batch", "-"])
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
fn clear_policy(family_flag: &str) {
    for rule in RULES.iter().rev() {
        let _ = std::process::Command::new("ip")
            .args([family_flag, "rule", "del"])
            .args(rule.split_whitespace())
            .output();
    }
    let _ = std::process::Command::new("ip")
        .args([family_flag, "route", "flush", "table", "5203"])
        .output();
}
#[cfg(target_os = "linux")]
fn reconcile_linux_family<N: Copy + Ord + std::fmt::Display>(
    iface: &str,
    family_flag: &str,
    state: &mut Option<Vec<N>>,
    desired: Option<&[N]>,
) -> Result<(), TunError> {
    let Some(nets) = desired else {
        if state.take().is_some() {
            clear_policy(family_flag);
        }
        return Ok(());
    };
    if state.as_deref() == Some(nets) {
        return Ok(());
    }
    if iface.contains(char::is_whitespace) || iface.contains(['\\', '#']) {
        return Err(TunError::RouteCommand("invalid interface".into()));
    }
    let script = exit_batch(iface, state.as_deref(), nets);
    if state.is_none() {
        clear_policy(family_flag);
    }
    if let Err(err) = run_batch(family_flag, &script) {
        clear_policy(family_flag);
        if let Some(old) = state.take() {
            match run_batch(family_flag, &exit_batch(iface, None, &old)) {
                Ok(()) => *state = Some(old),
                Err(e) => {
                    clear_policy(family_flag);
                    warn!("failed to restore {family_flag} exit routes: {e}");
                }
            }
        }
        return Err(TunError::RouteCommand(format!(
            "ip {family_flag} -batch (ip-full required): {err}"
        )));
    }
    *state = Some(nets.to_vec());
    Ok(())
}
impl MeshTun {
    pub fn cleanup_exit_routes(&self) {
        if self.detached.load(Ordering::Acquire) {
            return;
        }
        let _ = self.reconcile_exit_routes_dual(None, None);
    }
    pub fn reconcile_exit_routes(&self, active: bool, nets: &[Ipv4Net]) -> Result<(), TunError> {
        self.reconcile_exit_routes_dual(active.then_some(nets), None)
    }
    pub fn reconcile_exit_routes_dual(
        &self,
        v4: Option<&[Ipv4Net]>,
        v6: Option<&[Ipv6Net]>,
    ) -> Result<(), TunError> {
        self.reconcile_exit_routes_dual_with_underlay(v4, v6, |_, _| Ok(()))
    }
    pub fn reconcile_exit_routes_with_underlay<F>(
        &self,
        active: bool,
        nets: &[Ipv4Net],
        mut on_underlay: F,
    ) -> Result<(), TunError>
    where
        F: FnMut(Option<u32>) -> Result<(), TunError>,
    {
        self.reconcile_exit_routes_dual_with_underlay(
            active.then_some(nets),
            None,
            |v4_if, _| on_underlay(v4_if),
        )
    }
    pub fn reconcile_exit_routes_dual_with_underlay<F>(
        &self,
        v4: Option<&[Ipv4Net]>,
        v6: Option<&[Ipv6Net]>,
        on_underlay: F,
    ) -> Result<(), TunError>
    where
        F: FnMut(Option<u32>, Option<u32>) -> Result<(), TunError>,
    {
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let _ = (v4, v6, on_underlay);
        #[cfg(target_os = "windows")]
        {
            if self.owned_routes.is_none() {
                return Ok(());
            }
            let mut state = self.exit_policy.lock().unwrap();
            state.reconcile_dual(self.if_index, self.if_luid, v4, v6, on_underlay)?;
        }
        #[cfg(target_os = "linux")]
        {
            let _ = on_underlay;
            if self.owned_routes.is_none() {
                return Ok(());
            }
            let mut state = self.exit_policy.lock().unwrap();
            let res_v4 = reconcile_linux_family(&self.name, "-4", &mut state.v4, v4);
            let res_v6 = reconcile_linux_family(&self.name, "-6", &mut state.v6, v6);
            res_v4.and(res_v6)?;
        }
        Ok(())
    }
}
#[cfg(target_os = "linux")]
#[inline]
fn queue_index_for_ip(ip: &[u8], total: usize) -> usize {
    if total <= 1 || ip.len() < 20 {
        return 0;
    }
    match ip[0] >> 4 {
        4 => {
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            let is_fragment = (ip[6] & 0x3f) != 0 || ip[7] != 0;
            let proto = ip[9];
            if !is_fragment
                && matches!(proto, mesh_protocol::IPPROTO_TCP | mesh_protocol::IPPROTO_UDP)
                && ihl >= 20
                && ip.len() >= ihl + 4
            {
                let ports = u32::from_ne_bytes([ip[ihl], ip[ihl + 1], ip[ihl + 2], ip[ihl + 3]]);
                return (ports.wrapping_mul(0x9e37_79b1) >> 24) as usize % total;
            }
            0
        }
        6 if ip.len() >= 44 => {
            let next_hdr = ip[6];
            if matches!(
                next_hdr,
                mesh_protocol::IPPROTO_TCP | mesh_protocol::IPPROTO_UDP
            ) {
                let ports = u32::from_ne_bytes([ip[40], ip[41], ip[42], ip[43]]);
                return (ports.wrapping_mul(0x9e37_79b1) >> 24) as usize % total;
            }
            0
        }
        _ => 0,
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn queue_index_handles_fragments_and_v6_extensions_deterministically() {
    // Non-fragment IPv4 TCP hashes deterministically by ports.
    let mut v4 = vec![0u8; 40];
    v4[0] = 0x45;
    v4[9] = mesh_protocol::IPPROTO_TCP;
    v4[20..24].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    let q = queue_index_for_ip(&v4, 4);
    assert!(q < 4);
    // Same flow with larger payload hashes identically.
    let mut v4_big = v4.clone();
    v4_big.resize(1280, 0xaa);
    assert_eq!(queue_index_for_ip(&v4_big, 4), q);
    // IPv4 fragment falls back safely to queue 0 instead of reading bogus ports.
    let mut v4_frag = v4.clone();
    v4_frag[6] = 0x20; // MF flag
    assert_eq!(queue_index_for_ip(&v4_frag, 4), 0);
    // IPv6 TCP hashes deterministically; IPv6 with extension header falls back to queue 0.
    let mut v6 = vec![0u8; 60];
    v6[0] = 0x60;
    v6[6] = mesh_protocol::IPPROTO_TCP;
    v6[40..44].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    assert_eq!(queue_index_for_ip(&v6, 4), q);
    let mut v6_ext = v6.clone();
    v6_ext[6] = 44; // Fragment extension header
    assert_eq!(queue_index_for_ip(&v6_ext, 4), 0);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn policy_changes_keep_default_route() {
    let old: [Ipv4Net; 1] = ["1.1.8.0/24".parse().unwrap()];
    let script = exit_batch("mesh0", None, &old);
    assert!(script.starts_with(
        "route replace default dev mesh0 table 5203\nroute replace throw 1.1.8.0/24 table 5203\n"
    ));
    assert_eq!(script.matches("rule add").count(), 3);
    assert_eq!(
        exit_batch("mesh0", Some(&old), &[]),
        "route del throw 1.1.8.0/24 table 5203\n"
    );
    let old_v6: [Ipv6Net; 1] = ["2400:da00::/32".parse().unwrap()];
    let script_v6 = exit_batch("mesh0", None, &old_v6);
    assert!(script_v6.starts_with(
        "route replace default dev mesh0 table 5203\nroute replace throw 2400:da00::/32 table 5203\n"
    ));
    assert_eq!(script_v6.matches("rule add").count(), 3);
    assert_eq!(
        exit_batch("mesh0", Some(&old_v6), &[]),
        "route del throw 2400:da00::/32 table 5203\n"
    );
}
impl Drop for MeshTun {
    fn drop(&mut self) {
        self.cleanup_exit_routes();
        self.cleanup_owned_routes();
    }
}

#[cfg(target_os = "linux")]
fn add_tun_address(dev: &AsyncDevice, iface: &str, net: IpNet) -> Result<(), TunError> {
    let direct = match net {
        IpNet::V4(v4) => dev.add_address_v4(v4.addr(), v4.prefix_len()),
        IpNet::V6(v6) => dev.add_address_v6(v6.addr(), v6.prefix_len()),
    };
    if direct.is_ok() {
        return Ok(());
    }
    let family_flag = if matches!(net, IpNet::V6(_)) {
        "-6"
    } else {
        "-4"
    };
    let status = Command::new("ip")
        .args([
            family_flag,
            "addr",
            "replace",
            &net.to_string(),
            "dev",
            iface,
        ])
        .status()
        .map_err(|e| TunError::Device(format!("spawn ip addr replace: {e}")))?;
    if !status.success() {
        return Err(TunError::Device(format!(
            "ip {family_flag} addr replace {net} dev {iface} exited with {status}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_tun_address(dev: &AsyncDevice, iface: &str, net: IpNet) -> Result<(), TunError> {
    // Prefer `ip addr del <ip>/<prefix>` on Linux so prefix-only changes never delete the new prefix.
    let family_flag = if matches!(net, IpNet::V6(_)) {
        "-6"
    } else {
        "-4"
    };
    if let Ok(status) = Command::new("ip")
        .args([family_flag, "addr", "del", &net.to_string(), "dev", iface])
        .status()
        && status.success()
    {
        return Ok(());
    }
    dev.remove_address(net.addr())
        .map_err(|e| TunError::Device(format!("remove TUN address {net}: {e}")))
}

#[cfg(target_os = "linux")]
fn set_tun_mtu(dev: &AsyncDevice, iface: &str, mtu: u16) -> Result<(), TunError> {
    if dev.set_mtu(mtu).is_ok() {
        return Ok(());
    }
    let status = Command::new("ip")
        .args(["link", "set", "dev", iface, "mtu", &mtu.to_string()])
        .status()
        .map_err(|e| TunError::Device(format!("spawn ip link set mtu: {e}")))?;
    if !status.success() {
        return Err(TunError::Device(format!(
            "ip link set dev {iface} mtu {mtu} exited with {status}"
        )));
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "ios")))]
fn set_tun_mtu(dev: &AsyncDevice, _iface: &str, mtu: u16) -> Result<(), TunError> {
    dev.set_mtu(mtu)
        .map_err(|e| TunError::Device(format!("set TUN MTU {mtu}: {e}")))
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "ios")))]
fn add_tun_address(dev: &AsyncDevice, _iface: &str, net: IpNet) -> Result<(), TunError> {
    let res = match net {
        IpNet::V4(v4) => dev.add_address_v4(v4.addr(), v4.prefix_len()),
        IpNet::V6(v6) => dev.add_address_v6(v6.addr(), v6.prefix_len()),
    };
    res.map_err(|e| TunError::Device(format!("add TUN address {net}: {e}")))
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "ios")))]
fn remove_tun_address(dev: &AsyncDevice, _iface: &str, net: IpNet) -> Result<(), TunError> {
    dev.remove_address(net.addr())
        .map_err(|e| TunError::Device(format!("remove TUN address {net}: {e}")))
}

#[cfg(target_os = "linux")]
fn install_os_route(iface: &str, cidr: IpNet) -> Result<(), TunError> {
    let family_flag = if matches!(cidr, IpNet::V6(_)) {
        "-6"
    } else {
        "-4"
    };
    // Use `add` instead of `replace` so we never silently clobber an existing system/VPN route.
    let output = Command::new("ip")
        .args([family_flag, "route", "add", &cidr.to_string(), "dev", iface])
        .output()
        .map_err(|e| TunError::RouteCommand(format!("spawn ip route add: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TunError::RouteCommand(format!(
            "ip {family_flag} route add {cidr} dev {iface} failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn delete_os_route(iface: &str, cidr: IpNet) -> Result<(), TunError> {
    let family_flag = if matches!(cidr, IpNet::V6(_)) {
        "-6"
    } else {
        "-4"
    };
    let status = Command::new("ip")
        .args([family_flag, "route", "del", &cidr.to_string(), "dev", iface])
        .status()
        .map_err(|e| TunError::RouteCommand(format!("spawn ip route del: {e}")))?;
    if !status.success() {
        return Err(TunError::RouteCommand(format!(
            "ip {family_flag} route del {cidr} dev {iface} exited with {status}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn install_os_route(iface: &str, cidr: IpNet) -> Result<(), TunError> {
    let family = if matches!(cidr, IpNet::V6(_)) {
        "ipv6"
    } else {
        "ipv4"
    };
    let status = Command::new("netsh")
        .args([
            "interface",
            family,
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
            "netsh {family} add route {cidr} {iface} exited with {status}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn delete_os_route(iface: &str, cidr: IpNet) -> Result<(), TunError> {
    let family = if matches!(cidr, IpNet::V6(_)) {
        "ipv6"
    } else {
        "ipv4"
    };
    let status = Command::new("netsh")
        .args([
            "interface",
            family,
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
            "netsh {family} delete route {cidr} {iface} exited with {status}"
        )));
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn install_os_route(_iface: &str, _cidr: IpNet) -> Result<(), TunError> {
    Err(TunError::RouteCommand(
        "OS route installation only implemented for Linux and Windows".into(),
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn delete_os_route(_iface: &str, _cidr: IpNet) -> Result<(), TunError> {
    Ok(())
}
