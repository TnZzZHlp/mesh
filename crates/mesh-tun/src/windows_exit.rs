use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use tracing::warn;

use crate::bypass::normalize_windows_bypass_nets;
use crate::error::TunError;

pub(crate) const TUN_EXIT_ROUTE_METRIC: u32 = 5;
pub(crate) const BYPASS_ROUTE_METRIC: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PhysicalGateway {
    pub if_index: u32,
    pub if_luid: u64,
    pub next_hop: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstallOutcome {
    Created,
    AlreadyExists,
}

pub(crate) trait RouteBackend {
    fn discover_physical_default_route(
        &self,
        tun_if_index: u32,
    ) -> Result<PhysicalGateway, TunError>;
    fn install_route(
        &mut self,
        luid: u64,
        dest: Ipv4Net,
        next_hop: Ipv4Addr,
        metric: u32,
    ) -> Result<InstallOutcome, TunError>;
    fn delete_route(
        &mut self,
        luid: u64,
        dest: Ipv4Net,
        next_hop: Ipv4Addr,
    ) -> Result<(), TunError>;
    fn route_exists(&self, luid: u64, dest: Ipv4Net, next_hop: Ipv4Addr) -> bool;
    fn list_routes_for_luid(&self, luid: u64) -> Result<BTreeSet<(Ipv4Net, Ipv4Addr)>, TunError>;
}

pub(crate) fn tun_half_routes() -> [Ipv4Net; 2] {
    [
        "0.0.0.0/1".parse().unwrap(),
        "128.0.0.0/1".parse().unwrap(),
    ]
}

#[derive(Debug, Default)]
pub(crate) struct WindowsExitState {
    gateway: Option<PhysicalGateway>,
    desired_bypass: BTreeSet<Ipv4Net>,
    owned_bypass: BTreeSet<(PhysicalGateway, Ipv4Net)>,
    owned_tun_routes: BTreeSet<Ipv4Net>,
    tun_routes_active: bool,
    underlay_if_index: Option<u32>,
}

impl WindowsExitState {
    pub(crate) fn reconcile_with_backend<B, F>(
        &mut self,
        backend: &mut B,
        tun_if_index: u32,
        tun_luid: u64,
        active: bool,
        raw_nets: &[Ipv4Net],
        mut on_underlay: F,
    ) -> Result<(), TunError>
    where
        B: RouteBackend,
        F: FnMut(Option<u32>) -> Result<(), TunError>,
    {
        if !active {
            let mut first_err: Option<TunError> = None;

            let owned_tun: Vec<Ipv4Net> = self.owned_tun_routes.iter().copied().collect();
            for half in owned_tun {
                match backend.delete_route(tun_luid, half, Ipv4Addr::UNSPECIFIED) {
                    Ok(()) => {
                        self.owned_tun_routes.remove(&half);
                    }
                    Err(err) => {
                        warn!("failed to remove Windows TUN exit route {half}: {err}");
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }

            let owned_bypass: Vec<(PhysicalGateway, Ipv4Net)> =
                self.owned_bypass.iter().copied().collect();
            for (gw, net) in owned_bypass {
                match backend.delete_route(gw.if_luid, net, gw.next_hop) {
                    Ok(()) => {
                        self.owned_bypass.remove(&(gw, net));
                    }
                    Err(err) => {
                        warn!("failed to remove Windows bypass route {net}: {err}");
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }

            if self.owned_tun_routes.is_empty() {
                self.tun_routes_active = false;
                if self.underlay_if_index.is_some() {
                    match on_underlay(None) {
                        Ok(()) => {
                            self.underlay_if_index = None;
                        }
                        Err(err) => {
                            if first_err.is_none() {
                                first_err = Some(err);
                            }
                        }
                    }
                }
            }

            if self.owned_bypass.is_empty() {
                self.gateway = None;
                self.desired_bypass.clear();
            }

            return match first_err {
                Some(err) => Err(err),
                None => Ok(()),
            };
        }

        let next_gw = backend.discover_physical_default_route(tun_if_index)?;
        let next_nets: BTreeSet<Ipv4Net> = normalize_windows_bypass_nets(raw_nets)
            .into_iter()
            .collect();

        let existing_bypass = backend.list_routes_for_luid(next_gw.if_luid)?;
        let existing_tun = backend.list_routes_for_luid(tun_luid)?;
        let missing_bypass: Vec<Ipv4Net> = next_nets
            .iter()
            .copied()
            .filter(|&net| !existing_bypass.contains(&(net, next_gw.next_hop)))
            .collect();
        let missing_tun: Vec<Ipv4Net> = tun_half_routes()
            .into_iter()
            .filter(|&half| !existing_tun.contains(&(half, Ipv4Addr::UNSPECIFIED)))
            .collect();

        let has_stale_owned_bypass = self
            .owned_bypass
            .iter()
            .any(|(gw, net)| *gw != next_gw || !next_nets.contains(net));

        if self.tun_routes_active
            && self.gateway == Some(next_gw)
            && self.desired_bypass == next_nets
            && self.underlay_if_index == Some(next_gw.if_index)
            && !has_stale_owned_bypass
            && missing_bypass.is_empty()
            && missing_tun.is_empty()
        {
            return Ok(());
        }

        // Bind underlay sockets to the physical interface BEFORE adding/changing
        // exit routes so QUIC/TCP/Control traffic never loops into Wintun.
        let prev_underlay = self.underlay_if_index;
        if prev_underlay != Some(next_gw.if_index) {
            on_underlay(Some(next_gw.if_index))?;
        }

        let mut newly_created_bypass: Vec<Ipv4Net> = Vec::new();
        for net in missing_bypass {
            match backend.install_route(next_gw.if_luid, net, next_gw.next_hop, BYPASS_ROUTE_METRIC)
            {
                Ok(InstallOutcome::Created) => newly_created_bypass.push(net),
                Ok(InstallOutcome::AlreadyExists) => {}
                Err(err) => {
                    for added in newly_created_bypass {
                        if backend
                            .delete_route(next_gw.if_luid, added, next_gw.next_hop)
                            .is_err()
                        {
                            self.owned_bypass.insert((next_gw, added));
                        }
                    }
                    if prev_underlay != Some(next_gw.if_index) {
                        if on_underlay(prev_underlay).is_err() {
                            self.underlay_if_index = Some(next_gw.if_index);
                        }
                    }
                    return Err(err);
                }
            }
        }

        let mut newly_created_tun: Vec<Ipv4Net> = Vec::new();
        for half in missing_tun {
            match backend.install_route(
                tun_luid,
                half,
                Ipv4Addr::UNSPECIFIED,
                TUN_EXIT_ROUTE_METRIC,
            ) {
                Ok(InstallOutcome::Created) => newly_created_tun.push(half),
                Ok(InstallOutcome::AlreadyExists) => {}
                Err(err) => {
                    for h in newly_created_tun {
                        if backend
                            .delete_route(tun_luid, h, Ipv4Addr::UNSPECIFIED)
                            .is_err()
                        {
                            self.owned_tun_routes.insert(h);
                        }
                    }
                    for added in newly_created_bypass {
                        if backend
                            .delete_route(next_gw.if_luid, added, next_gw.next_hop)
                            .is_err()
                        {
                            self.owned_bypass.insert((next_gw, added));
                        }
                    }
                    if self.owned_tun_routes.is_empty() {
                        if prev_underlay != Some(next_gw.if_index)
                            && on_underlay(prev_underlay).is_err()
                        {
                            self.underlay_if_index = Some(next_gw.if_index);
                        }
                    } else {
                        // At least one TUN /1 route remained installed after rollback failure;
                        // keep underlay bound and record it so subsequent disable clears it.
                        self.underlay_if_index = Some(next_gw.if_index);
                    }
                    return Err(err);
                }
            }
        }

        for net in newly_created_bypass {
            self.owned_bypass.insert((next_gw, net));
        }
        for half in newly_created_tun {
            self.owned_tun_routes.insert(half);
        }
        self.tun_routes_active = true;
        self.gateway = Some(next_gw);
        self.desired_bypass = next_nets.clone();
        self.underlay_if_index = Some(next_gw.if_index);

        let obsolete_owned: Vec<(PhysicalGateway, Ipv4Net)> = self
            .owned_bypass
            .iter()
            .copied()
            .filter(|(gw, net)| *gw != next_gw || !next_nets.contains(net))
            .collect();
        let mut first_cleanup_err: Option<TunError> = None;
        for (old_gw, net) in obsolete_owned {
            match backend.delete_route(old_gw.if_luid, net, old_gw.next_hop) {
                Ok(()) => {
                    self.owned_bypass.remove(&(old_gw, net));
                }
                Err(err) => {
                    warn!("failed to remove obsolete Windows bypass route {net}: {err}");
                    if first_cleanup_err.is_none() {
                        first_cleanup_err = Some(err);
                    }
                }
            }
        }

        match first_cleanup_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

#[cfg(target_os = "windows")]
mod win32 {
    use super::*;
    use windows_sys::Win32::Foundation::{
        ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable,
        GetIpForwardEntry2, GetIpForwardTable2, GetIpInterfaceEntry, InitializeIpForwardEntry,
        InitializeIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN};

    struct MibTableGuard(*mut MIB_IPFORWARD_TABLE2);

    impl Drop for MibTableGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    FreeMibTable(self.0.cast());
                }
            }
        }
    }

    pub(crate) fn if_index_to_luid(if_index: u32) -> Result<u64, TunError> {
        let mut luid = NET_LUID_LH { Value: 0 };
        let rc = unsafe { ConvertInterfaceIndexToLuid(if_index, &mut luid) };
        if rc != NO_ERROR {
            return Err(TunError::RouteCommand(format!(
                "ConvertInterfaceIndexToLuid({if_index}) failed: error {rc}"
            )));
        }
        Ok(unsafe { luid.Value })
    }

    fn ipv4_to_in_addr(ip: Ipv4Addr) -> IN_ADDR {
        IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(ip.octets()),
            },
        }
    }

    fn in_addr_to_ipv4(addr: IN_ADDR) -> Ipv4Addr {
        Ipv4Addr::from(unsafe { addr.S_un.S_addr }.to_ne_bytes())
    }

    fn build_row(
        luid: u64,
        dest: Ipv4Net,
        next_hop: Ipv4Addr,
        metric: u32,
    ) -> MIB_IPFORWARD_ROW2 {
        let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        unsafe {
            InitializeIpForwardEntry(&mut row);
        }
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        row.DestinationPrefix.Prefix.Ipv4 = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: ipv4_to_in_addr(dest.network()),
            sin_zero: [0; 8],
        };
        row.DestinationPrefix.PrefixLength = dest.prefix_len();
        row.NextHop.Ipv4 = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: ipv4_to_in_addr(next_hop),
            sin_zero: [0; 8],
        };
        row.Metric = metric;
        row
    }

    fn interface_metric(luid: u64) -> u32 {
        let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        unsafe {
            InitializeIpInterfaceEntry(&mut row);
        }
        row.Family = AF_INET;
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        let rc = unsafe { GetIpInterfaceEntry(&mut row) };
        if rc == NO_ERROR { row.Metric } else { 0 }
    }

    pub(crate) struct Win32RouteBackend;

    impl RouteBackend for Win32RouteBackend {
        fn discover_physical_default_route(
            &self,
            tun_if_index: u32,
        ) -> Result<PhysicalGateway, TunError> {
            let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
            let rc = unsafe { GetIpForwardTable2(AF_INET, &mut table_ptr) };
            if rc != NO_ERROR || table_ptr.is_null() {
                return Err(TunError::RouteCommand(format!(
                    "GetIpForwardTable2 failed: error {rc}"
                )));
            }
            let _guard = MibTableGuard(table_ptr);
            let table = unsafe { &*table_ptr };
            let count = table.NumEntries as usize;
            let rows = unsafe { std::slice::from_raw_parts(table.Table.as_ptr(), count) };

            let mut best: Option<(u64, PhysicalGateway)> = None;
            for row in rows {
                if row.DestinationPrefix.PrefixLength != 0 {
                    continue;
                }
                if row.InterfaceIndex == 0 || row.InterfaceIndex == tun_if_index {
                    continue;
                }
                let dest =
                    in_addr_to_ipv4(unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr });
                if dest != Ipv4Addr::UNSPECIFIED {
                    continue;
                }
                let next_hop = in_addr_to_ipv4(unsafe { row.NextHop.Ipv4.sin_addr });
                if next_hop.is_loopback() {
                    continue;
                }
                let luid = unsafe { row.InterfaceLuid.Value };
                let effective_metric =
                    u64::from(interface_metric(luid)) + u64::from(row.Metric);
                let candidate = PhysicalGateway {
                    if_index: row.InterfaceIndex,
                    if_luid: luid,
                    next_hop,
                };
                if best.is_none_or(|(m, _)| effective_metric < m) {
                    best = Some((effective_metric, candidate));
                }
            }

            best.map(|(_, gw)| gw).ok_or_else(|| {
                TunError::RouteCommand(
                    "no physical IPv4 default route found for Windows exit node".into(),
                )
            })
        }

        fn install_route(
            &mut self,
            luid: u64,
            dest: Ipv4Net,
            next_hop: Ipv4Addr,
            metric: u32,
        ) -> Result<InstallOutcome, TunError> {
            let row = build_row(luid, dest, next_hop, metric);
            let rc = unsafe { CreateIpForwardEntry2(&row) };
            if rc == NO_ERROR {
                Ok(InstallOutcome::Created)
            } else if rc == ERROR_OBJECT_ALREADY_EXISTS {
                Ok(InstallOutcome::AlreadyExists)
            } else {
                Err(TunError::RouteCommand(format!(
                    "CreateIpForwardEntry2({dest} via {next_hop}) failed: error {rc}"
                )))
            }
        }

        fn delete_route(
            &mut self,
            luid: u64,
            dest: Ipv4Net,
            next_hop: Ipv4Addr,
        ) -> Result<(), TunError> {
            let row = build_row(luid, dest, next_hop, 0);
            let rc = unsafe { DeleteIpForwardEntry2(&row) };
            if rc == NO_ERROR || rc == ERROR_NOT_FOUND {
                Ok(())
            } else {
                Err(TunError::RouteCommand(format!(
                    "DeleteIpForwardEntry2({dest} via {next_hop}) failed: error {rc}"
                )))
            }
        }

        fn route_exists(&self, luid: u64, dest: Ipv4Net, next_hop: Ipv4Addr) -> bool {
            let mut row = build_row(luid, dest, next_hop, 0);
            unsafe { GetIpForwardEntry2(&mut row) == NO_ERROR }
        }

        fn list_routes_for_luid(
            &self,
            luid: u64,
        ) -> Result<BTreeSet<(Ipv4Net, Ipv4Addr)>, TunError> {
            let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
            let rc = unsafe { GetIpForwardTable2(AF_INET, &mut table_ptr) };
            if rc != NO_ERROR || table_ptr.is_null() {
                return Err(TunError::RouteCommand(format!(
                    "GetIpForwardTable2 failed: error {rc}"
                )));
            }
            let _guard = MibTableGuard(table_ptr);
            let table = unsafe { &*table_ptr };
            let count = table.NumEntries as usize;
            let rows = unsafe { std::slice::from_raw_parts(table.Table.as_ptr(), count) };

            let mut out = BTreeSet::new();
            for row in rows {
                if unsafe { row.InterfaceLuid.Value } != luid {
                    continue;
                }
                let dest_ip =
                    in_addr_to_ipv4(unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr });
                let Ok(net) = Ipv4Net::new(dest_ip, row.DestinationPrefix.PrefixLength) else {
                    continue;
                };
                let next_hop = in_addr_to_ipv4(unsafe { row.NextHop.Ipv4.sin_addr });
                out.insert((net.trunc(), next_hop));
            }
            Ok(out)
        }
    }

    pub(crate) fn cleanup_stale_tun_exit_routes(tun_if_index: u32, tun_luid: u64) {
        let mut backend = Win32RouteBackend;
        for half in tun_half_routes() {
            if backend.route_exists(tun_luid, half, Ipv4Addr::UNSPECIFIED) {
                if let Err(err) = backend.delete_route(tun_luid, half, Ipv4Addr::UNSPECIFIED) {
                    warn!(
                        if_index = tun_if_index,
                        route = %half,
                        "failed to clean stale Windows TUN exit route: {err}"
                    );
                }
            }
        }
    }

    impl WindowsExitState {
        pub(crate) fn reconcile<F>(
            &mut self,
            tun_if_index: u32,
            tun_luid: u64,
            active: bool,
            raw_nets: &[Ipv4Net],
            on_underlay: F,
        ) -> Result<(), TunError>
        where
            F: FnMut(Option<u32>) -> Result<(), TunError>,
        {
            let mut backend = Win32RouteBackend;
            self.reconcile_with_backend(
                &mut backend,
                tun_if_index,
                tun_luid,
                active,
                raw_nets,
                on_underlay,
            )
        }
    }
}

#[cfg(target_os = "windows")]
pub(crate) use win32::{cleanup_stale_tun_exit_routes, if_index_to_luid};

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockBackend {
        gateway: Option<PhysicalGateway>,
        routes: BTreeSet<(u64, Ipv4Net, Ipv4Addr)>,
        fail_install: BTreeSet<Ipv4Net>,
        fail_delete: BTreeSet<Ipv4Net>,
    }

    impl RouteBackend for MockBackend {
        fn discover_physical_default_route(
            &self,
            _tun_if_index: u32,
        ) -> Result<PhysicalGateway, TunError> {
            self.gateway
                .ok_or_else(|| TunError::RouteCommand("no gateway".into()))
        }

        fn install_route(
            &mut self,
            luid: u64,
            dest: Ipv4Net,
            next_hop: Ipv4Addr,
            _metric: u32,
        ) -> Result<InstallOutcome, TunError> {
            if self.fail_install.contains(&dest) {
                return Err(TunError::RouteCommand(format!("inject install fail {dest}")));
            }
            if self.routes.insert((luid, dest, next_hop)) {
                Ok(InstallOutcome::Created)
            } else {
                Ok(InstallOutcome::AlreadyExists)
            }
        }

        fn delete_route(
            &mut self,
            luid: u64,
            dest: Ipv4Net,
            next_hop: Ipv4Addr,
        ) -> Result<(), TunError> {
            if self.fail_delete.contains(&dest) {
                return Err(TunError::RouteCommand(format!("inject delete fail {dest}")));
            }
            self.routes.remove(&(luid, dest, next_hop));
            Ok(())
        }

        fn route_exists(&self, luid: u64, dest: Ipv4Net, next_hop: Ipv4Addr) -> bool {
            self.routes.contains(&(luid, dest, next_hop))
        }

        fn list_routes_for_luid(
            &self,
            luid: u64,
        ) -> Result<BTreeSet<(Ipv4Net, Ipv4Addr)>, TunError> {
            Ok(self
                .routes
                .iter()
                .filter(|&&(row_luid, _, _)| row_luid == luid)
                .map(|&(_, dest, next_hop)| (dest, next_hop))
                .collect())
        }
    }

    fn gw(if_index: u32, luid: u64, ip: [u8; 4]) -> PhysicalGateway {
        PhysicalGateway {
            if_index,
            if_luid: luid,
            next_hop: ip.into(),
        }
    }

    #[test]
    fn preserves_preexisting_user_routes_on_disable() {
        let mut backend = MockBackend::default();
        let g = gw(10, 100, [192, 168, 1, 1]);
        backend.gateway = Some(g);
        let user_net: Ipv4Net = "10.10.0.0/16".parse().unwrap();
        let mesh_net: Ipv4Net = "192.168.0.0/16".parse().unwrap();
        backend.routes.insert((g.if_luid, user_net, g.next_hop));

        let mut state = WindowsExitState::default();
        let mut underlay = None;
        state
            .reconcile_with_backend(&mut backend, 99, 999, true, &[user_net, mesh_net], |idx| {
                underlay = idx;
                Ok(())
            })
            .unwrap();
        assert_eq!(underlay, Some(10));
        assert!(backend.route_exists(g.if_luid, mesh_net, g.next_hop));

        state
            .reconcile_with_backend(&mut backend, 99, 999, false, &[], |idx| {
                underlay = idx;
                Ok(())
            })
            .unwrap();
        assert_eq!(underlay, None);
        assert!(backend.route_exists(g.if_luid, user_net, g.next_hop));
        assert!(!backend.route_exists(g.if_luid, mesh_net, g.next_hop));
    }

    #[test]
    fn retains_state_and_underlay_when_tun_delete_fails() {
        let mut backend = MockBackend::default();
        let g = gw(10, 100, [192, 168, 1, 1]);
        backend.gateway = Some(g);
        let mut state = WindowsExitState::default();
        let mut underlay = None;
        state
            .reconcile_with_backend(&mut backend, 99, 999, true, &[], |idx| {
                underlay = idx;
                Ok(())
            })
            .unwrap();

        let second_half: Ipv4Net = "128.0.0.0/1".parse().unwrap();
        backend.fail_delete.insert(second_half);
        let err = state.reconcile_with_backend(&mut backend, 99, 999, false, &[], |idx| {
            underlay = idx;
            Ok(())
        });
        assert!(err.is_err());
        // Must keep underlay protection while a TUN /1 route remains installed.
        assert_eq!(underlay, Some(10));
        assert!(backend.route_exists(999, second_half, Ipv4Addr::UNSPECIFIED));

        // Retry succeeds once delete stops failing.
        backend.fail_delete.clear();
        state
            .reconcile_with_backend(&mut backend, 99, 999, false, &[], |idx| {
                underlay = idx;
                Ok(())
            })
            .unwrap();
        assert_eq!(underlay, None);
        assert!(!backend.route_exists(999, second_half, Ipv4Addr::UNSPECIFIED));
    }

    #[test]
    fn aborts_without_installing_routes_when_underlay_bind_fails() {
        let mut backend = MockBackend::default();
        backend.gateway = Some(gw(10, 100, [192, 168, 1, 1]));
        let mut state = WindowsExitState::default();
        let res = state.reconcile_with_backend(
            &mut backend,
            99,
            999,
            true,
            &["1.2.3.0/24".parse().unwrap()],
            |_| Err(TunError::RouteCommand("setsockopt failed".into())),
        );
        assert!(res.is_err());
        assert!(backend.routes.is_empty());
    }

    #[test]
    fn rolls_back_underlay_and_routes_on_gateway_switch_failure() {
        let mut backend = MockBackend::default();
        let gw_a = gw(10, 100, [192, 168, 1, 1]);
        let gw_b = gw(20, 200, [10, 0, 0, 1]);
        let net1: Ipv4Net = "1.2.3.0/24".parse().unwrap();
        let net2: Ipv4Net = "4.5.6.0/24".parse().unwrap();
        backend.gateway = Some(gw_a);

        let mut state = WindowsExitState::default();
        let mut underlay = None;
        state
            .reconcile_with_backend(&mut backend, 99, 999, true, &[net1, net2], |idx| {
                underlay = idx;
                Ok(())
            })
            .unwrap();
        assert_eq!(underlay, Some(10));

        // Switch to gateway B, inject failure on net2.
        backend.gateway = Some(gw_b);
        backend.fail_install.insert(net2);
        assert!(
            state
                .reconcile_with_backend(&mut backend, 99, 999, true, &[net1, net2], |idx| {
                    underlay = idx;
                    Ok(())
                })
                .is_err()
        );
        // Underlay rolled back to A, net1 on B rolled back, routes on A intact.
        assert_eq!(underlay, Some(10));
        assert!(!backend.route_exists(gw_b.if_luid, net1, gw_b.next_hop));
        assert!(backend.route_exists(gw_a.if_luid, net1, gw_a.next_hop));
    }

    #[test]
    fn heals_externally_deleted_tun_route() {
        let mut backend = MockBackend::default();
        backend.gateway = Some(gw(10, 100, [192, 168, 1, 1]));
        let mut state = WindowsExitState::default();
        state
            .reconcile_with_backend(&mut backend, 99, 999, true, &[], |_| Ok(()))
            .unwrap();

        let half: Ipv4Net = "0.0.0.0/1".parse().unwrap();
        backend.routes.remove(&(999, half, Ipv4Addr::UNSPECIFIED));
        state
            .reconcile_with_backend(&mut backend, 99, 999, true, &[], |_| Ok(()))
            .unwrap();
        assert!(backend.route_exists(999, half, Ipv4Addr::UNSPECIFIED));
    }

    #[test]
    fn heals_externally_deleted_bypass_route() {
        let mut backend = MockBackend::default();
        let g = gw(10, 100, [192, 168, 1, 1]);
        backend.gateway = Some(g);
        let net: Ipv4Net = "192.168.0.0/16".parse().unwrap();

        let mut state = WindowsExitState::default();
        state
            .reconcile_with_backend(&mut backend, 99, 999, true, &[net], |_| Ok(()))
            .unwrap();
        assert!(backend.route_exists(g.if_luid, net, g.next_hop));

        // Simulate OS/DHCP deleting the bypass route while gateway and config stay unchanged.
        backend.routes.remove(&(g.if_luid, net, g.next_hop));
        state
            .reconcile_with_backend(&mut backend, 99, 999, true, &[net], |_| Ok(()))
            .unwrap();
        assert!(backend.route_exists(g.if_luid, net, g.next_hop));
    }

    #[test]
    fn tracks_underlay_when_tun_rollback_delete_fails() {
        let mut backend = MockBackend::default();
        let g = gw(10, 100, [192, 168, 1, 1]);
        backend.gateway = Some(g);
        let first_half: Ipv4Net = "0.0.0.0/1".parse().unwrap();
        let second_half: Ipv4Net = "128.0.0.0/1".parse().unwrap();
        backend.fail_install.insert(second_half);
        backend.fail_delete.insert(first_half);

        let mut state = WindowsExitState::default();
        let mut underlay = None;
        assert!(
            state
                .reconcile_with_backend(&mut backend, 99, 999, true, &[], |idx| {
                    underlay = idx;
                    Ok(())
                })
                .is_err()
        );
        // Underlay stays bound because first_half could not be rolled back.
        assert_eq!(underlay, Some(10));

        // Subsequent disable clears both the leftover TUN route and underlay binding.
        backend.fail_delete.clear();
        state
            .reconcile_with_backend(&mut backend, 99, 999, false, &[], |idx| {
                underlay = idx;
                Ok(())
            })
            .unwrap();
        assert_eq!(underlay, None);
        assert!(!backend.route_exists(999, first_half, Ipv4Addr::UNSPECIFIED));
    }
}
