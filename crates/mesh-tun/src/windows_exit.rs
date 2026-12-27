use std::collections::BTreeSet;
use std::fmt::Display;
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use tracing::warn;

use crate::bypass::{normalize_windows_bypass_nets, normalize_windows_bypass_nets_v6};
use crate::error::TunError;

pub(crate) const TUN_EXIT_ROUTE_METRIC: u32 = 5;
pub(crate) const BYPASS_ROUTE_METRIC: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PhysicalGateway<A> {
    pub if_index: u32,
    pub if_luid: u64,
    pub next_hop: A,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstallOutcome {
    Created,
    AlreadyExists,
}

pub(crate) trait RouteBackend<N, A> {
    fn discover_physical_default_route(
        &self,
        tun_if_index: u32,
    ) -> Result<Option<PhysicalGateway<A>>, TunError>;
    fn install_route(
        &mut self,
        luid: u64,
        dest: N,
        next_hop: A,
        metric: u32,
    ) -> Result<InstallOutcome, TunError>;
    fn delete_route(&mut self, luid: u64, dest: N, next_hop: A) -> Result<(), TunError>;
    fn route_exists(&self, luid: u64, dest: N, next_hop: A) -> bool;
    fn list_routes_for_luid(&self, luid: u64) -> Result<BTreeSet<(N, A)>, TunError>;
}

pub(crate) fn tun_half_routes() -> [Ipv4Net; 2] {
    ["0.0.0.0/1".parse().unwrap(), "128.0.0.0/1".parse().unwrap()]
}

pub(crate) fn tun_half_routes_v6() -> [Ipv6Net; 2] {
    ["::/1".parse().unwrap(), "8000::/1".parse().unwrap()]
}

#[derive(Debug)]
pub(crate) struct FamilyExitState<N, A> {
    gateway: Option<PhysicalGateway<A>>,
    desired_bypass: BTreeSet<N>,
    owned_bypass: BTreeSet<(PhysicalGateway<A>, N)>,
    owned_tun_routes: BTreeSet<N>,
    tun_routes_active: bool,
    underlay_if_index: Option<u32>,
}

impl<N, A> Default for FamilyExitState<N, A> {
    fn default() -> Self {
        Self {
            gateway: None,
            desired_bypass: BTreeSet::new(),
            owned_bypass: BTreeSet::new(),
            owned_tun_routes: BTreeSet::new(),
            tun_routes_active: false,
            underlay_if_index: None,
        }
    }
}

impl<N, A> FamilyExitState<N, A>
where
    N: Copy + Ord + Display,
    A: Copy + Ord + Display,
{
    pub(crate) fn underlay_if_index(&self) -> Option<u32> {
        self.underlay_if_index
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reconcile_with_backend<B, F>(
        &mut self,
        backend: &mut B,
        tun_if_index: u32,
        tun_luid: u64,
        active: bool,
        normalized_nets: BTreeSet<N>,
        half_routes: [N; 2],
        unspecified_hop: A,
        require_gateway: bool,
        mut on_underlay: F,
    ) -> Result<(), TunError>
    where
        B: RouteBackend<N, A>,
        F: FnMut(Option<u32>) -> Result<(), TunError>,
    {
        if !active {
            let mut first_err: Option<TunError> = None;

            let owned_tun: Vec<N> = self.owned_tun_routes.iter().copied().collect();
            for half in owned_tun {
                match backend.delete_route(tun_luid, half, unspecified_hop) {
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

            let owned_bypass: Vec<(PhysicalGateway<A>, N)> =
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

        let next_gw = match backend.discover_physical_default_route(tun_if_index)? {
            Some(gw) => Some(gw),
            None if require_gateway => {
                return Err(TunError::RouteCommand(
                    "no physical default route found for Windows exit node".into(),
                ));
            }
            None => None,
        };
        let next_nets = if next_gw.is_some() {
            normalized_nets
        } else {
            BTreeSet::new()
        };

        let existing_bypass = if let Some(gw) = next_gw {
            backend.list_routes_for_luid(gw.if_luid)?
        } else {
            BTreeSet::new()
        };
        let existing_tun = backend.list_routes_for_luid(tun_luid)?;
        let missing_bypass: Vec<N> = if let Some(gw) = next_gw {
            next_nets
                .iter()
                .copied()
                .filter(|&net| !existing_bypass.contains(&(net, gw.next_hop)))
                .collect()
        } else {
            Vec::new()
        };
        let missing_tun: Vec<N> = half_routes
            .into_iter()
            .filter(|&half| !existing_tun.contains(&(half, unspecified_hop)))
            .collect();

        let has_stale_owned_bypass = self
            .owned_bypass
            .iter()
            .any(|(gw, net)| Some(*gw) != next_gw || !next_nets.contains(net));
        let desired_underlay = next_gw.map(|gw| gw.if_index);

        if self.tun_routes_active
            && self.gateway == next_gw
            && self.desired_bypass == next_nets
            && self.underlay_if_index == desired_underlay
            && !has_stale_owned_bypass
            && missing_bypass.is_empty()
            && missing_tun.is_empty()
        {
            return Ok(());
        }

        // Bind underlay sockets to the physical interface BEFORE adding/changing
        // exit routes so QUIC/TCP/Control traffic never loops into Wintun.
        let prev_underlay = self.underlay_if_index;
        if prev_underlay != desired_underlay {
            on_underlay(desired_underlay)?;
        }

        let mut newly_created_bypass: Vec<N> = Vec::new();
        if let Some(gw) = next_gw {
            for net in missing_bypass {
                match backend.install_route(gw.if_luid, net, gw.next_hop, BYPASS_ROUTE_METRIC) {
                    Ok(InstallOutcome::Created) => newly_created_bypass.push(net),
                    Ok(InstallOutcome::AlreadyExists) => {}
                    Err(err) => {
                        for added in newly_created_bypass {
                            if backend
                                .delete_route(gw.if_luid, added, gw.next_hop)
                                .is_err()
                            {
                                self.owned_bypass.insert((gw, added));
                            }
                        }
                        if prev_underlay != desired_underlay
                            && on_underlay(prev_underlay).is_err()
                        {
                            self.underlay_if_index = desired_underlay;
                        }
                        return Err(err);
                    }
                }
            }
        }

        let mut newly_created_tun: Vec<N> = Vec::new();
        for half in missing_tun {
            match backend.install_route(tun_luid, half, unspecified_hop, TUN_EXIT_ROUTE_METRIC) {
                Ok(InstallOutcome::Created) => newly_created_tun.push(half),
                Ok(InstallOutcome::AlreadyExists) => {}
                Err(err) => {
                    for h in newly_created_tun {
                        if backend
                            .delete_route(tun_luid, h, unspecified_hop)
                            .is_err()
                        {
                            self.owned_tun_routes.insert(h);
                        }
                    }
                    if let Some(gw) = next_gw {
                        for added in newly_created_bypass {
                            if backend
                                .delete_route(gw.if_luid, added, gw.next_hop)
                                .is_err()
                            {
                                self.owned_bypass.insert((gw, added));
                            }
                        }
                    }
                    if self.owned_tun_routes.is_empty() {
                        if prev_underlay != desired_underlay
                            && on_underlay(prev_underlay).is_err()
                        {
                            self.underlay_if_index = desired_underlay;
                        }
                    } else {
                        // At least one TUN /1 route remained installed after rollback failure;
                        // keep underlay bound and record it so subsequent disable clears it.
                        self.underlay_if_index = desired_underlay;
                    }
                    return Err(err);
                }
            }
        }

        if let Some(gw) = next_gw {
            for net in newly_created_bypass {
                self.owned_bypass.insert((gw, net));
            }
        }
        for half in newly_created_tun {
            self.owned_tun_routes.insert(half);
        }
        self.tun_routes_active = true;
        self.gateway = next_gw;
        self.desired_bypass = next_nets.clone();
        self.underlay_if_index = desired_underlay;

        let obsolete_owned: Vec<(PhysicalGateway<A>, N)> = self
            .owned_bypass
            .iter()
            .copied()
            .filter(|(gw, net)| Some(*gw) != next_gw || !next_nets.contains(net))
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

#[derive(Debug, Default)]
pub(crate) struct WindowsExitState {
    v4: FamilyExitState<Ipv4Net, Ipv4Addr>,
    v6: FamilyExitState<Ipv6Net, Ipv6Addr>,
}

impl WindowsExitState {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reconcile_dual_with_backend<B4, B6, F>(
        &mut self,
        backend_v4: &mut B4,
        backend_v6: &mut B6,
        tun_if_index: u32,
        tun_luid: u64,
        v4: Option<&[Ipv4Net]>,
        v6: Option<&[Ipv6Net]>,
        mut on_underlay: F,
    ) -> Result<(), TunError>
    where
        B4: RouteBackend<Ipv4Net, Ipv4Addr>,
        B6: RouteBackend<Ipv6Net, Ipv6Addr>,
        F: FnMut(Option<u32>, Option<u32>) -> Result<(), TunError>,
    {
        let cur_v6 = self.v6.underlay_if_index();
        let v4_nets = v4
            .map(|raw| normalize_windows_bypass_nets(raw).into_iter().collect())
            .unwrap_or_default();
        let res_v4 = self.v4.reconcile_with_backend(
            backend_v4,
            tun_if_index,
            tun_luid,
            v4.is_some(),
            v4_nets,
            tun_half_routes(),
            Ipv4Addr::UNSPECIFIED,
            true,
            |next_v4| on_underlay(next_v4, cur_v6),
        );

        let cur_v4 = self.v4.underlay_if_index();
        let v6_nets = v6
            .map(|raw| normalize_windows_bypass_nets_v6(raw).into_iter().collect())
            .unwrap_or_default();
        let res_v6 = self.v6.reconcile_with_backend(
            backend_v6,
            tun_if_index,
            tun_luid,
            v6.is_some(),
            v6_nets,
            tun_half_routes_v6(),
            Ipv6Addr::UNSPECIFIED,
            false,
            |next_v6| on_underlay(cur_v4, next_v6),
        );

        res_v4.and(res_v6)
    }
}

#[cfg(target_os = "windows")]
mod win32 {
    use super::*;
    use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable,
        GetIpForwardEntry2, GetIpForwardTable2, GetIpInterfaceEntry, InitializeIpForwardEntry,
        InitializeIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
        SOCKADDR_IN6_0,
    };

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

    fn ipv6_to_in6_addr(ip: Ipv6Addr) -> IN6_ADDR {
        IN6_ADDR {
            u: IN6_ADDR_0 { Byte: ip.octets() },
        }
    }

    fn in6_addr_to_ipv6(addr: IN6_ADDR) -> Ipv6Addr {
        Ipv6Addr::from(unsafe { addr.u.Byte })
    }

    fn build_row_v4(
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

    fn build_row_v6(
        luid: u64,
        dest: Ipv6Net,
        next_hop: Ipv6Addr,
        metric: u32,
    ) -> MIB_IPFORWARD_ROW2 {
        let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        unsafe {
            InitializeIpForwardEntry(&mut row);
        }
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        row.DestinationPrefix.Prefix.Ipv6 = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: ipv6_to_in6_addr(dest.network()),
            Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
        };
        row.DestinationPrefix.PrefixLength = dest.prefix_len();
        row.NextHop.Ipv6 = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: ipv6_to_in6_addr(next_hop),
            Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
        };
        row.Metric = metric;
        row
    }

    fn interface_metric(luid: u64, family: u16) -> u32 {
        let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        unsafe {
            InitializeIpInterfaceEntry(&mut row);
        }
        row.Family = family;
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        let rc = unsafe { GetIpInterfaceEntry(&mut row) };
        if rc == NO_ERROR { row.Metric } else { 0 }
    }

    pub(crate) struct Win32RouteBackendV4;

    impl RouteBackend<Ipv4Net, Ipv4Addr> for Win32RouteBackendV4 {
        fn discover_physical_default_route(
            &self,
            tun_if_index: u32,
        ) -> Result<Option<PhysicalGateway<Ipv4Addr>>, TunError> {
            let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
            let rc = unsafe { GetIpForwardTable2(AF_INET, &mut table_ptr) };
            if rc != NO_ERROR || table_ptr.is_null() {
                return Err(TunError::RouteCommand(format!(
                    "GetIpForwardTable2(AF_INET) failed: error {rc}"
                )));
            }
            let _guard = MibTableGuard(table_ptr);
            let table = unsafe { &*table_ptr };
            let count = table.NumEntries as usize;
            let rows = unsafe { std::slice::from_raw_parts(table.Table.as_ptr(), count) };

            let mut best: Option<(u64, PhysicalGateway<Ipv4Addr>)> = None;
            for row in rows {
                if row.DestinationPrefix.PrefixLength != 0 {
                    continue;
                }
                if row.InterfaceIndex == 0 || row.InterfaceIndex == tun_if_index {
                    continue;
                }
                let dest = in_addr_to_ipv4(unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr });
                if dest != Ipv4Addr::UNSPECIFIED {
                    continue;
                }
                let next_hop = in_addr_to_ipv4(unsafe { row.NextHop.Ipv4.sin_addr });
                if next_hop.is_loopback() {
                    continue;
                }
                let luid = unsafe { row.InterfaceLuid.Value };
                let effective_metric =
                    u64::from(interface_metric(luid, AF_INET)) + u64::from(row.Metric);
                let candidate = PhysicalGateway {
                    if_index: row.InterfaceIndex,
                    if_luid: luid,
                    next_hop,
                };
                if best.is_none_or(|(m, _)| effective_metric < m) {
                    best = Some((effective_metric, candidate));
                }
            }

            Ok(best.map(|(_, gw)| gw))
        }

        fn install_route(
            &mut self,
            luid: u64,
            dest: Ipv4Net,
            next_hop: Ipv4Addr,
            metric: u32,
        ) -> Result<InstallOutcome, TunError> {
            let row = build_row_v4(luid, dest, next_hop, metric);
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
            let row = build_row_v4(luid, dest, next_hop, 0);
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
            let mut row = build_row_v4(luid, dest, next_hop, 0);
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
                    "GetIpForwardTable2(AF_INET) failed: error {rc}"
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

    pub(crate) struct Win32RouteBackendV6;

    impl RouteBackend<Ipv6Net, Ipv6Addr> for Win32RouteBackendV6 {
        fn discover_physical_default_route(
            &self,
            tun_if_index: u32,
        ) -> Result<Option<PhysicalGateway<Ipv6Addr>>, TunError> {
            let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
            let rc = unsafe { GetIpForwardTable2(AF_INET6, &mut table_ptr) };
            if rc != NO_ERROR || table_ptr.is_null() {
                return Err(TunError::RouteCommand(format!(
                    "GetIpForwardTable2(AF_INET6) failed: error {rc}"
                )));
            }
            let _guard = MibTableGuard(table_ptr);
            let table = unsafe { &*table_ptr };
            let count = table.NumEntries as usize;
            let rows = unsafe { std::slice::from_raw_parts(table.Table.as_ptr(), count) };

            let mut best: Option<(u64, PhysicalGateway<Ipv6Addr>)> = None;
            for row in rows {
                if row.DestinationPrefix.PrefixLength != 0 {
                    continue;
                }
                if row.InterfaceIndex == 0 || row.InterfaceIndex == tun_if_index {
                    continue;
                }
                let dest = in6_addr_to_ipv6(unsafe { row.DestinationPrefix.Prefix.Ipv6.sin6_addr });
                if dest != Ipv6Addr::UNSPECIFIED {
                    continue;
                }
                let next_hop = in6_addr_to_ipv6(unsafe { row.NextHop.Ipv6.sin6_addr });
                if next_hop.is_loopback() {
                    continue;
                }
                let luid = unsafe { row.InterfaceLuid.Value };
                let effective_metric =
                    u64::from(interface_metric(luid, AF_INET6)) + u64::from(row.Metric);
                let candidate = PhysicalGateway {
                    if_index: row.InterfaceIndex,
                    if_luid: luid,
                    next_hop,
                };
                if best.is_none_or(|(m, _)| effective_metric < m) {
                    best = Some((effective_metric, candidate));
                }
            }

            Ok(best.map(|(_, gw)| gw))
        }

        fn install_route(
            &mut self,
            luid: u64,
            dest: Ipv6Net,
            next_hop: Ipv6Addr,
            metric: u32,
        ) -> Result<InstallOutcome, TunError> {
            let row = build_row_v6(luid, dest, next_hop, metric);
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
            dest: Ipv6Net,
            next_hop: Ipv6Addr,
        ) -> Result<(), TunError> {
            let row = build_row_v6(luid, dest, next_hop, 0);
            let rc = unsafe { DeleteIpForwardEntry2(&row) };
            if rc == NO_ERROR || rc == ERROR_NOT_FOUND {
                Ok(())
            } else {
                Err(TunError::RouteCommand(format!(
                    "DeleteIpForwardEntry2({dest} via {next_hop}) failed: error {rc}"
                )))
            }
        }

        fn route_exists(&self, luid: u64, dest: Ipv6Net, next_hop: Ipv6Addr) -> bool {
            let mut row = build_row_v6(luid, dest, next_hop, 0);
            unsafe { GetIpForwardEntry2(&mut row) == NO_ERROR }
        }

        fn list_routes_for_luid(
            &self,
            luid: u64,
        ) -> Result<BTreeSet<(Ipv6Net, Ipv6Addr)>, TunError> {
            let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
            let rc = unsafe { GetIpForwardTable2(AF_INET6, &mut table_ptr) };
            if rc != NO_ERROR || table_ptr.is_null() {
                return Err(TunError::RouteCommand(format!(
                    "GetIpForwardTable2(AF_INET6) failed: error {rc}"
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
                    in6_addr_to_ipv6(unsafe { row.DestinationPrefix.Prefix.Ipv6.sin6_addr });
                let Ok(net) = Ipv6Net::new(dest_ip, row.DestinationPrefix.PrefixLength) else {
                    continue;
                };
                let next_hop = in6_addr_to_ipv6(unsafe { row.NextHop.Ipv6.sin6_addr });
                out.insert((net.trunc(), next_hop));
            }
            Ok(out)
        }
    }

    pub(crate) fn cleanup_stale_tun_exit_routes(tun_if_index: u32, tun_luid: u64) {
        let mut backend_v4 = Win32RouteBackendV4;
        for half in tun_half_routes() {
            if backend_v4.route_exists(tun_luid, half, Ipv4Addr::UNSPECIFIED) {
                if let Err(err) = backend_v4.delete_route(tun_luid, half, Ipv4Addr::UNSPECIFIED) {
                    warn!(
                        if_index = tun_if_index,
                        route = %half,
                        "failed to clean stale Windows TUN exit route: {err}"
                    );
                }
            }
        }
        let mut backend_v6 = Win32RouteBackendV6;
        for half in tun_half_routes_v6() {
            if backend_v6.route_exists(tun_luid, half, Ipv6Addr::UNSPECIFIED) {
                if let Err(err) = backend_v6.delete_route(tun_luid, half, Ipv6Addr::UNSPECIFIED) {
                    warn!(
                        if_index = tun_if_index,
                        route = %half,
                        "failed to clean stale Windows TUN IPv6 exit route: {err}"
                    );
                }
            }
        }
    }

    impl WindowsExitState {
        pub(crate) fn reconcile_dual<F>(
            &mut self,
            tun_if_index: u32,
            tun_luid: u64,
            v4: Option<&[Ipv4Net]>,
            v6: Option<&[Ipv6Net]>,
            on_underlay: F,
        ) -> Result<(), TunError>
        where
            F: FnMut(Option<u32>, Option<u32>) -> Result<(), TunError>,
        {
            let mut backend_v4 = Win32RouteBackendV4;
            let mut backend_v6 = Win32RouteBackendV6;
            self.reconcile_dual_with_backend(
                &mut backend_v4,
                &mut backend_v6,
                tun_if_index,
                tun_luid,
                v4,
                v6,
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

    struct MockBackend<N, A> {
        gateway: Option<PhysicalGateway<A>>,
        routes: BTreeSet<(u64, N, A)>,
        fail_install: BTreeSet<N>,
        fail_delete: BTreeSet<N>,
    }

    impl<N, A> Default for MockBackend<N, A> {
        fn default() -> Self {
            Self {
                gateway: None,
                routes: BTreeSet::new(),
                fail_install: BTreeSet::new(),
                fail_delete: BTreeSet::new(),
            }
        }
    }

    impl<N: Copy + Ord + Display, A: Copy + Ord + Display> RouteBackend<N, A> for MockBackend<N, A> {
        fn discover_physical_default_route(
            &self,
            _tun_if_index: u32,
        ) -> Result<Option<PhysicalGateway<A>>, TunError> {
            Ok(self.gateway)
        }

        fn install_route(
            &mut self,
            luid: u64,
            dest: N,
            next_hop: A,
            _metric: u32,
        ) -> Result<InstallOutcome, TunError> {
            if self.fail_install.contains(&dest) {
                return Err(TunError::RouteCommand(format!(
                    "inject install fail {dest}"
                )));
            }
            if self.routes.insert((luid, dest, next_hop)) {
                Ok(InstallOutcome::Created)
            } else {
                Ok(InstallOutcome::AlreadyExists)
            }
        }

        fn delete_route(&mut self, luid: u64, dest: N, next_hop: A) -> Result<(), TunError> {
            if self.fail_delete.contains(&dest) {
                return Err(TunError::RouteCommand(format!("inject delete fail {dest}")));
            }
            self.routes.remove(&(luid, dest, next_hop));
            Ok(())
        }

        fn route_exists(&self, luid: u64, dest: N, next_hop: A) -> bool {
            self.routes.contains(&(luid, dest, next_hop))
        }

        fn list_routes_for_luid(&self, luid: u64) -> Result<BTreeSet<(N, A)>, TunError> {
            Ok(self
                .routes
                .iter()
                .filter(|&&(row_luid, _, _)| row_luid == luid)
                .map(|&(_, dest, next_hop)| (dest, next_hop))
                .collect())
        }
    }

    fn gw4(if_index: u32, luid: u64, ip: [u8; 4]) -> PhysicalGateway<Ipv4Addr> {
        PhysicalGateway {
            if_index,
            if_luid: luid,
            next_hop: ip.into(),
        }
    }

    fn gw6(if_index: u32, luid: u64, ip: &str) -> PhysicalGateway<Ipv6Addr> {
        PhysicalGateway {
            if_index,
            if_luid: luid,
            next_hop: ip.parse().unwrap(),
        }
    }

    #[test]
    fn preserves_preexisting_user_routes_on_disable() {
        let mut b4 = MockBackend::default();
        let mut b6 = MockBackend::default();
        let g = gw4(10, 100, [192, 168, 1, 1]);
        b4.gateway = Some(g);
        let user_net: Ipv4Net = "10.10.0.0/16".parse().unwrap();
        let mesh_net: Ipv4Net = "192.168.0.0/16".parse().unwrap();
        b4.routes.insert((g.if_luid, user_net, g.next_hop));

        let mut state = WindowsExitState::default();
        let mut underlay = (None, None);
        state
            .reconcile_dual_with_backend(
                &mut b4,
                &mut b6,
                99,
                999,
                Some(&[user_net, mesh_net]),
                None,
                |v4, v6| {
                    underlay = (v4, v6);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(underlay, (Some(10), None));
        assert!(b4.route_exists(g.if_luid, mesh_net, g.next_hop));

        state
            .reconcile_dual_with_backend(&mut b4, &mut b6, 99, 999, None, None, |v4, v6| {
                underlay = (v4, v6);
                Ok(())
            })
            .unwrap();
        assert_eq!(underlay, (None, None));
        assert!(b4.route_exists(g.if_luid, user_net, g.next_hop));
        assert!(!b4.route_exists(g.if_luid, mesh_net, g.next_hop));
    }

    #[test]
    fn retains_state_and_underlay_when_tun_delete_fails() {
        let mut b4 = MockBackend::default();
        let mut b6 = MockBackend::default();
        let g = gw4(10, 100, [192, 168, 1, 1]);
        b4.gateway = Some(g);
        let mut state = WindowsExitState::default();
        let mut underlay = (None, None);
        state
            .reconcile_dual_with_backend(&mut b4, &mut b6, 99, 999, Some(&[]), None, |v4, v6| {
                underlay = (v4, v6);
                Ok(())
            })
            .unwrap();

        let second_half: Ipv4Net = "128.0.0.0/1".parse().unwrap();
        b4.fail_delete.insert(second_half);
        let err =
            state.reconcile_dual_with_backend(&mut b4, &mut b6, 99, 999, None, None, |v4, v6| {
                underlay = (v4, v6);
                Ok(())
            });
        assert!(err.is_err());
        assert_eq!(underlay, (Some(10), None));
        assert!(b4.route_exists(999, second_half, Ipv4Addr::UNSPECIFIED));

        b4.fail_delete.clear();
        state
            .reconcile_dual_with_backend(&mut b4, &mut b6, 99, 999, None, None, |v4, v6| {
                underlay = (v4, v6);
                Ok(())
            })
            .unwrap();
        assert_eq!(underlay, (None, None));
        assert!(!b4.route_exists(999, second_half, Ipv4Addr::UNSPECIFIED));
    }

    #[test]
    fn aborts_without_installing_routes_when_underlay_bind_fails() {
        let mut b4 = MockBackend::default();
        let mut b6 = MockBackend::default();
        b4.gateway = Some(gw4(10, 100, [192, 168, 1, 1]));
        let mut state = WindowsExitState::default();
        let res = state.reconcile_dual_with_backend(
            &mut b4,
            &mut b6,
            99,
            999,
            Some(&["1.2.3.0/24".parse().unwrap()]),
            None,
            |_, _| Err(TunError::RouteCommand("setsockopt failed".into())),
        );
        assert!(res.is_err());
        assert!(b4.routes.is_empty());
    }

    #[test]
    fn rolls_back_underlay_and_routes_on_gateway_switch_failure() {
        let mut b4 = MockBackend::default();
        let mut b6 = MockBackend::default();
        let gw_a = gw4(10, 100, [192, 168, 1, 1]);
        let gw_b = gw4(20, 200, [10, 0, 0, 1]);
        let net1: Ipv4Net = "1.2.3.0/24".parse().unwrap();
        let net2: Ipv4Net = "4.5.6.0/24".parse().unwrap();
        b4.gateway = Some(gw_a);

        let mut state = WindowsExitState::default();
        let mut underlay = (None, None);
        state
            .reconcile_dual_with_backend(
                &mut b4,
                &mut b6,
                99,
                999,
                Some(&[net1, net2]),
                None,
                |v4, v6| {
                    underlay = (v4, v6);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(underlay, (Some(10), None));

        b4.gateway = Some(gw_b);
        b4.fail_install.insert(net2);
        assert!(
            state
                .reconcile_dual_with_backend(
                    &mut b4,
                    &mut b6,
                    99,
                    999,
                    Some(&[net1, net2]),
                    None,
                    |v4, v6| {
                        underlay = (v4, v6);
                        Ok(())
                    },
                )
                .is_err()
        );
        assert_eq!(underlay, (Some(10), None));
        assert!(!b4.route_exists(gw_b.if_luid, net1, gw_b.next_hop));
        assert!(b4.route_exists(gw_a.if_luid, net1, gw_a.next_hop));
    }

    #[test]
    fn heals_externally_deleted_routes() {
        let mut b4 = MockBackend::default();
        let mut b6 = MockBackend::default();
        let g4 = gw4(10, 100, [192, 168, 1, 1]);
        let g6 = gw6(11, 101, "fe80::1");
        b4.gateway = Some(g4);
        b6.gateway = Some(g6);
        let net4: Ipv4Net = "192.168.0.0/16".parse().unwrap();
        let net6: Ipv6Net = "2400:da00::/32".parse().unwrap();

        let mut state = WindowsExitState::default();
        let mut underlay = (None, None);
        state
            .reconcile_dual_with_backend(
                &mut b4,
                &mut b6,
                99,
                999,
                Some(&[net4]),
                Some(&[net6]),
                |v4, v6| {
                    underlay = (v4, v6);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(underlay, (Some(10), Some(11)));
        assert!(b6.route_exists(g6.if_luid, net6, g6.next_hop));
        assert!(b6.route_exists(999, "::/1".parse().unwrap(), Ipv6Addr::UNSPECIFIED));
        assert!(b6.route_exists(999, "8000::/1".parse().unwrap(), Ipv6Addr::UNSPECIFIED));

        // Simulate OS deleting IPv6 TUN half route and bypass route
        b6.routes
            .remove(&(999, "::/1".parse().unwrap(), Ipv6Addr::UNSPECIFIED));
        b6.routes.remove(&(g6.if_luid, net6, g6.next_hop));
        state
            .reconcile_dual_with_backend(
                &mut b4,
                &mut b6,
                99,
                999,
                Some(&[net4]),
                Some(&[net6]),
                |_, _| Ok(()),
            )
            .unwrap();
        assert!(b6.route_exists(999, "::/1".parse().unwrap(), Ipv6Addr::UNSPECIFIED));
        assert!(b6.route_exists(g6.if_luid, net6, g6.next_hop));
    }

    #[test]
    fn ipv6_exit_works_without_physical_ipv6_gateway() {
        let mut b4 = MockBackend::default();
        let mut b6 = MockBackend::default();
        b4.gateway = Some(gw4(10, 100, [192, 168, 1, 1]));
        b6.gateway = None; // IPv4-only physical ISP

        let net6: Ipv6Net = "2400:da00::/32".parse().unwrap();
        let mut state = WindowsExitState::default();
        let mut underlay = (None, None);
        state
            .reconcile_dual_with_backend(
                &mut b4,
                &mut b6,
                99,
                999,
                Some(&[]),
                Some(&[net6]),
                |v4, v6| {
                    underlay = (v4, v6);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(underlay, (Some(10), None));
        assert!(b6.route_exists(999, "::/1".parse().unwrap(), Ipv6Addr::UNSPECIFIED));
        assert!(b6.route_exists(999, "8000::/1".parse().unwrap(), Ipv6Addr::UNSPECIFIED));
        assert_eq!(b6.routes.len(), 2);

        // Disable IPv6 exit cleanly removes the TUN half routes
        state
            .reconcile_dual_with_backend(&mut b4, &mut b6, 99, 999, Some(&[]), None, |v4, v6| {
                underlay = (v4, v6);
                Ok(())
            })
            .unwrap();
        assert!(b6.routes.is_empty());
    }

    #[test]
    fn tracks_underlay_when_tun_rollback_delete_fails() {
        let mut b4 = MockBackend::default();
        let mut b6 = MockBackend::default();
        let g = gw4(10, 100, [192, 168, 1, 1]);
        b4.gateway = Some(g);
        let first_half: Ipv4Net = "0.0.0.0/1".parse().unwrap();
        let second_half: Ipv4Net = "128.0.0.0/1".parse().unwrap();
        b4.fail_install.insert(second_half);
        b4.fail_delete.insert(first_half);

        let mut state = WindowsExitState::default();
        let mut underlay = (None, None);
        assert!(
            state
                .reconcile_dual_with_backend(
                    &mut b4,
                    &mut b6,
                    99,
                    999,
                    Some(&[]),
                    None,
                    |v4, v6| {
                        underlay = (v4, v6);
                        Ok(())
                    },
                )
                .is_err()
        );
        assert_eq!(underlay, (Some(10), None));

        b4.fail_delete.clear();
        state
            .reconcile_dual_with_backend(&mut b4, &mut b6, 99, 999, None, None, |v4, v6| {
                underlay = (v4, v6);
                Ok(())
            })
            .unwrap();
        assert_eq!(underlay, (None, None));
        assert!(!b4.route_exists(999, first_half, Ipv4Addr::UNSPECIFIED));
    }
}
