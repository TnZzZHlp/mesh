#[cfg(target_os = "windows")]
mod imp {
    use std::collections::HashMap;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr};
    use std::os::windows::io::{AsRawSocket, RawSocket};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};

    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, IP_UNICAST_IF, IPPROTO_IP, SOCKET, SOCKET_ERROR, WSAGetLastError, setsockopt,
    };

    struct RegisteredSocket {
        raw: RawSocket,
        supports_ipv4: bool,
    }

    #[derive(Default)]
    struct UnderlayState {
        if_index: Option<u32>,
        sockets: HashMap<u64, RegisteredSocket>,
    }

    static NEXT_SOCKET_ID: AtomicU64 = AtomicU64::new(1);

    fn state() -> &'static Mutex<UnderlayState> {
        static STATE: OnceLock<Mutex<UnderlayState>> = OnceLock::new();
        STATE.get_or_init(|| Mutex::new(UnderlayState::default()))
    }

    struct UnicastTableGuard(*mut MIB_UNICASTIPADDRESS_TABLE);

    impl Drop for UnicastTableGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    FreeMibTable(self.0.cast());
                }
            }
        }
    }

    pub struct UnderlaySocketGuard {
        id: Option<u64>,
    }

    impl Drop for UnderlaySocketGuard {
        fn drop(&mut self) {
            if let Some(id) = self.id.take() {
                if let Ok(mut st) = state().lock() {
                    st.sockets.remove(&id);
                }
            }
        }
    }

    fn apply_unicast_if_raw(raw: RawSocket, if_index: u32) -> io::Result<()> {
        // WinSock requires IP_UNICAST_IF in network byte order (big-endian).
        let value = if_index.to_be();
        let rc = unsafe {
            setsockopt(
                raw as SOCKET,
                IPPROTO_IP as i32,
                IP_UNICAST_IF as i32,
                (&value as *const u32).cast(),
                std::mem::size_of::<u32>() as i32,
            )
        };
        if rc == SOCKET_ERROR {
            let err = unsafe { WSAGetLastError() };
            return Err(io::Error::from_raw_os_error(err));
        }
        Ok(())
    }

    fn find_if_index_for_ipv4(target: Ipv4Addr) -> Option<u32> {
        let target_nbo = u32::from_ne_bytes(target.octets());
        let mut table_ptr: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        let rc = unsafe { GetUnicastIpAddressTable(AF_INET, &mut table_ptr) };
        if rc != NO_ERROR || table_ptr.is_null() {
            return None;
        }
        let _guard = UnicastTableGuard(table_ptr);
        let table = unsafe { &*table_ptr };
        let count = table.NumEntries as usize;
        let rows = unsafe { std::slice::from_raw_parts(table.Table.as_ptr(), count) };
        rows.iter()
            .find(|row| unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr } == target_nbo)
            .map(|row| row.InterfaceIndex)
    }

    pub fn protect_underlay_socket(
        sock: &socket2::Socket,
        local_ip: Option<IpAddr>,
        supports_ipv4: bool,
    ) -> io::Result<()> {
        if !supports_ipv4 {
            return Ok(());
        }
        let global_if = state().lock().unwrap().if_index.unwrap_or(0);
        let if_index = match local_ip {
            Some(ip) if ip.is_loopback() => return Ok(()),
            Some(IpAddr::V4(v4)) if !v4.is_unspecified() => {
                if global_if == 0 {
                    return Ok(());
                }
                find_if_index_for_ipv4(v4).unwrap_or(global_if)
            }
            _ => global_if,
        };
        if if_index == 0 {
            return Ok(());
        }
        apply_unicast_if_raw(sock.as_raw_socket(), if_index)
    }

    /// Atomically applies the current underlay interface index and registers
    /// the socket for future interface updates under a single lock.
    ///
    /// SAFETY: The caller must ensure `raw` stays open until the returned
    /// `UnderlaySocketGuard` is dropped (e.g. by placing the guard before the
    /// owning socket field in the same struct, and calling this only after
    /// all fallible socket wrapper construction has succeeded).
    pub(crate) fn register_underlay_socket_raw(
        raw: RawSocket,
        supports_ipv4: bool,
    ) -> io::Result<UnderlaySocketGuard> {
        let mut st = state().lock().unwrap();
        if supports_ipv4 {
            apply_unicast_if_raw(raw, st.if_index.unwrap_or(0))?;
        }
        let id = NEXT_SOCKET_ID.fetch_add(1, Ordering::Relaxed);
        st.sockets.insert(
            id,
            RegisteredSocket {
                raw,
                supports_ipv4,
            },
        );
        Ok(UnderlaySocketGuard { id: Some(id) })
    }

    pub fn set_windows_underlay_if_index(if_index: Option<u32>) -> io::Result<()> {
        let mut st = state().lock().unwrap();
        let value = if_index.unwrap_or(0);
        let mut first_err: Option<io::Error> = None;
        for entry in st.sockets.values() {
            if !entry.supports_ipv4 {
                continue;
            }
            if let Err(err) = apply_unicast_if_raw(entry.raw, value) && first_err.is_none() {
                first_err = Some(err);
            }
        }
        if let Some(err) = first_err {
            // Roll back already-updated sockets to previous interface index.
            let prev = st.if_index.unwrap_or(0);
            for entry in st.sockets.values() {
                if entry.supports_ipv4 {
                    let _ = apply_unicast_if_raw(entry.raw, prev);
                }
            }
            return Err(err);
        }
        st.if_index = if_index;
        Ok(())
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use std::io;
    use std::net::IpAddr;

    pub struct UnderlaySocketGuard;

    pub fn protect_underlay_socket(
        _sock: &socket2::Socket,
        _local_ip: Option<IpAddr>,
        _supports_ipv4: bool,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let Err(e) = _sock.set_mark(0x5203)
            && e.raw_os_error() != Some(1)
        {
            return Err(e);
        }
        Ok(())
    }

    pub(crate) fn register_underlay_socket_raw(
        _raw: (),
        _supports_ipv4: bool,
    ) -> io::Result<UnderlaySocketGuard> {
        Ok(UnderlaySocketGuard)
    }

    pub fn set_windows_underlay_if_index(_if_index: Option<u32>) -> io::Result<()> {
        Ok(())
    }
}

pub use imp::{UnderlaySocketGuard, protect_underlay_socket, set_windows_underlay_if_index};
pub(crate) use imp::register_underlay_socket_raw;
