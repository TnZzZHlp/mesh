use crate::ControlError;
use rustls::pki_types::ServerName;
use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::TcpStream,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

type Refresh = dyn Fn() -> Pin<Box<dyn Future<Output = Vec<SocketAddr>> + Send>> + Send + Sync;

pub(crate) struct Dialer {
    addresses: Mutex<Vec<SocketAddr>>,
    refresh: Option<Box<Refresh>>,
    last_refresh: Mutex<Option<Instant>>,
}

impl Dialer {
    pub fn new(
        first: SocketAddr,
        alternatives: &[SocketAddr],
        refresh: Option<Box<Refresh>>,
    ) -> Arc<Self> {
        let mut addresses = vec![first];
        for &addr in alternatives {
            if addresses.len() == 8 {
                break;
            }
            if !addresses.contains(&addr) {
                addresses.push(addr);
            }
        }
        Arc::new(Self {
            addresses: Mutex::new(addresses),
            refresh,
            last_refresh: Mutex::new(None),
        })
    }

    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.addresses.lock().unwrap().clone()
    }

    async fn race(
        &self,
        connector: &TlsConnector,
        mut addresses: Vec<SocketAddr>,
    ) -> Result<TlsStream<TcpStream>, ControlError> {
        let mut attempts = JoinSet::new();
        for (index, &addr) in addresses.iter().take(8).enumerate() {
            let connector = connector.clone();
            attempts.spawn(async move {
                if index > 0 {
                    sleep(Duration::from_millis(200)).await;
                }
                let result = timeout(Duration::from_secs(4), async {
                    let sock = socket2::Socket::new(
                        socket2::Domain::for_address(addr),
                        socket2::Type::STREAM,
                        Some(socket2::Protocol::TCP),
                    )?;
                    apply_linux_fwmark(&sock)?;
                    sock.set_nonblocking(true)?;
                    let tcp = tokio::net::TcpSocket::from_std_stream(sock.into())
                        .connect(addr)
                        .await?;
                    let _ = tcp.set_nodelay(true);
                    let name = ServerName::try_from("control.mesh.local").unwrap();
                    connector.connect(name, tcp).await
                })
                .await;
                (addr, result)
            });
        }
        let mut errors = Vec::new();
        while let Some(result) = attempts.join_next().await {
            match result {
                Ok((addr, Ok(Ok(tls)))) => {
                    addresses.retain(|a| *a != addr);
                    addresses.insert(0, addr);
                    *self.addresses.lock().unwrap() = addresses;
                    return Ok(tls);
                }
                Ok((addr, Ok(Err(e)))) => errors.push(format!("{addr}: {e}")),
                Ok((addr, Err(_))) => errors.push(format!("{addr}: timed out")),
                Err(e) => errors.push(e.to_string()),
            }
        }
        Err(ControlError::Unreachable(errors.join("; ")))
    }

    pub async fn connect(
        &self,
        connector: &TlsConnector,
    ) -> Result<TlsStream<TcpStream>, ControlError> {
        let known = self.addresses();
        let error = match self.race(connector, known.clone()).await {
            Ok(tls) => return Ok(tls),
            Err(e) => e,
        };
        let Some(refresh) = &self.refresh else {
            return Err(error);
        };
        {
            let mut last = self.last_refresh.lock().unwrap();
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
                return Err(error);
            }
            *last = Some(Instant::now());
        }
        let Ok(updated) = timeout(Duration::from_secs(8), refresh()).await else {
            return Err(error);
        };
        if updated.iter().all(|addr| known.contains(addr)) {
            return Err(error);
        }
        self.race(connector, updated).await
    }
}
fn apply_linux_fwmark(_sock: &socket2::Socket) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    if let Err(e) = _sock.set_mark(0x5203)
        && e.raw_os_error() != Some(1)
    {
        return Err(e);
    }
    Ok(())
}
