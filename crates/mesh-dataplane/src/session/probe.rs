use super::*;
use tokio::sync::oneshot;

pub(super) const ON_DEMAND: u64 = 1 << 63;
type Pending = (Instant, oneshot::Sender<Duration>);
#[derive(Default)]
pub(super) struct Waiters {
    next: AtomicU64,
    pending: StdMutex<HashMap<(u64, u64), Pending>>,
}

impl Waiters {
    fn register(&self, path: u64) -> (Registration<'_>, oneshot::Receiver<Duration>) {
        let id = self.next.fetch_add(1, Ordering::Relaxed) | ON_DEMAND;
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap()
            .insert((path, id), (Instant::now(), tx));
        (
            Registration {
                waiters: self,
                path,
                id,
            },
            rx,
        )
    }

    pub(super) fn take(&self, path: u64, id: u64) -> Option<Pending> {
        if id & ON_DEMAND == 0 {
            return None;
        }
        self.pending.lock().unwrap().remove(&(path, id))
    }

    pub(super) fn cancel_path(&self, path: u64) {
        self.pending.lock().unwrap().retain(|&(p, _), _| p != path);
    }

    pub(super) fn clear(&self) {
        self.pending.lock().unwrap().clear();
    }
}

struct Registration<'a> {
    waiters: &'a Waiters,
    path: u64,
    id: u64,
}
impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.waiters.take(self.path, self.id);
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PathProbeResult {
    pub path: PathDiagnostic,
    pub rtt_ms: Option<f64>,
    pub error: Option<String>,
}

async fn probe(
    waiters: Arc<Waiters>,
    tx: Arc<StdMutex<TxState>>,
    sender: PathSender,
    mut path: PathDiagnostic,
    timeout: Duration,
) -> PathProbeResult {
    let (registration, rx) = waiters.register(path.path_id);
    let probe_id = registration.id;
    let result = tokio::time::timeout(timeout, async {
        sender
            .send_control(&ControlMessage::ProbePing(ProbePing {
                probe_id,
                tx_mono_us: 0,
            }))
            .await?;
        rx.await
            .map_err(|_| TransportError::Closed("probe cancelled".into()))
    })
    .await;
    let (rtt_ms, error) = match result {
        Ok(Ok(rtt)) => (Some(rtt.as_secs_f64() * 1000.), None),
        Ok(Err(e)) => (None, Some(e.to_string())),
        Err(_) => (None, Some("timeout".into())),
    };
    if let Some(updated) = {
        let st = tx.lock().unwrap();
        st.path_stats
            .iter()
            .zip(&st.path_senders)
            .find(|(p, _)| p.path_id == path.path_id)
            .map(|(p, io)| PeerSession::diagnostic(p, io, Instant::now()))
    } {
        path = updated;
    }
    PathProbeResult {
        path,
        rtt_ms,
        error,
    }
}

impl PeerSession {
    pub(super) fn diagnostic(p: &PathStats, io: &PathIo, now: Instant) -> PathDiagnostic {
        PathDiagnostic {
            path_id: p.path_id,
            identity: p.identity.clone(),
            state: p.state,
            rtt_ms: p.srtt_us / 1000.0,
            jitter_ms: p.rtt_var_us / 1000.0,
            effective_mbps: (p.effective_rate_bps * 8.0) / 1_000_000.0,
            loss_rate: p.loss_rate,
            queue_delay_ms: p.queue_delay_ms(now),
            max_inner_payload: p.max_inner_payload,
            tx_bytes: p.tx_bytes,
            rx_bytes: io.rx.bytes.load(Ordering::Relaxed),
            tx_packets: p.tx_packets,
            rx_packets: io.rx.packets.load(Ordering::Relaxed),
        }
    }

    pub fn peer_supports_mesh_ping(&self) -> bool {
        self.peer_capabilities.load(Ordering::Relaxed) & mesh_protocol::CAP_MESH_PING != 0
    }

    pub fn peer_supports_forward_v2(&self) -> bool {
        self.peer_capabilities.load(Ordering::Relaxed) & mesh_protocol::CAP_FORWARD_V2 != 0
    }

    fn selected(&self) -> Option<(PathDiagnostic, PathSender)> {
        let st = self.tx.lock().unwrap();
        let i = st.scheduler.interactive_path(&st.path_stats)?;
        let io = &st.path_senders[i];
        Some((
            Self::diagnostic(&st.path_stats[i], io, Instant::now()),
            io.sender.clone(),
        ))
    }

    pub fn selected_path_diagnostic(&self) -> Option<PathDiagnostic> {
        self.selected().map(|(path, _)| path)
    }

    pub async fn probe_selected_path(
        &self,
        timeout: Duration,
    ) -> Result<PathProbeResult, TransportError> {
        let (path, sender) = self
            .selected()
            .ok_or_else(|| TransportError::Closed("no active path".into()))?;
        Ok(probe(
            self.probe_waiters.clone(),
            self.tx.clone(),
            sender,
            path,
            timeout,
        )
        .await)
    }

    pub async fn probe_all_paths(&self, timeout: Duration) -> Vec<PathProbeResult> {
        let mut tasks = tokio::task::JoinSet::new();
        {
            let st = self.tx.lock().unwrap();
            for (p, io) in st.path_stats.iter().zip(&st.path_senders) {
                if p.state != PathState::Down {
                    tasks.spawn(probe(
                        self.probe_waiters.clone(),
                        self.tx.clone(),
                        io.sender.clone(),
                        Self::diagnostic(p, io, Instant::now()),
                        timeout,
                    ));
                }
            }
        }
        let mut results = tasks.join_all().await;
        results.sort_by_key(|r| r.path.path_id);
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn background_and_wrong_path_pongs_cannot_complete_a_timed_out_probe() {
        let waiters = Waiters::default();
        let (registration, rx) = waiters.register(7);
        let id = registration.id;
        assert_ne!(id & ON_DEMAND, 0);
        assert!(waiters.take(7, id & !ON_DEMAND).is_none());
        assert!(waiters.take(8, id).is_none());
        assert!(tokio::time::timeout(Duration::ZERO, rx).await.is_err());
        drop(registration);
        assert!(waiters.take(7, id).is_none());
    }
}
