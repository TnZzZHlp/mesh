use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use tokio::sync::mpsc;
use tokio::time::{interval, Duration};
use tracing::{debug, warn};

use crate::proto::node_record::NodeId;
use crate::relay::RelayMessage;

/// 配置 RelayServer 的参数
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// 每个连接允许的最大并发消息数（channel size）
    pub channel_capacity: usize,
    /// 每个连接的带宽上限 (Bytes/s)
    pub bw_limit: u64,
    /// 连接超时时间（秒）
    pub timeout_secs: u64,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            channel_capacity: 1024,
            bw_limit: 10 * 1024 * 1024, // 10 MB/s per connection default
            timeout_secs: 60,
        }
    }
}

/// 简单的令牌桶，用于带宽限制
struct TokenBucket {
    capacity: u64,
    tokens: u64,
    fill_rate: u64, // tokens (bytes) per second
    last_update: Instant,
}

impl TokenBucket {
    fn new(capacity: u64, fill_rate: u64) -> Self {
        Self {
            capacity,
            tokens: capacity,
            fill_rate,
            last_update: Instant::now(),
        }
    }

    fn consume(&mut self, amount: u64) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_update).as_secs_f64();
        if elapsed > 0.0 {
            let new_tokens = (elapsed * self.fill_rate as f64) as u64;
            if new_tokens > 0 {
                self.tokens = std::cmp::min(self.capacity, self.tokens + new_tokens);
                self.last_update = now;
            }
        }

        if self.tokens >= amount {
            self.tokens -= amount;
            true
        } else {
            false
        }
    }
}

struct RelayConnection {
    sender: mpsc::Sender<RelayMessage>,
    bandwidth_limiter: Mutex<TokenBucket>,
    last_active: AtomicU64,
}

impl RelayConnection {
    fn new(sender: mpsc::Sender<RelayMessage>, bw_limit: u64) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Self {
            sender,
            bandwidth_limiter: Mutex::new(TokenBucket::new(bw_limit, bw_limit)),
            last_active: AtomicU64::new(now),
        }
    }

    fn update_activity(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        self.last_active.store(now, Ordering::Relaxed);
    }

    fn is_active(&self, timeout_secs: u64) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let last = self.last_active.load(Ordering::Relaxed);
        now.saturating_sub(last) < timeout_secs
    }
}

#[derive(Clone)]
pub struct RelayServer {
    config: RelayConfig,
    connections: Arc<DashMap<NodeId, Arc<RelayConnection>>>,
}

impl RelayServer {
    pub fn new(config: RelayConfig) -> Self {
        Self {
            config,
            connections: Arc::new(DashMap::new()),
        }
    }

    /// 启动后台清理任务
    pub fn start_cleanup_task(&self) {
        let connections = self.connections.clone();
        let timeout_secs = self.config.timeout_secs;
        tokio::spawn(async move {
            let mut ticker = interval(Duration::from_secs(10));
            loop {
                ticker.tick().await;
                let mut stale_nodes = Vec::new();
                for entry in connections.iter() {
                    if !entry.value().is_active(timeout_secs) {
                        stale_nodes.push(*entry.key());
                    }
                }
                for node_id in stale_nodes {
                    if connections.remove(&node_id).is_some() {
                        debug!(%node_id, "Relay client removed due to inactivity");
                    }
                }
            }
        });
    }

    /// 注册一个节点并返回接收通道
    pub fn register(&self, node_id: NodeId) -> mpsc::Receiver<RelayMessage> {
        let (tx, rx) = mpsc::channel(self.config.channel_capacity);
        let conn = Arc::new(RelayConnection::new(tx, self.config.bw_limit));
        self.connections.insert(node_id, conn);
        debug!(%node_id, "Relay client registered");
        rx
    }

    /// 取消注册
    pub fn unregister(&self, node_id: &NodeId) {
        if self.connections.remove(node_id).is_some() {
            debug!(%node_id, "Relay client unregistered");
        }
    }

    /// 处理来自客户端的消息并转发
    pub async fn handle_message(&self, sender_node_id: NodeId, msg: RelayMessage) {
        match msg {
            RelayMessage::Register { node_id } => {
                // 如果通过消息收到注册，更新活动状态
                if node_id == sender_node_id {
                    if let Some(conn) = self.connections.get(&node_id) {
                        conn.update_activity();
                    }
                } else {
                    warn!(
                        %sender_node_id,
                        %node_id,
                        "Client attempted to register with mismatched node_id"
                    );
                }
            }
            RelayMessage::Forward { to, data } => {
                let data_len = data.len() as u64;

                if let Some(sender_conn) = self.connections.get(&sender_node_id) {
                    sender_conn.update_activity();
                } else {
                    debug!(%sender_node_id, "Sender node not connected to relay");
                    return;
                }

                if let Some(target_conn) = self.connections.get(&to) {
                    let can_forward = {
                        let mut limiter = target_conn.bandwidth_limiter.lock().unwrap();
                        limiter.consume(data_len)
                    };

                    if can_forward {
                        let fwd_msg = RelayMessage::Data {
                            from: sender_node_id,
                            data,
                        };
                        if let Err(e) = target_conn.sender.try_send(fwd_msg) {
                            warn!(%to, error = %e, "Failed to forward data to target, channel might be full");
                        }
                    } else {
                        warn!(%to, "Rate limit exceeded for target node");
                    }
                } else {
                    debug!(%to, "Target node not connected to relay");
                }
            }
            RelayMessage::Data { .. } => {
                // Clients shouldn't send Data to the relay server.
                warn!(%sender_node_id, "Received Data message from client, which is invalid");
            }
        }
    }
}
