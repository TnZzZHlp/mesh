use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use tokio::sync::mpsc;
use tokio::time::{Duration, interval};
use tracing::{debug, warn};

use crate::proto::node_record::NodeId;
use crate::relay::RelayMessage;

/// 配置 RelayServer 的参数
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// 每个连接允许的最大并发消息数（channel size）
    pub channel_capacity: usize,
    /// 连接超时时间（秒）
    pub timeout_secs: u64,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            channel_capacity: 1024,
            timeout_secs: 60,
        }
    }
}

struct RelayConnection {
    sender: mpsc::Sender<RelayMessage>,
    last_active: AtomicU64,
}

impl RelayConnection {
    fn new(sender: mpsc::Sender<RelayMessage>) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Self {
            sender,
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
                        debug!(%node_id, "中继客户端因不活跃已被移除");
                    }
                }
            }
        });
    }

    /// 注册一个节点并返回接收通道
    pub fn register(&self, node_id: NodeId) -> mpsc::Receiver<RelayMessage> {
        let (tx, rx) = mpsc::channel(self.config.channel_capacity);
        let conn = Arc::new(RelayConnection::new(tx));
        self.connections.insert(node_id, conn);
        debug!(%node_id, "中继客户端已注册");
        rx
    }

    /// 取消注册
    pub fn unregister(&self, node_id: &NodeId) {
        if self.connections.remove(node_id).is_some() {
            debug!(%node_id, "中继客户端已取消注册");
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
                if let Some(sender_conn) = self.connections.get(&sender_node_id) {
                    sender_conn.update_activity();
                } else {
                    debug!(%sender_node_id, "发送节点未连接到中继");
                    return;
                }

                if let Some(target_conn) = self.connections.get(&to) {
                    let fwd_msg = RelayMessage::Data {
                        from: sender_node_id,
                        data,
                    };
                    if let Err(e) = target_conn.sender.try_send(fwd_msg) {
                        warn!(%to, error = %e, "向目标转发数据失败，通道可能已满");
                    }
                } else {
                    debug!(%to, "目标节点未连接到中继");
                }
            }
            RelayMessage::Data { .. } => {
                warn!(%sender_node_id, "收到来自客户端的无效 Data 消息");
            }
        }
    }
}
