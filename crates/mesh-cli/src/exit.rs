use crate::{NodeNetworkState, fetch_admin_json, post_admin_json};
use anyhow::Result;
use clap::{Args, Subcommand};
use mesh_node::{BypassRuleUrl, ExitBypassConfig};
use mesh_protocol::NodeId;
use serde_json::json;
use std::{net::SocketAddr, path::Path};
#[derive(Default, Args)]
pub struct ExitArgs {
    #[arg(long)]
    exit_node: Option<NodeId>,
    #[arg(long)]
    exit_bypass_private: bool,
    #[arg(long, value_delimiter = ',')]
    exit_bypass_cidr: Vec<String>,
    #[arg(long)]
    exit_bypass_url: Vec<String>,
    #[arg(long, default_value_t = 24)]
    exit_bypass_refresh_hours: u32,
}
fn sources(urls: Vec<String>, refresh_hours: u32) -> Vec<BypassRuleUrl> {
    urls.into_iter()
        .map(|url| BypassRuleUrl {
            url,
            enabled: true,
            refresh_hours,
        })
        .collect()
}
impl ExitArgs {
    pub fn apply(self, path: &Path) -> Result<NodeNetworkState> {
        let mut st = NodeNetworkState::load(path)?;
        let old = st.exit_bypass.clone();
        let c = &mut st.exit_bypass;
        c.bypass_private |= self.exit_bypass_private;
        if !self.exit_bypass_cidr.is_empty() {
            c.manual_cidrs = self.exit_bypass_cidr
        }
        if !self.exit_bypass_url.is_empty() {
            c.rule_urls = sources(self.exit_bypass_url, self.exit_bypass_refresh_hours)
        }
        c.validate()?;
        if *c != old || self.exit_node.is_some() {
            st.exit_node = self.exit_node.or(st.exit_node);
            st.save(path)?
        }
        Ok(st)
    }
}
#[derive(Subcommand)]
pub enum ExitCmd {
    Status,
    Set {
        node_id: NodeId,
    },
    Clear,
    Bypass {
        #[command(subcommand)]
        action: BypassCmd,
    },
}
#[derive(Subcommand)]
pub enum BypassCmd {
    Refresh,
    Set {
        #[arg(long, action = clap::ArgAction::Set, default_value_t = false)]
        private: bool,
        #[arg(long, value_delimiter = ',')]
        cidr: Vec<String>,
        #[arg(long)]
        url: Vec<String>,
        #[arg(long, default_value_t = 24)]
        refresh_hours: u32,
    },
}
pub async fn run(admin: SocketAddr, cmd: ExitCmd) -> Result<()> {
    let path = "/admin/exit";
    let v = match cmd {
        ExitCmd::Status => fetch_admin_json(admin, path).await?,
        ExitCmd::Set { node_id } => {
            post_admin_json(admin, path, &json!({"exit_node": node_id.to_hex()})).await?
        }
        ExitCmd::Clear => post_admin_json(admin, path, &json!({"exit_node": null})).await?,
        ExitCmd::Bypass {
            action: BypassCmd::Refresh,
        } => post_admin_json(admin, "/admin/exit/bypass-refresh", &json!({})).await?,
        ExitCmd::Bypass {
            action:
                BypassCmd::Set {
                    private,
                    cidr,
                    url,
                    refresh_hours,
                },
        } => {
            let config = ExitBypassConfig {
                bypass_private: private,
                manual_cidrs: cidr,
                rule_urls: sources(url, refresh_hours),
            };
            post_admin_json(admin, path, &json!({"exit_bypass": config})).await?
        }
    };
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}
