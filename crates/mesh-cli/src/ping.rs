use anyhow::Result;
use mesh_node::ping::{PingHopInfo, PingRequest, PingResponse};
use serde_json::json;
use std::{fmt::Write, net::SocketAddr, time::Duration};

#[derive(clap::Args)]
pub struct Args {
    #[arg(help = "Peer nickname, virtual IP or node ID prefix")]
    target: String,
    #[arg(
        short,
        long,
        default_value_t = 4,
        help = "Probe count (0 runs until Ctrl-C)"
    )]
    count: u32,
    #[arg(
        short,
        long,
        default_value_t = 1000,
        help = "Interval between probe starts in milliseconds"
    )]
    interval: u64,
    #[arg(
        short,
        long,
        default_value_t = 3000,
        help = "Per-probe timeout in milliseconds"
    )]
    timeout: u64,
    #[arg(long, help = "Probe all active direct paths concurrently")]
    all_paths: bool,
    #[arg(long, help = "Print newline-delimited JSON probes and a final summary")]
    json: bool,
    #[arg(long, default_value = "127.0.0.1:19400")]
    admin: SocketAddr,
}

#[derive(Default)]
struct Stats {
    transmitted: u64,
    received: u64,
    min: f64,
    avg: f64,
    max: f64,
    m2: f64,
    estimated: u64,
}

impl Stats {
    fn record(&mut self, rtt: Option<f64>) {
        self.transmitted += 1;
        if let Some(ms) = rtt {
            self.received += 1;
            self.min = if self.received == 1 {
                ms
            } else {
                self.min.min(ms)
            };
            self.max = self.max.max(ms);
            let delta = ms - self.avg;
            self.avg += delta / self.received as f64;
            self.m2 += delta * (ms - self.avg);
        }
    }

    fn update(&mut self, r: &PingResponse) {
        if r.paths.is_empty() {
            self.estimated += u64::from(r.estimated_rtt_ms.is_some());
            self.record(r.rtt_ms.or(r.estimated_rtt_ms));
        } else {
            for p in &r.paths {
                self.record(p.rtt_ms)
            }
        }
    }

    fn summary(&self, json: bool) -> String {
        let loss =
            (self.transmitted - self.received) as f64 * 100. / self.transmitted.max(1) as f64;
        let mdev = (self.m2 / self.received.max(1) as f64).sqrt();
        if json {
            return json!({
                "type": "summary",
                "transmitted": self.transmitted,
                "received": self.received,
                "loss_percent": loss,
                "estimated": self.estimated,
                "rtt_ms": (self.received > 0).then(|| json!({
                    "min": self.min, "avg": self.avg, "max": self.max, "mdev": mdev
                }))
            })
            .to_string();
        }
        let mut s = format!(
            "{} transmitted, {} received, {loss:.1}% loss",
            self.transmitted, self.received
        );
        if self.estimated > 0 {
            let _ = write!(s, ", {} estimated", self.estimated);
        }
        if self.received > 0 {
            let _ = write!(
                s,
                "\nrtt min/avg/max/mdev = {:.3}/{:.3}/{:.3}/{mdev:.3} ms",
                self.min, self.avg, self.max
            );
        }
        s
    }
}

fn chain(hops: &[PingHopInfo]) -> String {
    let mut names = Vec::new();
    if let Some(h) = hops.first() {
        names.push(h.from.nickname.as_str())
    }
    names.extend(hops.iter().map(|h| h.to.nickname.as_str()));
    names.join(" -> ")
}

fn metric(value: Option<f32>, scale: f32) -> String {
    value.map_or_else(|| "-".into(), |v| format!("{:.2}", v * scale))
}

fn render(r: &PingResponse, header: bool) -> String {
    let mut out = String::new();
    if header {
        let t = &r.target;
        let _ = write!(
            out,
            "PING {} ({}) {:.12} {}",
            t.nickname, t.virtual_ip, t.node_id, r.mode
        );
        if r.forward_hops.is_empty() {
            let _ = write!(out, " active_paths={}", r.active_paths);
        } else {
            let _ = write!(out, " via {}", chain(&r.forward_hops));
        }
        out.push('\n');
    }
    for p in &r.paths {
        let d = &p.path;
        let id = &d.identity;
        let status = p
            .rtt_ms
            .map(|ms| format!("rtt={ms:.3} ms"))
            .unwrap_or_else(|| p.error.clone().unwrap_or_else(|| "timeout".into()));
        let proto = format!("{:?}/{:?}", id.transport, id.family).to_uppercase();
        let local = id.local_addr.map_or_else(|| "-".into(), |a| a.to_string());
        let _ = writeln!(
            out,
            "seq={} {status} path_id={} {proto} {local} -> {} [{:?}] srtt={:.2} ms jitter={:.2} ms loss={:.2}% bw={:.2} Mbps qdelay={:.2} ms mtu={}",
            r.seq,
            d.path_id,
            id.remote_addr,
            d.state,
            d.rtt_ms,
            d.jitter_ms,
            d.loss_rate * 100.,
            d.effective_mbps,
            d.queue_delay_ms,
            d.max_inner_payload
        );
    }
    if r.paths.is_empty() {
        let _ = write!(out, "seq={} ", r.seq);
        if let Some(ms) = r.rtt_ms {
            let _ = writeln!(out, "rtt={ms:.3} ms");
        } else if let Some(ms) = r.estimated_rtt_ms {
            let _ = writeln!(out, "estimated rtt={ms:.3} ms");
        } else {
            let _ = writeln!(out, "{}", r.error.as_deref().unwrap_or("timeout"));
        }
        for (i, h) in r.forward_hops.iter().enumerate() {
            let t = &h.trace;
            let _ = writeln!(
                out,
                "  hop {}: {} -> {} {}/{} {} -> {} link_rtt={} ms loss={}% bw={} Mbps",
                i + 1,
                h.from.nickname,
                h.to.nickname,
                t.transport.to_uppercase(),
                t.family.to_uppercase(),
                t.local_addr.as_deref().unwrap_or("-"),
                t.remote_addr.as_deref().unwrap_or("-"),
                metric(t.link_rtt_ms, 1.),
                metric(t.loss_rate, 100.),
                metric(t.effective_mbps, 1.)
            );
        }
        if let Some(symmetric) = r.return_symmetric {
            let _ = writeln!(
                out,
                "  return: {}",
                if symmetric {
                    "symmetric".into()
                } else {
                    chain(&r.return_hops)
                }
            );
        }
    }
    out.trim_end().into()
}

#[cfg(test)]
mod tests;

pub async fn run(args: Args) -> Result<()> {
    let mut req = PingRequest {
        target: args.target,
        seq: 0,
        timeout_ms: args.timeout,
        all_paths: args.all_paths,
    };
    let mut stats = Stats::default();
    let mut last_mode = String::new();
    let stop = tokio::signal::ctrl_c();
    tokio::pin!(stop);
    while args.count == 0 || req.seq < args.count {
        req.seq = req.seq.wrapping_add(1);
        let start = tokio::time::Instant::now();
        let probe = async {
            let value = crate::post_admin_json(args.admin, "/admin/ping", &req).await?;
            Ok::<PingResponse, anyhow::Error>(serde_json::from_value(value)?)
        };
        let deadline = Duration::from_millis(args.timeout.saturating_add(1000));
        let result = tokio::select! {
            _ = &mut stop => {
                stats.record(None);
                break;
            }
            result = tokio::time::timeout(deadline, probe) => {
                result.unwrap_or_else(|_| Err(anyhow::anyhow!("timeout")))
            }
        };
        match result {
            Ok(r) => {
                stats.update(&r);
                if args.json {
                    let mut line = serde_json::to_value(&r)?;
                    line["type"] = "probe".into();
                    println!("{line}");
                } else {
                    println!("{}", render(&r, last_mode != r.mode));
                    last_mode = r.mode;
                }
            }
            Err(e) => {
                stats.record(None);
                if args.json {
                    println!(
                        "{}",
                        json!({"type":"probe","seq":req.seq,"error":e.to_string()})
                    );
                } else {
                    println!("seq={} {e}", req.seq);
                }
            }
        }
        if args.count != 0 && req.seq == args.count {
            break;
        }
        let remaining = Duration::from_millis(args.interval).saturating_sub(start.elapsed());
        tokio::select! {
            _ = &mut stop => break,
            _ = tokio::time::sleep(remaining) => {}
        }
    }
    println!("{}", stats.summary(args.json));
    Ok(())
}
