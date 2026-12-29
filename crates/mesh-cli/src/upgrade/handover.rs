use super::*;
#[cfg(target_os = "linux")]
use std::{
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd, IntoRawFd},
    os::unix::net::{UnixDatagram, UnixStream},
};
#[cfg(target_os = "linux")]
pub fn notify(msg: &str) -> Result<()> {
    use std::os::linux::net::SocketAddrExt;
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let s = UnixDatagram::unbound()?;
    if let Some(name) = path.as_encoded_bytes().strip_prefix(b"@") {
        s.send_to_addr(
            msg.as_bytes(),
            &std::os::unix::net::SocketAddr::from_abstract_name(name)?,
        )?;
    } else {
        s.send_to(msg.as_bytes(), path)?;
    }
    Ok(())
}
pub fn joining() -> bool {
    cfg!(target_os = "linux") && std::env::var_os("MESH_HANDOVER_JOIN").is_some()
}
#[cfg(target_os = "linux")]
pub async fn join(node: &NodeRuntimeHandle) -> Result<()> {
    let fd: i32 = std::env::var("MESH_HANDOVER_JOIN")?.parse()?;
    anyhow::ensure!(fd >= 3);
    let mut sock = unsafe { UnixStream::from_raw_fd(fd) };
    sock.set_read_timeout(Some(Duration::from_secs(6)))?;
    let state: mesh_node::HandoverState = serde_json::from_slice(&fs::read(
        std::env::var_os("MESH_HANDOVER_STATE").context("missing state")?,
    )?)?;
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        while !state.endpoints.is_empty() && !node.has_peer().await {
            tokio::time::sleep(Duration::from_millis(10)).await
        }
    })
    .await;
    let (sock, tun) = tokio::task::spawn_blocking(move || -> Result<(UnixStream, std::os::fd::OwnedFd)> {
        sock.write_all(b"R")?;
        let tun = mesh_transport::rights::recv(&sock)?;
        Ok((sock, tun))
    })
    .await??;
    let state: mesh_node::HandoverState = serde_json::from_slice(&fs::read(
        std::env::var_os("MESH_HANDOVER_STATE").context("missing state")?,
    )?)?;
    node.adopt_watermarks(&state.peer_tx_seqs).await;
    let device =
        mesh_tun::MeshTun::from_inherited_fd(tun.into_raw_fd(), node.tun_config(), state.offload)?;
    state.adopt_routes(&device)?;
    node.replace_tun(device).await?;
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut sock = sock;
        sock.write_all(b"A")?;
        let mut commit = [0u8; 1];
        sock.read_exact(&mut commit)?;
        anyhow::ensure!(commit == *b"C", "invalid handover commit byte");
        Ok(())
    })
    .await??;
    Ok(())
}
#[cfg(target_os = "linux")]
async fn warm(
    exe: &Path,
    path: &Path,
    node: &NodeRuntimeHandle,
    tun: &mesh_tun::MeshTun,
) -> Result<()> {
    let (mut socket, child_socket) = UnixStream::pair()?;
    socket.set_read_timeout(Some(Duration::from_secs(6)))?;
    mesh_transport::rights::inheritable(&child_socket)?;
    let mut child = platform::command(exe)
        .env("MESH_HANDOVER_JOIN", child_socket.as_raw_fd().to_string())
        .env("MESH_HANDOVER_STATE", path)
        .spawn()?;
    drop(child_socket);
    let result = async {
        let mut socket = tokio::task::spawn_blocking(move || -> Result<UnixStream> {
            let mut ready = [0];
            socket.read_exact(&mut ready)?;
            anyhow::ensure!(ready == *b"R");
            Ok(socket)
        })
        .await??;
        let mut state = node.export_handover_state().await;
        node.detach_tun().await?;
        state.peer_tx_seqs = node.export_handover_state().await.peer_tx_seqs;
        health::save(path, &state)?;
        tun.detach_extra_queues()?;
        let tun_fd = tun.handover_fd();
        let mut socket = tokio::task::spawn_blocking(move || -> Result<UnixStream> {
            mesh_transport::rights::send(&socket, tun_fd)?;
            let mut ack = [0u8; 1];
            socket.read_exact(&mut ack)?;
            anyhow::ensure!(ack == *b"A", "invalid handover ack byte");
            Ok(socket)
        })
        .await??;
        health::launch_rescue(path.parent().context("upgrade directory")?, exe, child.id())?;
        notify(&format!("MAINPID={}\nREADY=1", child.id()))?;
        tokio::task::spawn_blocking(move || -> Result<()> {
            socket.write_all(b"C")?;
            Ok(())
        })
        .await??;
        tun.detach_for_handover();
        node.go_away().await;
        std::process::exit(0)
    }
    .await;
    let _ = child.kill();
    let _ = child.wait();
    result
}
pub async fn switch(
    exe: &Path,
    dir: &Path,
    node: &NodeRuntimeHandle,
    controller: bool,
) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    let _ = controller;
    #[cfg(target_os = "linux")]
    if let Some(tun) = node.current_tun() {
        let mut cmd = platform::command(exe);
        let path = dir.join("handover.json");
        health::save(&path, &node.export_handover_state().await)?;
        if !controller && std::env::var_os("NOTIFY_SOCKET").is_some() {
            if let Err(e) = warm(exe, &path, node, &tun).await {
                tracing::warn!(%e,"warm handover unavailable, using exec");
                let _ = fs::remove_file(dir.join("booting"));
            }
        }
        health::launch_rescue(dir, exe, std::process::id())?;
        node.go_away().await;
        if node.current_tun().is_some() {
            let mut final_state = node.export_handover_state().await;
            node.detach_tun().await?;
            final_state.peer_tx_seqs = node.export_handover_state().await.peer_tx_seqs;
            health::save(&path, &final_state)?;
        }
        let fd = tun.prepare_fd_for_handover()?;
        tun.detach_for_handover();
        cmd.env("MESH_HANDOVER_TUN_FD", fd.to_string())
            .env("MESH_HANDOVER_STATE", path);
        return platform::restart(cmd);
    }
    let mut state = node.export_handover_state().await;
    node.go_away().await;
    node.detach_tun().await?;
    state.peer_tx_seqs = node.export_handover_state().await.peer_tx_seqs;
    health::save(&dir.join("handover.json"), &state)?;
    platform::restart(platform::command(exe))
}
