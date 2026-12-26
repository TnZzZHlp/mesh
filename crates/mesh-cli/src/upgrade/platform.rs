use super::*;
use std::process::Command;
pub fn sibling(exe: &Path, suffix: &str) -> PathBuf {
    let mut p = exe.as_os_str().to_owned();
    p.push(suffix);
    p.into()
}
pub fn can_self_update() -> Result<()> {
    anyhow::ensure!(
        std::env::var_os("MESH_DISABLE_SELF_UPDATE").is_none(),
        "disabled by MESH_DISABLE_SELF_UPDATE"
    );
    let exe = std::env::current_exe()?;
    anyhow::ensure!(exe.is_file(), "executable unavailable");
    let probe = sibling(&exe, &format!(".probe-{}", uuid::Uuid::new_v4()));
    fs::File::create_new(&probe)?;
    fs::remove_file(probe)?;
    Ok(())
}
pub fn switch(exe: &Path, stage: &Path) -> Result<()> {
    let prev = sibling(exe, ".prev");
    #[cfg(unix)]
    {
        let prev_tmp = sibling(exe, &format!(".prev.tmp-{}", uuid::Uuid::new_v4()));
        if fs::hard_link(exe, &prev_tmp).is_err() {
            fs::copy(exe, &prev_tmp)?;
        }
        if let Err(e) = fs::rename(&prev_tmp, &prev) {
            let _ = fs::remove_file(&prev_tmp);
            return Err(e.into());
        }
    }
    #[cfg(windows)]
    {
        if prev.try_exists()? {
            fs::remove_file(&prev)?;
        }
        fs::rename(exe, &prev)?;
    }
    if let Err(e) = fs::rename(stage, exe) {
        #[cfg(windows)]
        let _ = fs::rename(prev, exe);
        return Err(e.into());
    }
    Ok(())
}
pub fn cleanup_bad_backups(exe: &Path) {
    #[cfg(windows)]
    {
        let Some(parent) = exe.parent() else { return };
        let Some(prefix) = exe.file_name().and_then(|n| n.to_str()) else {
            return;
        };
        let bad_prefix = format!("{prefix}.bad-");
        if let Ok(entries) = fs::read_dir(parent) {
            for entry in entries.flatten() {
                if entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with(&bad_prefix))
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
    #[cfg(not(windows))]
    let _ = exe;
}
pub fn restore(exe: &Path) -> Result<()> {
    #[cfg(windows)]
    fs::rename(exe, sibling(exe, &format!(".bad-{}", uuid::Uuid::new_v4())))?;
    fs::rename(sibling(exe, ".prev"), exe)?;
    Ok(())
}
pub fn command(exe: &Path) -> Command {
    let mut cmd = Command::new(exe);
    if std::env::var_os("MESH_RESCUE_DIR").is_some() {
        cmd.env_remove("TOKIO_WORKER_THREADS");
    }
    cmd.args(std::env::args_os().skip(1));
    for k in [
        "MESH_HANDOVER_STATE",
        "MESH_HANDOVER_TUN_FD",
        "MESH_HANDOVER_JOIN",
        "MESH_RESCUE_DIR",
        "MESH_RESCUE_EXE",
        "MESH_RESCUE_OWNER",
        "MESH_RESCUE_MANAGED",
    ] {
        cmd.env_remove(k);
    }
    cmd
}
pub fn restart(mut cmd: Command) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(cmd.exec().into())
    }
    #[cfg(windows)]
    {
        if let Some(service) = std::env::var_os("MESH_WINDOWS_SERVICE") {
            Command::new("powershell.exe").env("MESH_WINDOWS_SERVICE",service).args(["-NoProfile","-NonInteractive","-Command","$s = Get-Service -Name $env:MESH_WINDOWS_SERVICE -ErrorAction Stop; $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15)); Start-Service -InputObject $s"]).spawn()?;
        } else {
            cmd.spawn()?;
        }
        std::process::exit(75)
    }
}
pub fn web_first() -> Result<()> {
    #[cfg(target_os = "linux")]
    if Command::new("systemctl")
        .args(["is-active", "--quiet", "mesh-web.service"])
        .status()
        .is_ok_and(|s| s.success())
    {
        anyhow::ensure!(
            Command::new("systemctl")
                .args(["restart", "mesh-web.service"])
                .status()?
                .success(),
            "mesh-web restart failed"
        );
    }
    Ok(())
}
