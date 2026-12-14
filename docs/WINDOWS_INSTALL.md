# Windows x64 Installation & Service Guide (v0.1)

## Prerequisites
- Windows 10/11 x64 or Windows Server 2019+ x64
- Official pre-signed `wintun.dll` (amd64) verified against the official Wintun release hash, placed alongside `mesh.exe` (e.g. `C:\Program Files\Mesh\wintun.dll`)
- Administrator privileges for initial service installation and uninstallation

## Directory & ACL Setup
Store device keys and state under `C:\ProgramData\Mesh\` with restricted ACLs readable only by `SYSTEM` (the Windows service account) and `Administrators`:
```powershell
New-Item -ItemType Directory -Force -Path "C:\ProgramData\Mesh"
icacls "C:\ProgramData\Mesh" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"
```

## Joining & Running
1. Initialize device identity:
   ```powershell
   mesh.exe identity init --path "C:\ProgramData\Mesh\identity.pem"
   ```
2. Join network using Network ID + bootstrap endpoint:
   ```powershell
   mesh.exe network join --network-id "mesh1-..." --bootstrap-addr <controller-ip>:19444 `
       --identity "C:\ProgramData\Mesh\identity.pem" `
       --state "C:\ProgramData\Mesh\network.json"
   ```
3. After admin approval, install as a Windows Service (`sc.exe create MeshDaemon ...`) running `mesh.exe daemon run` with `--admin-listen 127.0.0.1:19400`.
4. Unprivileged desktop CLI commands (`mesh.exe peer list`, `mesh.exe path show <peer>`, `mesh.exe doctor`) communicate with the service over loopback without requiring desktop elevation.

## Uninstall & Route Cleanup
Stopping the service triggers `MeshTun::cleanup_owned_routes()`, removing only subnet routes owned by Mesh and destroying the Wintun adapter without modifying default or LAN routes.
