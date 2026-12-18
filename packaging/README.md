# Keeper (Next) Multi-OS Packaging & Release Guide

This directory contains native packaging definitions for **Keeper (Next)** across **Windows 11**, **Ubuntu 26.04 LTS**, and **Arch Linux**:

- `packaging/wix/KeeperWindows.wxs` — Windows 11 WiX v4 MSI installer (`Keeper-<version>-windows-x64.msi`) with zero-disruption `StageInUseConnectExe` upgrades.
- `packaging/nsis/keeper.nsi` — Optional Windows NSIS fallback installer.
- `packaging/deb/` — Ubuntu 26.04 LTS `.deb` desktop entry (`io.github.keepassxcagentaccess.Keeper.desktop`) and systemd user unit (`keeper.service`).
- `packaging/arch/` — Arch Linux `PKGBUILD` + `keeper.install` supporting both release tarballs and offline local-checkout builds (`KEEPER_LOCAL_SRC`).

## Packaged Binaries & FHS Layout

| Component | Crate / Source | Windows (`C:\Program Files\Keeper\`) | Ubuntu 26.04 (`.deb`) | Arch Linux (`.pkg.tar.zst`) |
| --- | --- | --- | --- | --- |
| Desktop UI & Tray | `crates/keeper-ui/src-tauri` | `keeper.exe` | `/usr/bin/keeper` | `/usr/bin/keeper` |
| MCP Proxy | `crates/keeper-mcp` | `keeper-connect.exe` | `/usr/bin/keeper-connect` | `/usr/bin/keeper-connect` |
| Agent CLI | `crates/keeper-cli` | `keeper-agent.exe` | `/usr/bin/keeper-agent` | `/usr/bin/keeper-agent` |
| Direct CLI | `crates/keeper-cli` | `keepassxc-agent.exe` | `/usr/bin/keepassxc-agent` | `/usr/bin/keepassxc-agent` |
| Vault Worker | `crates/keeper-vault` | `keeper-vault-worker.exe` | `/usr/libexec/keeper/keeper-vault-worker` | `/usr/lib/keeper/keeper-vault-worker` |
| HTML Worker | `crates/keeper-transports` | `keeper-html-worker.exe` | `/usr/libexec/keeper/keeper-html-worker` | `/usr/lib/keeper/keeper-html-worker` |
| Credential Prompt | `crates/keeper-platform` | `keeper-prompt.exe` (+ `ProgramData\Keeper\bin\`) | `/usr/libexec/keeper/keeper-prompt` | `/usr/lib/keeper/keeper-prompt` |
| MCP Server | `crates/keeper-mcp` | `keeper-runner.exe` | `/usr/libexec/keeper/keeper-runner` | `/usr/lib/keeper/keeper-runner` |
| Windows Service | `crates/keeper-platform` | `keeper-service.exe` | *(Windows only)* | *(Windows only)* |
| Agent Skill | `skills/keeper/SKILL.md` | `skills\SKILL.md` | `/usr/share/keeper/skills/SKILL.md` | `/usr/share/keeper/skills/SKILL.md` |

## Building Packages

### Windows 11 (`.msi` + `.zip`)

```powershell
# Release build + WiX v4 MSI + portable Zip
.\scripts\build-windows.ps1 -Configuration Release -PackageWix -PackageZip
```

Outputs:
- `target\packages\Keeper-<version>-windows-x64.msi`
- `target\packages\Keeper-<version>-windows-x64.zip`

The WiX MSI preserves `StageInUseConnectExe` zero-disruption upgrades (`MSIRESTARTMANAGERCONTROL=DisableShutdown`) so active MCP agent sessions reconnect seamlessly after upgrade.

### Ubuntu 26.04 LTS (`.deb`)

```bash
bash ./scripts/build-linux-deb.sh
```

Output:
- `target/packages/keeper_<version>_amd64.deb`

Notes:
- Computes shared-library dependencies via `dpkg-shlibdeps` merged onto explicit runtime dependencies (`libwebkit2gtk-4.1-0`, `libgtk-3-0t64 | libgtk-3-0`, `librsvg2-2`, `libayatana-appindicator3-1`, `acl`).
- Strictly omits `/etc/apparmor.d/bwrap` so installation never collides with Ubuntu's `bubblewrap` package.

### Arch Linux (`.pkg.tar.zst`)

Run as a **non-root** user (`makepkg` refuses root):

```bash
bash ./scripts/build-arch-pkg.sh
```

Output:
- `target/packages/keeper-<version>-1-x86_64.pkg.tar.zst`

Pass `--syncdeps` to allow `makepkg -s` to install missing build/runtime dependencies via `pacman`.

## Code Signing (Windows Authenticode)

Sign all 9 staged executables in `target\staging\Release\bin\*.exe` before invoking `.\scripts\build-windows.ps1 -Configuration Release -SkipBuild -PackageWix -PackageZip`, then sign the final `Keeper-<version>-windows-x64.msi`.
