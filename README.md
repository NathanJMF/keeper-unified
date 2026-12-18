# Keeper (Next)

**Keeper** is a unified, cross-platform **Rust + Tauri v2** KeePass (`.kdbx`) vault workspace, zero-knowledge agent credential broker, and slim MCP server supporting **Windows 11**, **Ubuntu 26.04 LTS**, and **Arch Linux**.

KeePass `.kdbx` files remain the encrypted, portable source of truth while agents discover canonical `kp://` URIs and authenticate to HTTPS APIs, CLIs, SSH/SFTP hosts, and local tools under strict, honest security boundaries.

## Honest 4-Tier Capability & Threat Model

| Tier | Primitives (MCP / CLI) | Security Guarantee & Honest Boundary |
| --- | --- | --- |
| **Tier 1 — Zero-Knowledge Egress & SSH** *(Green Shield)* | `http_request`, `proxy_run` (`keeper-agent proxy-run`), `ssh_exec`, `ssh_transfer` | **Real secret NEVER enters the child process, env, memory, or disk.** `proxy_run` runs an in-memory HTTP/1.1 CONNECT MITM proxy (`ring`-only TLS, ECDSA P-256 leaf certs, per-run `Proxy-Authorization`, `CONNECT == SNI == Host`, single-DNS IP SSRF guard, `403` exfil block on unapproved origins, header + body response scrubbing). Pure-Rust `russh`/`russh-sftp` handles SSH/SFTP natively across all 3 OSes. *Honest boundary:* cannot prevent an authorized write request from posting a secret to a public endpoint on an already-approved origin (mitigate via method/path constraints). |
| **Tier 2 — Ergonomic Command Runner** *(Amber Warning)* | `run_command` (`keeper-agent run`) | **Accidental-leak redaction & audit — child process receives raw secret (NOT adversarial containment).** Injects `--env`, `--env-file`, ephemeral `--file` (RAM-backed `tmpfs` `0700`/`0600` + `setpgid`/`killpg` on Linux; private owner-DACL + Win32 Job Object `KILL_ON_JOB_CLOSE` on Windows), or `--stdin`. Always-on boundary-safe streaming Aho-Corasick redactor scrubs raw, URL, Base64, Base64URL, JSON, hex, and Basic-auth variants into `[REDACTED:kp://...]`. Auto-Approve is off by default; `"Always allow"` is forbidden on generic shells/interpreters. |
| **Tier 3 — Consumer-Isolated `secretRef`** | `resolve_check`, `mint_secret_ref` (`resolve --check`, `ref mint`) | Verifies vault unlock/URI without returning secret bytes, or mints a single-use TTL-bounded `kpref_...` token bound to `(consumer_id, origin)`. Redemption is **never** exposed on the agent endpoint — only authenticated out-of-band consumers can redeem once. |
| **Tier 4 — Owner-Assisted Vault Writes** | `vault_edit` | Owner-reviewed entry/group creation, metadata updates, and password generation/replacement. Policy attributes (`agent:deny`, `keeper.origins`, `keeper.tier`) are strictly immutable to agents. |

## Slim MCP Toolset & Diagnostics

- **10 crisp Keeper Next MCP tools by default:** `search_secrets`, `http_request`, `proxy_run`, `run_command`, `ssh_exec`, `ssh_transfer`, `resolve_check`, `mint_secret_ref`, `vault_edit`, and `approval_status` (bounded JIT approval polling/re-attachment).
- **Legacy v1 compatibility:** Pass `--legacy-tools` or set `KEEPER_MCP_LEGACY=1` on `keeper-runner` to expose the 27 v1 tools (including Proxmox `console_*`, `guest_*`, `workflow_*`, and `provision_account`).
- **Instant diagnostics & MCP config:** Run `keeper-agent doctor` (or `keeper-agent doctor --json`) on Windows, Ubuntu, or Arch to verify broker IPC, unlocked vaults, OS keyring backend, Linux session-lock monitor state, CA bundle discovery, and copy-ready MCP JSON snippets.
- **Agent skill:** See [skills/keeper/SKILL.md](skills/keeper/SKILL.md) (also served via MCP resource `keeper://skill/SKILL.md`).

## Workspace Architecture

All OS-specific primitives live in a single unified crate (`keeper-platform`), and TLS is pinned strictly to `rustls` + `ring` (**zero `aws-lc-rs` / `aws-lc-sys`**) with `rusqlite` bundled SQLite:

- `crates/keeper-core` — Canonical `kp://` & `kp://id/...` URI parser, wire protocol frames, strict JSON guard, origin normalization, TOTP, and boundary-safe streaming multi-variant `SecretRedactor`.
- `crates/keeper-vault` — Pure-Rust KDBX 3.1/4 engine with `<Binary>` attachment preservation, fail-closed re-parse verification, SMB/UNC/FAT32 ACL skip, and isolated `keeper-vault-worker`.
- `crates/keeper-policy` — Scoped Rule Engine (Tier 1/2 guardrails, session grant tokens), JIT approval queue, immutable `.kdbx` policy hints, discovery catalog, and SQLite audit/alert log.
- `crates/keeper-transports` — Tier 1 hardened CONNECT MITM proxy, `http_request` client, pure-Rust `russh`/`russh-sftp`, RFB/VNC console, and script-disabled HTML5 worker (`keeper-html-worker`).
- `crates/keeper-platform` — Unified OS abstraction (`win`, `linux`, `mock`): Named Pipes + SDDL / Unix sockets + `SO_PEERCRED`, DPAPI+CredMan / `oo7` Secret Service + encrypted fallback, WTS / `zbus` 3-state session-lock monitor, clipboard history exclusion, Job Objects / `setpgid`+`tmpfs`, `keeper-prompt`, and Windows `keeper-service`.
- `crates/keeper-broker` — Broker request dispatcher, Tier 1/2/3/4 coordinators, consumer-isolated `secretRef` store, and rate/concurrency limits.
- `crates/keeper-mcp` — `keeper-connect` stdio `<->` IPC proxy (with 100 MiB `_connect_upload` sideband) and `keeper-runner` JSON-RPC 2.0 MCP server.
- `crates/keeper-cli` — `keeper-agent` and `keepassxc-agent` CLIs (`search`, `proxy-run`, `run`, `http`, `resolve`, `ref`, `rules`, `doctor`, plus v1 subcommands).
- `crates/keeper-ui` — UI-agnostic `WorkspaceService` facade; the Tauri v2 desktop host (`crates/keeper-ui/src-tauri`) and React/TypeScript frontend (`crates/keeper-ui/ui`) sit outside the root `[workspace]` so headless `cargo test --workspace` needs no WebKitGTK headers.

## Development & Testing

```bash
# Check & test the cross-platform Rust workspace (Windows 11, Ubuntu 26.04, Arch Linux)
cargo check --workspace --all-targets --locked
cargo test --workspace --locked

# Lint, test, and build the React/TypeScript frontend
cd crates/keeper-ui/ui && npm ci && npm run lint && npm test && npm run build
```

## Multi-OS Packaging

See [packaging/README.md](packaging/README.md) for full details and signing instructions.

### Windows 11 (WiX v4 `.msi` + Portable `.zip`)

```powershell
.\scripts\build-windows.ps1 -Configuration Release -PackageWix -PackageZip
```

Produces `target\packages\Keeper-<version>-windows-x64.msi` (with zero-disruption `StageInUseConnectExe` upgrades) and `target\packages\Keeper-<version>-windows-x64.zip`.

### Ubuntu 26.04 LTS (`.deb`)

```bash
bash ./scripts/build-linux-deb.sh
```

Produces `target/packages/keeper_<version>_amd64.deb` with `/usr/bin/*`, `/usr/libexec/keeper/*`, `/usr/lib/systemd/user/keeper.service`, desktop entry, icons, and `/usr/share/keeper/skills/SKILL.md` (strictly omitting `/etc/apparmor.d/bwrap`).

### Arch Linux (`.pkg.tar.zst`)

Run as a non-root user:

```bash
bash ./scripts/build-arch-pkg.sh
```

Produces `target/packages/keeper-<version>-1-x86_64.pkg.tar.zst` via `packaging/arch/PKGBUILD` (Arch FHS `/usr/lib/keeper/*`).

## Forgejo Actions CI & Releases

- [`.forgejo/workflows/ci.yml`](.forgejo/workflows/ci.yml) — Runs `cargo check --workspace --all-targets`, `cargo test --workspace`, `Cargo.lock` zero-`aws-lc` verification, packaging script lint, and frontend lint/test/build across Linux (`ubuntu-26.04`) and Windows (`windows-x64`).
- [`.forgejo/workflows/release.yml`](.forgejo/workflows/release.yml) — Triggered on `v*` tags or `workflow_dispatch`; builds Windows (`.msi` + `.zip`), Ubuntu 26.04 (`.deb`), and Arch Linux (`.pkg.tar.zst`), aggregates `SHA256SUMS.txt`, and publishes a Forgejo Release via `forgejo-release@v2`.
