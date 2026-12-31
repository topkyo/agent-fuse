# Security Policy / 安全策略与漏洞披露

**English** | **[简体中文](#安全策略中文说明)**

## Supported Versions

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `0.6.5` – `0.7.0` | Yes | Active security & APFS boundary maintenance |
| `< 0.6.5` | Upgrade recommended | Run `afuse upgrade` or reinstall via Homebrew / Cargo |

## Threat Model & Security Architecture

`agent-fuse` (`afuse`) operates strictly as a **local-first, zero-telemetry workspace recovery tool**:

1. **Isolated Local Vault (`0700`)**: Snapshots are stored on the same APFS volume under `~/.agent-fuse/vault.noindex/<repo>-<hash>` with `chmod 0700` owner-only permissions (`0600` metadata and lock files, `.afuse-vault-root` root marker) and Spotlight `.noindex` exclusion.
2. **Path Traversal, Symlink TOCTOU & Self-Ingestion Guards**:
   - Workspace validation accepts any plain APFS folder or regular single file (including items inside Desktop/Documents/Downloads), while rejecting `/`, `$HOME`, system roots, top-level TCC container roots (`~/Desktop`, `~/Documents`, `~/Downloads` themselves), symlinks, and vault subdirectories under case-insensitive Unicode NFD comparison.
   - Recursive removal and permission adjustments operate via `O_NOFOLLOW` / `openat` / `fdopendir` / `unlinkat` / `fchmodat(AT_SYMLINK_NOFOLLOW)` primitives and strip `SUID`/`SGID`/sticky bits.
   - Selective path restore (`afuse restore <snap> -- <paths>`) rejects absolute paths, `..` parent traversal segments, and internal `.afuse.tmp.*` staging names.
   - Snapshot metadata (`meta.kv`) is persisted atomically via exclusive `0600` temp file + `fsync` + `rename`, and snapshot IDs are strictly validated against `[A-Za-z0-9_-]` and must match the on-disk snapshot directory name. Vault `flock(2)` locks re-verify `(st_dev, st_ino)` after acquisition to prevent split-brain locks across unlinks.
3. **One Update Check & Verified Updates**:
   - `afuse` never goes online on its own. `AgentFuse.app` makes one kind of background request: an update check about once every 24 hours, to `https://agentfuse.topkyo.dev/download/latest.json` first and to GitHub Releases if that fails. It is on by default and can be turned off in Settings. No telemetry is sent and no files are uploaded.
   - The public v0.7.0 packages use ad-hoc signatures and are not notarized by Apple. Before replacement, both updaters check HTTPS URLs and redirect destinations against allowlists and verify SHA-256. An ad-hoc signature checks integrity without authenticating the developer. Only when the installed host has a `TeamIdentifier` do both updaters reject candidates without the same team and a `Developer ID Application` signing chain.
   - On request, `afuse upgrade` checks GitHub release metadata and assets, verifies the archive against `SHA256SUMS.txt`, rejects unsafe or duplicate entries, and checks the staged Mach-O executable with `codesign --verify --strict`. The desktop updater mounts the DMG read-only, matches `CFBundleIdentifier`, enforces a monotonic `CFBundleVersion` to prevent downgrades, and checks the app with `codesign --verify --deep --strict` before the atomic swap.
4. **Process-Group Circuit Breaker Boundary (`afuse guard`)**:
   - `afuse guard` launches the target command in an isolated process group (`POSIX_SPAWN_SETPGROUP`) and terminates the group with `SIGSTOP` + `SIGKILL` upon deletion, truncation, or disk write spikes.
   - **OS Boundary**: Unprivileged macOS user-space processes cannot prevent a child process from calling `setsid()` or `setpgid()` to detach from the monitored process group. For untrusted or adversarial code execution, combine `afuse guard` with OS sandboxing, containers, or VM isolation.
5. **Zero Supply-Chain Dependencies**:
   - `afuse` compiles with `0` external crates (`Cargo.toml` `[dependencies]` is empty) and dynamically links only macOS `/usr/lib/libSystem.B.dylib`.
6. **Offline Pro License Verification**:
   - `AgentFuse Pro` verifies `AFUSE1.<payload>.<sig>` keys locally via macOS `CryptoKit` `Ed25519` public-key verification (`0600` local storage, species `scope` binding, zero activation servers).

## Reporting a Vulnerability

Please **do NOT open a public GitHub issue** for exploitable security vulnerabilities (such as symlink escape, arbitrary file overwrite outside workspace boundaries, command injection in hook snippets, or upgrade SHA-256 verification bypass).

- **Preferred Channel**: Submit a private report via **[GitHub Private Vulnerability Reporting (Security Advisories)](https://github.com/topkyo/agent-fuse/security/advisories/new)** on this repository.
- **Response SLA**: We acknowledge receipt within **48 hours** and aim to ship a verified patch and regression test within **7 days**.

---

<a id="安全策略中文说明"></a>
## 安全策略中文说明

### 受支持版本

| 版本范围 | 安全维护状态 | 说明 |
| :--- | :--- | :--- |
| `0.6.5` – `0.7.0` | 支持中 | 持续维护安全边界与 APFS 原子性补丁 |
| `< 0.6.5` | 建议升级 | 请执行 `afuse upgrade` 或通过 Homebrew / Cargo 更新至最新版 |

### 安全架构边界与威胁模型

`agent-fuse` (`afuse`) 严格遵循**纯本地运行、零后台遥测**的安全设计：

1. **外部同卷权限隔离保险库（`0700`）**：所有快照均存储于同卷外部 `~/.agent-fuse/vault.noindex/<repo>-<hash>` 目录，强制 `0700` 仅属主可读写权限（元数据与锁文件 `0600`，根目录写入 `.afuse-vault-root` 标记），并默认排除 Spotlight 全局索引。
2. **目录越界、符号链接 TOCTOU 与自吞噬拦截**：
   - 目标校验器支持任意普通文件夹与单文件（含桌面/文稿/下载内部子目录与文件），并在大小写不敏感 Unicode NFD 归一比较下强制拒绝挂载 `/`、`$HOME`、系统目录、顶级 TCC 容器根目录（`~/Desktop`、`~/Documents`、`~/Downloads` 本身）、符号链接以及保险库自身子目录。
   - 递归清理与权限修改基于 `O_NOFOLLOW` / `openat` / `fdopendir` / `unlinkat` / `fchmodat(AT_SYMLINK_NOFOLLOW)` 原语实现，并自动剥离 `SUID`/`SGID`/Sticky 特权位。
   - 单文件精准恢复（`afuse restore <snap> -- <paths>`）强制拒绝绝对路径、`..` 父目录穿越以及 `.afuse.tmp.*` 内部暂存路径。
   - 快照元数据（`meta.kv`）通过排他 `0600` 临时文件 + `fsync` + 原子 `rename` 落盘，且元数据 `id` 强制校验仅含 `[A-Za-z0-9_-]` 并必须与磁盘快照子目录名完全一致；保险库 `flock(2)` 获锁后复验 `(st_dev, st_ino)` 防止锁分裂。
3. **只有一种后台联网：检查更新**：
   - `afuse` 命令行不会自行联网。`AgentFuse.app` 约每 24 小时检查一次更新，先连 `https://agentfuse.topkyo.dev/download/latest.json`，连不上再连 GitHub Releases；默认开启，可在设置关闭。零遥测，不上传任何文件。
   - v0.7.0 公开包使用临时签名（ad-hoc），尚未通过苹果公证。替换前，两端都按白名单检查 HTTPS 地址及重定向终址，并核对 SHA-256。临时签名只验证完整性，无法确认开发者团队身份。仅当已安装程序带有 `TeamIdentifier` 时，两端才强制核验同一团队及 `Developer ID Application` 签名链，核验失败就拒绝替换。
   - 手动运行 `afuse upgrade` 时，命令行检查 GitHub 发布信息和下载地址，按 `SHA256SUMS.txt` 核验压缩包，拒绝不安全或重名的条目，并对暂存的 Mach-O 程序执行 `codesign --verify --strict`。桌面端只读挂载 DMG，核对 `CFBundleIdentifier`，要求 `CFBundleVersion` 单调递增以防降级，并在原子替换前执行 `codesign --verify --deep --strict`。
4. **进程组熔断器边界（`afuse guard`）**：
   - `afuse guard` 通过 `POSIX_SPAWN_SETPGROUP` 在独立进程组启动目标命令，并在触发批量删除、截断或磁盘写爆阈值时向进程组发送 `SIGSTOP` + `SIGKILL`。
   - **操作系统边界**：非 root 的 macOS 用户态进程无法阻止子进程主动调用 `setsid()` 或 `setpgid()` 脱离受控进程组。执行不可信或对抗性代码时，请结合系统沙盒、容器或虚拟机隔离使用。
5. **零第三方供应链攻击面**：
   - Rust 内核保持 `0` 外部依赖（`[dependencies]` 为空），二进制仅动态链接苹果系统底层库 `/usr/lib/libSystem.B.dylib`。
6. **100% 离线授权验签**：
   - `AgentFuse Pro` 使用苹果原生 `CryptoKit` `Ed25519` 公钥在本地离线校验激活码（本地授权文件权限 `0600`、绑定产品 `scope`、无远程验签服务器）。

### 私密报告安全漏洞

若发现可被利用的安全漏洞（例如符号链接逃逸、工作区外文件覆盖、Shell 钩子注入或升级包哈希校验绕过），**请勿直接提交公开 GitHub Issue**。

- **私密上报通道**：请直接通过本仓库的 **[GitHub Security Advisories 私密漏洞报告通道](https://github.com/topkyo/agent-fuse/security/advisories/new)** 提交复现步骤。
- **响应承诺**：我们将在 **48 小时内**确认收到报告，并在 **7 天内**发布修复补丁与回归测试用例。
