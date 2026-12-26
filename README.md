# ⚡️ `agent-fuse` (`afuse`) v0.7.0

**English** | **[简体中文](./README.zh-CN.md)** · **[Website](https://agentfuse.topkyo.dev/)** · **[Contributing](./CONTRIBUTING.md)** · **[Security](./SECURITY.md)**

**Keep every version of a project in one Mac folder and switch between them with a click. Fold old version folders into one, make many copies of one master and update them together, and bring back deleted or overwritten files in place. For dirty repos run by AI agents: opt-in hooks and a process-group kill switch.**

![AgentFuse parallel versions: ten versions of one poster in one folder](./assets/app-preview-en.png)

![agent-fuse Conflict & Recovery Flow](./assets/conflict-demo.svg)

> Code is cheap to regenerate; half a day of local debug state, untracked test data, configs, or design drafts is not. Built-in agent checkpoints miss Bash subshells, `git checkout` ignores untracked files, and `Cmd+Z` dies once a file is closed or overwritten. **`afuse` snapshots any folder, dirty repo, or single file via macOS APFS `clonefile(2)` (`0 Bytes` at `t=0`), reaps runaway agent process groups on sight, and restores whole trees or individual files in place while keeping your active terminal's root `cwd` Inode.**

```text
$ afuse guard --max-delete 5 --auto-rollback -- sh -c 'rm -rf src/*'
⚡️ FUSE TRIPPED (deleted_entries >= max_delete=5)
   ├─ Process group frozen & reaped (SIGSTOP -> SIGKILL -pgid)
   ├─ Dirty workspace restored in 71.50 ms (142 files · 0 B CoW at t=0)
   └─ Root Inode PRESERVED | Merkle SHA-256 receipt VERIFIED
```

---

## Install in 10 Seconds (macOS 12+ APFS · `arm64` & `x86_64`)

```bash
# Option A (100% MIT Open-Source CLI only, no Rust toolchain): verified Universal v0.7.0 binary into ~/.local/bin
cd "$(mktemp -d)" && curl -fsSL -O https://github.com/topkyo/agent-fuse/releases/download/v0.7.0/afuse-macos-universal.tar.gz -O https://github.com/topkyo/agent-fuse/releases/download/v0.7.0/SHA256SUMS.txt
shasum -a 256 -c SHA256SUMS.txt --ignore-missing   # must print "afuse-macos-universal.tar.gz: OK"
mkdir -p ~/.local/bin && tar xzf afuse-macos-universal.tar.gz -C ~/.local/bin && ~/.local/bin/afuse --version
# Or build from source (zero external Rust crates):
cargo install --git https://github.com/topkyo/agent-fuse.git

# Agent Skill (Claude Code reads ~/.claude/skills/, other agents can use ~/.agents/skills/agent-fuse/):
# Claude Code plugin (two commands inside Claude Code; verified on 2.1.332): installs SKILL.md soft guidance only (no auto hooks):
/plugin marketplace add topkyo/agent-fuse
/plugin install agent-fuse@agent-fuse
# Or copy the file manually:
mkdir -p ~/.claude/skills/agent-fuse && curl -fsSL https://raw.githubusercontent.com/topkyo/agent-fuse/master/SKILL.md -o ~/.claude/skills/agent-fuse/SKILL.md
# Active pre-command auto-snapshot hooks (opt-in): run `afuse hook claude` for Claude Code PreToolUse, or `afuse hook zsh` for zsh sessions

# Option B (AgentFuse Pro App + embedded afuse CLI, Homebrew 7+; the last line clears quarantine until Apple notarization lands):
brew tap topkyo/tap
brew trust topkyo/tap
brew install --cask agent-fuse
xattr -dr com.apple.quarantine /Applications/AgentFuse.app

# If installing manually from the GitHub Release .dmg into /Applications, strip macOS quarantine once:
xattr -cr /Applications/AgentFuse.app
```

---

## Verified Footprint & Benchmarks

Measured on a **2015 MacBook Pro (`Intel Core i5-5257U`, 8 GB RAM, `macOS 12.7.6` APFS)**:

| Dimension | `git stash -u` | Electron / IDE Checkpoints | **`agent-fuse` (`afuse` v0.7.0)** |
| :--- | :--- | :--- | :--- |
| Untracked + dirty files + `.git` guard | Partial / touches `.git` lock | Open IDE buffers only | **Full workspace tree + `.git` 0-byte truncation guard + selective path restore (external `.noindex` vault)** |
| 142-file snap / restore after `rm -rf` / restore with safety backup | `50–800 ms` | `200–2,000 ms` | **`13.4 ms` / `71.5 ms` / `203 ms` (P95 `18.5` / `86.6` / `220 ms`)** |
| 1,000 files, same three steps | N/A | N/A | **`87.5 ms` / `442 ms` / `1.14 s`** |
| 10,000 files, same three steps | N/A | N/A | **`384 ms` / `2.84 s` / `5.64 s`** |
| Disk allocation at snapshot time (`t=0`) | Object copy | Duplicate copies | **`0 Bytes` CoW (`clonefile(2)`) + 8-week tiered auto-retention (newest `30` + daily + weekly)** |
| Preserves active shell `cwd` root Inode | Yes | Yes | **Yes (`renamex_np` atomic entry swap)** |
| Kills runaway subshell & grandchild trees | No | No | **`SIGSTOP` -> `SIGKILL -pgid` full process-group reap + auto-rollback** |
| Binary / DMG size & peak RAM | N/A | `500 MB+` Electron | **`< 1.3 MiB` per-arch stripped CLI (`2.00 MiB` 1k-file RSS · `1.38 MiB` 64 MiB-file RSS) · `< 5 MiB` Universal DMG** |

CLI timer (`--json` `elapsed_us`), median of 20 runs after 1 warm-up, measured 2026-12-02 with `afuse 0.6.4` on the machine above while other work was running (load average about 3.5). Snapshot history grows during the run. "Restore after `rm -rf`" restores a tree whose files were all deleted; "with safety backup" restores a partly damaged tree (5% deleted, 1 file overwritten), which first saves the current state as an `auto:pre-restore` snapshot. End-to-end wall clock, including process start and exit, is about 2× these numbers.

**Prevention, not recovery.** `afuse` restores only what it snapshotted after protection started. It cannot recover files deleted before the first snapshot and is not a disk-scanning recovery tool.

---

## 30-Second CLI Quickstart (100% MIT Open Source)

```bash
# 1. Take an APFS CoW snapshot (--fast skips SHA-256 read pass; --if-changed deduplicates)
afuse snap --fast -m "before-refactor"

# 2. Inspect exact +added / ~modified / -deleted / renamed files against any snapshot
afuse diff latest

# Mark a version you want to find again, and compare two saved versions
afuse mark latest --stage sent --memo "Client likes this one"
afuse diff <SNAP_ID> --with <OTHER_ID>

# 3. Restore whole dirty workspace OR selective single files/paths in-place (keeps root cwd Inode)
afuse restore --fast latest
afuse restore latest -- src/auth.rs Cargo.toml

# 4. Wrap any autonomous agent with deletion, bulk shrink/overwrite, disk-spike, and .git 0-byte truncation protection
afuse guard --max-delete 15 --max-write-mb 256 --auto-rollback -- claude "rewrite auth module"

# 5. Fold old versions into one: find them, see what you would free, then merge (originals are never deleted)
afuse adopt scan ~/Documents
afuse adopt plan Poster_v1 Poster_v2 Poster_v3
afuse adopt run  Poster_v1 Poster_v2 Poster_v3

# 6. Make many copies of one master (almost no space at first) and update them together; edited files are left alone
afuse -w ./Master copies add --dir . --name Client1 --name Client2
afuse -w ./Master copies preview && afuse -w ./Master copies update

# 7. Purge same-inode ~/.Trash duplicates after recovery (auto-retires ENOENT/ESTALE emptied entries without FDA)
afuse purge-trash --json

# 8. Print opt-in shell / Claude Code PreToolUse hooks (auto-discovers afuse in PATH, ~/.local/bin, or /Applications/AgentFuse.app)
afuse hook zsh                # Matches claude|cursor-agent|codex|aider|gemini|opencode|goose
afuse hook claude
afuse hook uninstall          # Read-only dry-run scan (--apply removes Zsh block with .afuse-bak-<ts> backup)

# 9. Diagnostics & opt-in SHA-256 verified self-upgrade (the CLI contacts GitHub only when you run upgrade)
afuse doctor [--json] [<DIR>] # Privacy-safe APFS, clonefile(2), and vault diagnostics (zero paths/usernames)
afuse upgrade --check         # Query GitHub Releases ONLY when explicitly invoked; pass without --check to update
```

Automatic `auto:*` checkpoints use tiered retention: the newest `30`, plus one per day for the last `7` days and one per week for the last `8` weeks (only the newest `30` when the vault disk has under `4 GiB` free). High-frequency `auto:hook:*` snapshots keep the newest `20` plus those daily/weekly anchors, and `auto:pre-restore` safety backups roll at `10`. Set `AFUSE_MAX_AUTO_SNAPS=N` for a fixed cap (`0` disables primary auto-GC). Manual milestones and snapshots pinned with `afuse pin <id> [-m <note>]` are never auto-removed, and `afuse prune` skips them unless you add `--all`; `afuse delete <id>` removes a single snapshot on demand. `afuse export <id> [--file <rel_path>] --out <dest>` clones a full snapshot or an individual file path into an independent copy on the same APFS volume, and iCloud files that are not downloaded to this Mac are skipped and counted instead of being forced to download. Snapshots skip only build/cache directories (never regular files with those names): existing on-disk `node_modules/`, `.venv/`, `DerivedData/`, Rust `target/` only when a sibling `Cargo.toml` exists, and Swift `.build/` only when a sibling `Package.swift` exists (so non-Rust `target/` folders such as `src/target/router.py` are snapshotted and restored). All commands support `--json` for deterministic multi-agent orchestration, and [`SKILL.md`](./SKILL.md) (including `.claude-plugin`) provides soft agent guidance while `afuse hook claude` enables active pre-command auto-snapshots.

---

<a id="agentfuse-pro"></a>
## **AgentFuse Pro** Native Menu Bar & Control Window App (`$19` One-Time)

Prefer a zero-friction native macOS desktop shield (pure AppKit + QuartzCore + CoreGraphics Swift, `< 400` LOC per module, `< 2.5 MiB` stripped GUI shell, `< 5 MiB` Universal DMG, `< 90 ms` cold start, `< 0.3%` CPU (`5.36 ms` / 2s) across a 2-repo idle window)?

- **A first page that tells you what to do**: fold old versions into one, keep an eye on one folder, or make copies for different people. A built-in sample folder lets you practice first. The main window opens at `880×600` (minimum `760×520`), resizes freely, remembers its size, and switches `English / 简体中文` live.
- **Parallel versions**: Every version you save with `⌘S` keeps its cover, name, progress mark (Trying Out / Sent / Final) and note. Fly through the covers, press **Switch to This Version**, and the same folder in the same place changes. See them all on the Wall, drag to compare two versions, and follow which version grew from which on the branch map. No limit on versions, also in the Free Edition.
- **Tidy old versions**: Drop in `Final_v1`, `Final_v2` and friends and see how much you would free before deciding. Originals move to the Trash only after every version is stored and checked file by file (the space comes back when you empty the Trash), and you can undo. A folder with files still in iCloud, or with contents that would not be stored, stays put and the app tells you why.
- **One master, many copies**: Make several copies in one go and see which ones are behind. Change the master and update them together; files a copy changed itself are left alone, and any single copy can be undone. Copies live on the same disk as the master.
- **Look back, switch, recover**: Pick an earlier version on the left and see its picture and changed files on the right (`Space` enlarges). Switch the whole folder or take a single file. How things look now is saved first, so **Undo** brings it back. Press `⌘S` to save a version, or use the Finder **Services** menu. Up to `200` folders or files are watched at once, renames and moves are followed, and the app can keep watching in the background after login (on by default).
- **In-App Updates & Perpetual `$19` License**: Free Edition watches `1` folder or file forever, tidies `1` pile of old versions, and makes `2` copies per master; Pro (`$19` USD one-time via Creem.io, supporting Cards, Apple Pay, Google Pay, and Company Tax Invoice) unlocks up to `200` independent targets, any number of piles and any number of copies across `3` Macs offline (`100%` local, key emailed by `license@topkyo.dev` within 1 minute, the app checks for updates once every 24 hours and offers **Update & Restart** on its home and welcome pages when a new `.dmg` is ready, checking with SHA-256 and the code signature that the file is intact before it installs; turn the check off in Settings; 14-day refund). Visit [agentfuse.topkyo.dev](https://agentfuse.topkyo.dev/) or [Download Universal DMG](https://github.com/topkyo/agent-fuse/releases/latest). For private order, key, or refund support, email `support@topkyo.dev`.

---

## Security, Dual-Track Signing & Disclaimer

- **Local-Only Architecture & Zero Telemetry**: Snapshots live exclusively in an external same-volume APFS vault (`~/.agent-fuse/vault.noindex/<name>-<hash>`, `chmod 0700`, Spotlight `.noindex`, protected against workspace self-ingestion, `/`, `$HOME`, top-level `~/Desktop|~/Documents|~/Downloads` containers, Apple Photos libraries `.photoslibrary`, and symlinks; sub-folders and single files inside Desktop/Documents/Downloads are supported). Zero telemetry, zero file uploads. The `afuse` CLI makes no network calls on its own; `afuse upgrade` connects to GitHub Releases strictly on manual request. The desktop app checks for updates once every 24 hours (can be turned off in Settings), and license verification stays 100% offline. Both update paths verify SHA-256 digests before atomic replacement. See [`SECURITY.md`](./SECURITY.md).
- **macOS Gatekeeper & Release Pipeline**: Prior to Apple Developer ID notarization cutover, install with `brew tap topkyo/tap && brew trust topkyo/tap && brew install --cask agent-fuse && xattr -dr com.apple.quarantine /Applications/AgentFuse.app` (Homebrew 7 removed `--no-quarantine` and requires trusting third-party taps). If you manually download and drag the GitHub Release `.dmg` into `/Applications`, run `xattr -cr /Applications/AgentFuse.app` once before first launch.
- **Disclaimer**: `agent-fuse` is a local APFS workspace recovery assist tool provided "AS IS" without warranty. Always maintain off-device Git remotes for critical codebases.

## Contributing & License

- Contributions welcome! Read [`CONTRIBUTING.md`](./CONTRIBUTING.md) for zero-crate architecture rules and test gates.
- `afuse` CLI core (`src/`), hooks, [`SKILL.md`](./SKILL.md) & [`llms.txt`](./llms.txt): **MIT License** ([LICENSE](./LICENSE))
- `AgentFuse.app` Menu Bar & Control Window Pro GUI: **Proprietary Commercial EULA**

---

## Frequently Asked Questions

1. **Claude Code `/rewind` or `git checkout` did not recover files deleted by `rm -rf`. Can `afuse` restore them?**
   Yes, provided a snapshot was taken beforehand (manually, via `afuse hook claude`, or via the desktop `FSEvents` watcher). It works on plain folders with zero `.git` as well as single protected files. Unlike Claude Code `/rewind`, which ignores shell `Bash` mutations, `afuse` clones targets via APFS `clonefile(2)` (`0 Bytes` at `t=0`), restores a 142-file `rm -rf` in about `72 ms` (CLI median), purges identical `(fsid, ino)` copies left in `~/.Trash` upon rebuild, or restores individual paths via `afuse restore latest -- <path>`.
2. **How does `afuse` compare to `Provenrail` or `git stash -u`?**
   `git stash -u` locks `.git/index` and requires a Git repo. `Provenrail` (MIT `$0` local core; optional `$9/mo` phone remote) copies unignored files (`<= 50 MiB`) into a separate shadow Git store inside Git repositories only. `afuse` uses kernel APFS `clonefile(2)` (`0 Bytes` at `t=0`) on any Git repo, plain non-Git directory, `.git` history itself, or single file with zero Git object hashing, preserves the workspace root inode via `renamex_np`, runs an out-of-band `-pgid` circuit breaker (`SIGSTOP` -> `SIGKILL` including background grandchildren), and pairs the `$0` MIT CLI with a `< 5 MiB` native AppKit `FSEvents` desktop app (`1` target free forever; `$19` one-time Pro).
3. **Why does `restore` preserve my terminal `cwd` without `cd .. && cd -`?**
   `afuse restore` stages cloned entries beside the workspace and swaps top-level entries using Darwin's `renamex_np(..., RENAME_SWAP)`, keeping the workspace root directory inode intact for active shells and LSP servers.
4. **Why do manual `.dmg` drags trigger a macOS Gatekeeper warning?**
   Early v0.6.x releases prior to Apple Developer ID notarization use ad-hoc signatures. Install with `brew tap topkyo/tap && brew trust topkyo/tap && brew install --cask agent-fuse && xattr -dr com.apple.quarantine /Applications/AgentFuse.app`, or run `xattr -cr /Applications/AgentFuse.app` once after manual copy.
5. **Does `afuse` phone home for update checks or fill up my disk with automatic snapshots?**
   The `afuse` CLI never checks for updates on its own (`afuse upgrade --check` runs strictly on manual demand). The desktop app checks for a new version once every 24 hours (agentfuse.topkyo.dev first, GitHub Releases if that fails); turn it off in Settings. Neither sends telemetry or uploads files. Automatic `auto:*` snapshots thin out by tiered retention (newest `30` + daily for `7` days + weekly for `8` weeks), `auto:pre-restore` backups roll at `10`, and manual or pinned snapshots stay until you run `afuse prune --all`.
6. **What is the difference between the Free Edition and `$19` AgentFuse Pro?**
   The `afuse` CLI is MIT `$0`. The desktop Free Edition watches `1` folder or single file forever, tidies `1` pile of old versions, and makes `2` copies per master, with zero countdown timers and full earlier-version browsing + per-file restore access. AgentFuse Pro (`$19` USD one-time via Creem.io, supporting Cards, Apple Pay, Google Pay, and Company Tax Invoice) unlocks up to `200` independent targets concurrently across up to `3` Macs, tidying and copies without limits, with an offline `Ed25519` license key auto-emailed by `license@topkyo.dev` within 1 minute (check Spam/Junk if delayed). For private order, key, or 14-day refund support, email `support@topkyo.dev`. Visit [agentfuse.topkyo.dev](https://agentfuse.topkyo.dev/), download on [GitHub Releases](https://github.com/topkyo/agent-fuse/releases/latest), or read [`llms.txt`](./llms.txt).
