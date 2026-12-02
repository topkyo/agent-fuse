---
name: agent-fuse
description: >-
  Fast APFS Copy-on-Write workspace time machine and process-group
  circuit breaker (`afuse`) for macOS coding agents. Activate before executing
  multi-file refactors, destructive shell commands (`rm`, `mv`, `git clean`,
  migrations), or untrusted scripts so uncommitted/untracked files can be
  restored atomically in place (CLI median of 20 on a 2015 Intel Mac: about
  72 ms after all 142 files of a repo were deleted, about 0.2 s when a safety
  backup of the damaged state is taken first)
  or selectively per path with 100% SHA-256 Merkle parity while preserving the
  active shell's root cwd Inode.
---

# Agent-Fuse (`afuse` v0.6.4) · APFS Workspace Safety Airbag

`afuse` snapshots uncommitted edits, untracked files, plain directories (no `.git` or manifest marker required), single protected files (with sibling-file isolation), and `.git` state on macOS APFS volumes into an external same-volume vault (`~/.agent-fuse/vault.noindex`, `0700` permissions) using kernel `clonefile(2)` (`0 Bytes` at `t=0` until blocks diverge) and `renamex_np(RENAME_SWAP)` in-place rollback (preserving root cwd Inode for folders and purging identical `(fsid, ino)` copies left in `~/.Trash`). Automatic `auto:*` snapshots enforce a rolling cap via `AFUSE_MAX_AUTO_SNAPS` (default `50`) while preserving manual milestones.

## 1. Verify Availability & Safe Binding Boundary

```bash
command -v afuse && afuse --json --version
afuse doctor "$PWD" --json
afuse --workspace "$PWD" --json validate
```

Always pass `--json` for deterministic machine parsing. `afuse validate` accepts **any plain APFS directory or any single regular file** (including sub-folders and files inside `~/Desktop`, `~/Documents`, or `~/Downloads`), while rejecting `/`, `$HOME`, system roots, top-level TCC container roots (`~/Desktop`, `~/Documents`, `~/Downloads` themselves), symlinks, non-APFS mounts, and vault subdirectories.

## 2. Core Agent Workflows

### A. Pre-Mutation CoW Checkpoint (`snap --fast` or `snap --if-changed`)
Before performing broad edits, file moves, or build/migration scripts:

```bash
# High-frequency zero-hash CoW checkpoint (O(files) metadata only, skips reading bytes)
afuse --workspace "$PWD" --json snap --fast -m "auto:agent-step"

# Full SHA-256 Merkle deduplicated checkpoint (skips duplicate if tree unchanged)
afuse --workspace "$PWD" --json snap --if-changed -m "pre-refactor"
```

### B. Inspect Exact Blast Radius (`diff`)
Inspect added, modified, and deleted paths (including untracked files) against any snapshot:

```bash
afuse --workspace "$PWD" --json diff latest
```

### C. Atomic Full or Selective Rollback (`restore`)
If a refactor, script, or subagent corrupts the workspace or specific files:

```bash
# Whole-workspace atomic restore (verifies full Merkle tree_sha256 Recovery Receipt)
afuse --workspace "$PWD" --json restore latest

# Surgical single-file / relative-path restore (rejects '..' traversal and absolute paths)
afuse --workspace "$PWD" --json restore latest -- src/lib.rs Cargo.toml
```

- **Root Inode Guarantee**: `afuse` never unlinks or replaces the workspace root directory itself. Active terminals, IDE language servers, and agent processes keep a valid `cwd` file descriptor without `cd .. && cd -`.
- Automatically takes an `auto:pre-restore` safety backup unless `--no-backup` is passed.

### D. Process-Group Circuit Breaker (`guard`)
Wrap risky subshells, cleanup scripts, or autonomous subagents so runaway mass deletions or disk-write spikes freeze (`SIGSTOP`), kill (`SIGKILL -pgid`), reap all grandchild processes, and auto-rollback:

```bash
afuse --workspace "$PWD" --json guard --max-delete 15 --max-write-mb 256 --auto-rollback -- sh -c "<risky-command>"
```

- Exit code `99` indicates the circuit breaker tripped and rolled back the workspace cleanly.

### E. Relocation, Orphan Cleanup & Manual Upgrade (`locate` / `relocate` / `prune` / `upgrade`)
 Automatic `auto:*` snapshots self-cap at `AFUSE_MAX_AUTO_SNAPS` (`50` by default). You can also track moved targets, prune stale snapshots or orphan vaults, or check for verified CLI releases on manual demand:

```bash
afuse --workspace "$OLD_PATH" --json locate --ino "$INO"
afuse --json relocate --from "$OLD_PATH" --to "$NEW_PATH" --ino "$INO"
afuse --workspace "$PWD" --json prune --keep 20 --label-prefix "auto:hook:"
afuse --json prune --orphans --min-age-days 7 --dry-run
afuse --json upgrade --check
```

## 3. Transparent Opt-In Hooks (Zero Silent Dotfile Edits)

Never modify `~/.zshrc` or `.claude/settings.json` without explicit user consent. Print hook snippets to `stdout` for user inspection:

```bash
# 1. Print Zsh interactive preexec hook (zero-fork builtin matcher; covers CLI agent launches)
afuse hook zsh

# 2. Print Claude Code PreToolUse JSON hook (fail-open exit 0, empty stdout, 5s throttle, max 20 auto:hook: ring)
afuse hook claude

# 3. Dry-run scan of installed hook blocks (pass --apply to remove Zsh marker block with backup)
afuse hook uninstall
```
