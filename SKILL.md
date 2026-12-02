---
name: agent-fuse
description: >-
  Use on macOS APFS before multi-file refactors, migrations, or destructive
  shell commands (rm, mv, git clean, untrusted scripts) in a workspace with
  uncommitted work. Calls the afuse CLI to take a zero-byte copy-on-write
  snapshot, diff what changed, and restore only the damaged paths in place
  while the shell's root directory inode stays intact.
---

# Agent-Fuse (`afuse` v0.6.6) · Workspace Undo for Coding Agents

`afuse` clones the workspace (uncommitted edits, untracked files, `.git`) into a same-volume vault at `~/.agent-fuse/vault.noindex` with `clonefile(2)`, so a snapshot costs 0 bytes until files diverge. Pass `--json` on every call and parse the output.

Note on scope: installing `.claude-plugin` or this `SKILL.md` provides soft agent guidance only and does not install automatic command hooks. For active pre-command auto-snapshots, the user must explicitly configure `afuse hook claude` (or `afuse hook zsh`). Snapshots skip only build/cache directories (never regular files): existing on-disk `node_modules/`, `.venv/`, `DerivedData/`, Rust `target/` only beside `Cargo.toml`, and Swift `.build/` only beside `Package.swift`.

## Step 1 · Find `afuse` and Validate the Workspace

GUI IDEs and sandboxed subprocesses often run without `/opt/homebrew/bin` or `/usr/local/bin` on `PATH`. Probe absolute paths first:

```bash
AFUSE=""
for c in /Applications/AgentFuse.app/Contents/MacOS/afuse /opt/homebrew/bin/afuse \
         /usr/local/bin/afuse "$HOME/.local/bin/afuse" "$HOME/.cargo/bin/afuse" \
         "$(command -v afuse 2>/dev/null)"; do
  [ -n "$c" ] && [ -x "$c" ] && { AFUSE="$c"; break; }
done
[ -n "$AFUSE" ] || echo "afuse not found: tell the user; do not install it unasked"
"$AFUSE" --workspace "$PWD" --json validate
```

- `validate` rejects `/`, `$HOME`, system roots, `~/Desktop`, `~/Documents` and `~/Downloads` themselves, symlinks, and non-APFS volumes. If it fails, tell the user that the workspace is not protected before you run anything risky.
- `snap`, `diff`, and `restore` each take an exclusive `flock` on the workspace vault. AgentFuse.app calls this same binary, so its background snapshots and your calls wait for each other instead of colliding.

## Step 2 · Snapshot Before Each Risky Step

```bash
"$AFUSE" --workspace "$PWD" --json snap --fast -m "auto:agent:<step>"
```

`--fast` records file metadata without hashing contents. Labels that start with `auto:` are thinned automatically: the newest `30` stay, plus one per day for `7` days and one per week for `8` weeks (only the newest `30` when the disk has under `4 GiB` free; set `AFUSE_MAX_AUTO_SNAPS=N` for a fixed cap). Manual labels and snapshots pinned with `afuse pin <id>` are never removed by retention, and `afuse prune` skips them unless `--all` is passed.

## Step 3 · Diff First, Then Restore Only Named Paths

1. Check the blast radius, and show the user which paths you plan to restore:

   ```bash
   "$AFUSE" --workspace "$PWD" --json diff latest
   ```

   If a damaged file does not appear, a newer snapshot already holds the damage (AgentFuse.app also snapshots in the background). Run `"$AFUSE" --workspace "$PWD" --json list` and use an older snapshot id in place of `latest`.

2. Restore only the damaged relative paths. All other uncommitted changes stay as they are, and the workspace root keeps its inode:

   ```bash
   "$AFUSE" --workspace "$PWD" --json restore latest -- src/lib.rs Cargo.toml
   ```

3. **Hard guardrail:** never run `restore latest` without `-- <path>` unless the user explicitly asks to roll back the whole workspace. A whole-workspace restore overwrites every change since the snapshot, including the user's own work. Never pass `--no-backup`; the default `auto:pre-restore` backup makes a restore reversible.

## Step 4 · Wrap Untrusted Scripts in `guard`

```bash
"$AFUSE" --workspace "$PWD" --json guard --max-delete 15 --max-write-mb 256 --auto-rollback -- sh -c "<risky-cmd>"
```

`guard` runs the command in its own process group and polls every 15 ms. When deletes, bulk truncations/overwrites, or writes cross the limit, it sends `SIGSTOP`, then `SIGKILL` to the whole group. It rolls the workspace back in place only because `--auto-rollback` is set; without that flag, restore by hand as in Step 3. Exit code `99` means the breaker tripped.

## Do Not, Unless the User Asks

Do not run `afuse prune`, `afuse upgrade`, or `afuse relocate`, and do not edit `~/.zshrc` or `~/.claude/settings.json` (including pasting `afuse hook` output), unless the user explicitly asks for it.
