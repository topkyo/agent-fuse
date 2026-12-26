use agent_fuse::{
    delete_snapshot_with_vault, export_file_with_vault, export_snapshot_with_vault, json_escape,
    mark_snapshot_with_vault, parse_prune_args, pin_snapshot_with_vault, prune_snapshots_opts_with_vault,
    sanitize_terminal_text, AfuseError,
};
use std::path::{Path, PathBuf};

const PIN_USAGE: &str = "USAGE: afuse [--workspace <DIR>] [--json] pin <SNAP_ID|latest> [--off] [-m <NOTE>]";
const MARK_USAGE: &str = "USAGE: afuse [--workspace <DIR>] [--json] mark <SNAP_ID|latest> [--stage draft|sent|final|none] [--memo <TEXT>]";
const EXPORT_USAGE: &str = "USAGE: afuse [--workspace <DIR>] [--json] export [<SNAP_ID|latest>] [--file <REL_PATH>] [--readonly] --out <DEST>";
const DELETE_USAGE: &str = "USAGE: afuse [--workspace <DIR>] [--json] delete <SNAP_ID> [--force]";

fn print_usage_and_exit(usage: &str, json: bool) -> ! {
    if json {
        println!("{{\"ok\":true,\"usage\":\"{}\"}}", json_escape(usage));
    } else {
        println!("{}", usage);
    }
    std::process::exit(0);
}

fn bad(json: bool, msg: String) -> ! {
    crate::emit_error(json, &AfuseError::new(22, msg))
}

fn opt_json(o: &Option<String>) -> String {
    o.as_ref().map(|s| format!("\"{}\"", json_escape(s))).unwrap_or_else(|| "null".to_string())
}

pub(crate) fn cmd_pin(workspace: &Path, rest: &[String], mut json: bool) {
    let (mut target, mut pinned, mut note): (Option<String>, bool, Option<String>) = (None, true, None);
    let mut i = 0usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            "--help" | "-h" => print_usage_and_exit(PIN_USAGE, json),
            "--off" => pinned = false,
            "-m" | "--note" => {
                let Some(v) = rest.get(i + 1) else { bad(json, "-m requires a note (use -m \"\" to clear)".into()) };
                note = Some(v.clone());
                i += 1;
            }
            s if s.starts_with('-') => bad(json, format!("unknown pin option '{}'", sanitize_terminal_text(s))),
            s if target.is_none() => target = Some(s.to_string()),
            _ => bad(json, "pin accepts exactly one snapshot id".into()),
        }
        i += 1;
    }
    let Some(target) = target else { bad(json, format!("pin requires <SNAP_ID|latest>; {}", PIN_USAGE)) };
    match pin_snapshot_with_vault(workspace, None, &target, pinned, note) {
        Ok(m) if json => println!(
            "{{\"ok\":true,\"id\":\"{}\",\"label\":\"{}\",\"user_pinned\":{},\"note\":{}}}",
            json_escape(&m.id), json_escape(&m.label), m.user_pinned, opt_json(&m.note)
        ),
        Ok(m) => println!(
            "{} {} [{}]{}",
            if m.user_pinned { "PINNED" } else { "UNPINNED" },
            sanitize_terminal_text(&m.id),
            sanitize_terminal_text(&m.label),
            m.note.as_deref().map(|n| format!(" note={}", sanitize_terminal_text(n))).unwrap_or_default()
        ),
        Err(e) => crate::emit_error(json, &e),
    }
}

pub(crate) fn cmd_mark(workspace: &Path, rest: &[String], mut json: bool) {
    let (mut target, mut stage, mut memo): (Option<String>, Option<String>, Option<String>) = (None, None, None);
    let mut i = 0usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            "--help" | "-h" => print_usage_and_exit(MARK_USAGE, json),
            flag @ ("--stage" | "--memo") => {
                let Some(v) = rest.get(i + 1) else { bad(json, format!("{} requires a value", flag)) };
                *(if flag == "--stage" { &mut stage } else { &mut memo }) = Some(v.clone());
                i += 1;
            }
            s if s.starts_with('-') => bad(json, format!("unknown mark option '{}'", sanitize_terminal_text(s))),
            s if target.is_none() => target = Some(s.to_string()),
            _ => bad(json, "mark accepts exactly one snapshot id".into()),
        }
        i += 1;
    }
    let Some(target) = target.filter(|_| stage.is_some() || memo.is_some()) else { bad(json, MARK_USAGE.into()) };
    match mark_snapshot_with_vault(workspace, None, &target, stage.as_deref(), memo.as_deref()) {
        Ok(m) if json => println!(
            "{{\"ok\":true,\"id\":\"{}\",\"stage\":{},\"memo\":{}}}",
            json_escape(&m.id), opt_json(&m.stage), opt_json(&m.memo)
        ),
        Ok(m) => println!(
            "MARKED {} [{}] stage={} memo={}",
            sanitize_terminal_text(&m.id), sanitize_terminal_text(&m.label),
            m.stage.as_deref().unwrap_or("none"), sanitize_terminal_text(m.memo.as_deref().unwrap_or(""))
        ),
        Err(e) => crate::emit_error(json, &e),
    }
}

pub(crate) fn cmd_export(workspace: &Path, rest: &[String], mut json: bool) {
    let (mut target, mut out, mut file, mut readonly): (Option<String>, Option<PathBuf>, Option<String>, bool) = (None, None, None, false);
    let mut i = 0usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            "--help" | "-h" => print_usage_and_exit(EXPORT_USAGE, json),
            "--readonly" => readonly = true,
            "--out" | "-o" => {
                let Some(v) = rest.get(i + 1).filter(|v| !v.trim().is_empty()) else { bad(json, "--out requires a destination path".into()) };
                out = Some(PathBuf::from(v));
                i += 1;
            }
            "--file" => {
                let Some(v) = rest.get(i + 1) else { bad(json, "--file requires a relative file path".into()) };
                file = Some(v.clone());
                i += 1;
            }
            s if s.starts_with('-') => bad(json, format!("unknown export option '{}'", sanitize_terminal_text(s))),
            s if target.is_none() => target = Some(s.to_string()),
            _ => bad(json, "export accepts at most one snapshot id".into()),
        }
        i += 1;
    }
    let Some(out) = out else { bad(json, format!("export requires --out <DEST>; {}", EXPORT_USAGE)) };
    let target = target.unwrap_or_else(|| "latest".to_string());
    if let Some(rel) = file {
        return export_one_file(workspace, &target, &rel, &out, readonly, json);
    }
    if readonly {
        bad(json, "--readonly is only supported together with --file".into());
    }
    match export_snapshot_with_vault(workspace, None, &target, &out) {
        Ok(r) if json => println!(
            "{{\"ok\":true,\"id\":\"{}\",\"label\":\"{}\",\"out\":\"{}\",\"file_count\":{},\"elapsed_us\":{}}}",
            json_escape(&r.snapshot_id), json_escape(&r.label),
            json_escape(&r.out_path.to_string_lossy()), r.file_count, r.elapsed_us
        ),
        Ok(r) => println!(
            "EXPORTED {} -> {} | files={} | {:.3} ms",
            sanitize_terminal_text(&r.snapshot_id),
            sanitize_terminal_text(&r.out_path.to_string_lossy()),
            r.file_count,
            r.elapsed_us as f64 / 1000.0
        ),
        Err(e) => crate::emit_error(json, &e),
    }
}

fn export_one_file(workspace: &Path, target: &str, rel: &str, out: &Path, readonly: bool, json: bool) {
    match export_file_with_vault(workspace, None, target, rel, out, readonly) {
        Ok(r) if json => println!(
            "{{\"ok\":true,\"snapshot_id\":\"{}\",\"label\":\"{}\",\"out_path\":\"{}\",\"file_count\":1,\"readonly\":{},\"method\":\"{}\",\"bytes\":{},\"elapsed_us\":{}}}",
            json_escape(&r.snapshot_id), json_escape(&r.label), json_escape(&r.out_path.to_string_lossy()),
            r.readonly, if r.cloned { "clone" } else { "copy" }, r.bytes, r.elapsed_us
        ),
        Ok(r) => println!(
            "EXPORTED FILE {} -> {} | {} | {}{:.3} ms",
            sanitize_terminal_text(&r.snapshot_id),
            sanitize_terminal_text(&r.out_path.to_string_lossy()),
            if r.cloned { "clone" } else { "copy" },
            if r.readonly { "readonly | " } else { "" },
            r.elapsed_us as f64 / 1000.0
        ),
        Err(e) => crate::emit_error(json, &e),
    }
}

pub(crate) fn cmd_delete(workspace: &Path, rest: &[String], mut json: bool) {
    let (mut target, mut force): (Option<String>, bool) = (None, false);
    for arg in rest {
        match arg.as_str() {
            "--json" => json = true,
            "--help" | "-h" => print_usage_and_exit(DELETE_USAGE, json),
            "--force" => force = true,
            s if s.starts_with('-') => bad(json, format!("unknown delete option '{}'", sanitize_terminal_text(s))),
            s if target.is_none() => target = Some(s.to_string()),
            _ => bad(json, "delete accepts exactly one snapshot id".into()),
        }
    }
    let Some(target) = target else { bad(json, format!("delete requires <SNAP_ID>; {}", DELETE_USAGE)) };
    match delete_snapshot_with_vault(workspace, None, &target, force) {
        Ok(m) if json => println!(
            "{{\"ok\":true,\"deleted_id\":\"{}\",\"label\":\"{}\"}}",
            json_escape(&m.id), json_escape(&m.label)
        ),
        Ok(m) => println!("DELETED {} [{}]", sanitize_terminal_text(&m.id), sanitize_terminal_text(&m.label)),
        Err(e) => crate::emit_error(json, &e),
    }
}

pub(crate) fn run_prune(workspace: &Path, rest: &[String], json: bool) {
    let args = parse_prune_args(rest).unwrap_or_else(|e| crate::emit_error(json, &e));
    let json = json || args.json;
    match prune_snapshots_opts_with_vault(workspace, None, args.keep, args.label_prefix.as_deref(), args.all) {
        Ok((removed, skipped)) if json => println!(
            "{{\"ok\":true,\"removed\":{},\"skipped_protected\":{},\"kept\":{},\"label_prefix\":{},\"all\":{}}}",
            removed, skipped, args.keep, opt_json(&args.label_prefix), args.all
        ),
        Ok((removed, skipped)) => {
            println!("Pruned {} snapshot(s) (kept={})", removed, args.keep);
            if skipped > 0 {
                println!("SKIPPED {} manual or pinned snapshot(s); add --all to delete them too", skipped);
            }
        }
        Err(e) => crate::emit_error(json, &e),
    }
}
