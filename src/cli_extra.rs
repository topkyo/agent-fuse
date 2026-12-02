use agent_fuse::{
    export_snapshot_with_vault, json_escape, parse_prune_args, pin_snapshot_with_vault,
    prune_snapshots_opts_with_vault, sanitize_terminal_text, AfuseError,
};
use std::path::{Path, PathBuf};

const PIN_USAGE: &str = "USAGE: afuse [--workspace <DIR>] [--json] pin <SNAP_ID|latest> [--off] [-m <NOTE>]";
const EXPORT_USAGE: &str = "USAGE: afuse [--workspace <DIR>] [--json] export [<SNAP_ID|latest>] --out <DEST>";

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

pub(crate) fn cmd_export(workspace: &Path, rest: &[String], mut json: bool) {
    let (mut target, mut out): (Option<String>, Option<PathBuf>) = (None, None);
    let mut i = 0usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            "--help" | "-h" => print_usage_and_exit(EXPORT_USAGE, json),
            "--out" | "-o" => {
                let Some(v) = rest.get(i + 1).filter(|v| !v.trim().is_empty()) else { bad(json, "--out requires a destination path".into()) };
                out = Some(PathBuf::from(v));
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
