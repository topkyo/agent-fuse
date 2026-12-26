use agent_fuse::{
    diff_versions_with_vault, create_snapshot, create_snapshot_fast_dedup, create_snapshot_if_changed,
    create_snapshot_rolling, diff_snapshot, diff_snapshot_fast, json_escape, list_snapshots, versions_dir,
    restore_snapshot, restore_snapshot_fast,
    restore_snapshot_paths, sanitize_terminal_text, short_hash, validate_workspace_binding,
    AfuseError, RestoreReport,
};
use std::path::{Path, PathBuf};
use std::process;

fn subcmd_usage(sub: &str) -> &'static str {
    match sub {
        "snap" => "USAGE: afuse [--workspace <DIR>] [--json] snap [-m <LABEL>] [--fast] [--rolling] [--if-changed]",
        "list" => "USAGE: afuse [--workspace <DIR>] [--json] list",
        "diff" => "USAGE: afuse [--workspace <DIR>] [--json] diff [<SNAP_ID|latest>] [--fast | --with <SNAP_ID>]",
        "restore" => "USAGE: afuse [--workspace <DIR>] [--json] restore [<SNAP_ID|latest>] [--fast] [--no-backup] [-- <REL_PATH>...]",
        "validate" => "USAGE: afuse [--json] validate [<DIR>]",
        "prune" => "USAGE: afuse [--workspace <DIR>] [--json] prune (--keep <N> [--label-prefix <P>] [--all] | --orphans [--min-age-days <D>] [--dry-run])",
        _ => "USAGE: afuse [--workspace <DIR>] [--json] <SUBCOMMAND> [OPTIONS]",
    }
}

fn scan_help_and_json(rest: &[String], sub: &str, json: &mut bool) {
    let mut want_help = false;
    for arg in rest {
        if arg == "--" {
            break;
        }
        match arg.as_str() {
            "--json" => *json = true,
            "--help" | "-h" => want_help = true,
            _ => {}
        }
    }
    if want_help {
        let usage = subcmd_usage(sub);
        if *json {
            println!("{{\"ok\":true,\"usage\":\"{}\"}}", json_escape(usage));
        } else {
            println!("{}", usage);
        }
        process::exit(0);
    }
}

fn handle_common_sub_flag(arg: &str, _sub: &str, json: &mut bool) -> bool {
    if arg == "--json" {
        *json = true;
        true
    } else {
        false
    }
}

fn print_restore_report(r: &RestoreReport, json: bool) {
    if json {
        let sb = r.safety_snapshot_id.as_ref().map(|s| format!("\"{}\"", json_escape(s))).unwrap_or_else(|| "null".to_string());
        let pb = r.post_snapshot_id.as_ref().map(|s| format!("\"{}\"", json_escape(s))).unwrap_or_else(|| "null".to_string());
        let tail = if r.selective {
            format!(",\"selective\":true,\"restored_paths\":{}", r.restored_paths)
        } else {
            String::new()
        };
        println!(
            "{{\"ok\":true,\"snapshot_id\":\"{}\",\"safety_snapshot_id\":{},\"post_snapshot_id\":{},\"root_inode_before\":{},\"root_inode_after\":{},\"restored_files\":{},\"project_files\":{},\"tree_sha256\":\"{}\",\"elapsed_us\":{},\"trash_cleanup\":\"{}\"{}}}",
            json_escape(&r.snapshot_id), sb, pb, r.root_inode_before, r.root_inode_after,
            r.restored_files, r.project_files, json_escape(&r.tree_sha256), r.elapsed_us, r.trash_cleanup.as_str(), tail
        );
    } else {
        let ino_tag = if r.root_inode_before != 0 && r.root_inode_before == r.root_inode_after {
            "PRESERVED"
        } else {
            "RECREATED"
        };
        if r.selective {
            println!(
                "RESTORED {} path(s) from {} in {:.3} ms | root_inode={} ({}) | receipt={}",
                r.restored_paths,
                sanitize_terminal_text(&r.snapshot_id),
                r.elapsed_us as f64 / 1000.0,
                r.root_inode_after,
                ino_tag,
                short_hash(&r.tree_sha256, 16)
            );
        } else {
            println!(
                "RESTORED {} in {:.3} ms | files={} | root_inode={} ({}) | receipt={}",
                sanitize_terminal_text(&r.snapshot_id),
                r.elapsed_us as f64 / 1000.0,
                r.restored_files,
                r.root_inode_after,
                ino_tag,
                short_hash(&r.tree_sha256, 16)
            );
        }
    }
}

pub(crate) fn cmd_snap(workspace: &Path, rest: &[String], mut json: bool) {
    scan_help_and_json(rest, "snap", &mut json);
    let mut label = String::from("manual");
    let mut has_label = false;
    let mut if_changed = false;
    let mut fast = false;
    let mut rolling = false;
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].as_str();
        if handle_common_sub_flag(a, "snap", &mut json) {
            i += 1;
            continue;
        }
        match a {
            "-m" | "--label" => {
                if i + 1 >= rest.len() {
                    crate::emit_error(json, &AfuseError::new(22, "-m requires a label"));
                }
                label = rest[i + 1].clone();
                has_label = true;
                i += 2;
            }
            "--if-changed" | "--dedup" => {
                if_changed = true;
                i += 1;
            }
            "--fast" => {
                fast = true;
                i += 1;
            }
            "--rolling" => {
                rolling = true;
                i += 1;
            }
            flag if flag.starts_with('-') => {
                crate::emit_error(json, &AfuseError::new(22, "unknown snap option"));
            }
            other => {
                if has_label {
                    crate::emit_error(json, &AfuseError::new(22, "snap accepts at most one label"));
                }
                label = other.to_string();
                has_label = true;
                i += 1;
            }
        }
    }
    let res = if rolling {
        create_snapshot_rolling(workspace, &label).map(|r| (r.meta, r.deduplicated, r.skipped, r.reason))
    } else if if_changed {
        create_snapshot_if_changed(workspace, &label).map(|(m, d)| (m, d, false, None))
    } else if fast {
        create_snapshot_fast_dedup(workspace, &label).map(|(m, d)| (m, d, false, None))
    } else {
        create_snapshot(workspace, &label).map(|m| (m, false, false, None))
    };
    let (m, dedup, skipped, reason) = match res {
        Ok(v) => v,
        Err(e) => crate::emit_error(json, &e),
    };
    if json {
        let extra = reason
            .filter(|_| skipped)
            .map(|r| format!(",\"skipped\":true,\"reason\":\"{}\"", json_escape(r)))
            .unwrap_or_default();
        println!(
            "{{\"ok\":true,\"id\":\"{}\",\"label\":\"{}\",\"deduplicated\":{},\"created_ms\":{},\"root_inode\":{},\"file_count\":{},\"project_files\":{},\"logical_bytes\":{},\"tree_sha256\":\"{}\",\"elapsed_us\":{},\"user_pinned\":{},\"note\":{},\"dataless_skipped\":{}{}}}",
            json_escape(&m.id), json_escape(&m.label), dedup, m.created_ms,
            m.root_inode, m.file_count, m.project_files, m.logical_bytes, json_escape(&m.tree_sha256), m.elapsed_us,
            m.user_pinned, m.note.as_ref().map(|s| format!("\"{}\"", json_escape(s))).unwrap_or_else(|| "null".into()), m.dataless_skipped, extra
        );
    } else if skipped {
        println!("SNAP {} (SKIPPED · {}) | files={} | sha256={}..", sanitize_terminal_text(&m.id), reason.unwrap_or("skipped"), m.file_count, short_hash(&m.tree_sha256, 12));
    } else if dedup {
        println!("SNAP {} (UNCHANGED · deduplicated) | files={} | sha256={}..", sanitize_terminal_text(&m.id), m.file_count, short_hash(&m.tree_sha256, 12));
    } else {
        println!("SNAP {} | {:.3} ms | files={} | sha256={}.. | label={}", sanitize_terminal_text(&m.id), m.elapsed_us as f64 / 1000.0, m.file_count, short_hash(&m.tree_sha256, 12), sanitize_terminal_text(&m.label));
    }
}

pub(crate) fn cmd_validate(workspace: &Path, rest: &[String], mut json: bool) {
    scan_help_and_json(rest, "validate", &mut json);
    let mut candidate: Option<PathBuf> = None;
    let mut end_of_opts = false;
    for a in rest {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && handle_common_sub_flag(a, "validate", &mut json) {
            continue;
        }
        if !end_of_opts && a.starts_with('-') {
            crate::emit_error(json, &AfuseError::new(22, "unknown validate option"));
        }
        if candidate.is_some() {
            crate::emit_error(json, &AfuseError::new(22, "validate accepts at most one [<DIR>]"));
        }
        candidate = Some(PathBuf::from(a));
    }
    match validate_workspace_binding(candidate.as_deref().unwrap_or(workspace)) {
        Ok(v) => {
            if json {
                println!(
                    "{{\"ok\":true,\"path\":\"{}\",\"dev\":{},\"ino\":{},\"kind\":\"{}\",\"marker\":\"{}\"}}",
                    json_escape(&v.canonical_path.to_string_lossy()), v.dev, v.ino, v.kind.as_str(), json_escape(&v.marker)
                );
            } else {
                println!(
                    "VALID {} (dev={} ino={} kind={} marker={})",
                    sanitize_terminal_text(&v.canonical_path.to_string_lossy()),
                    v.dev, v.ino, v.kind.as_str(), v.marker
                );
            }
        }
        Err(e) => crate::emit_error(json, &e),
    }
}

pub(crate) fn cmd_list(workspace: &Path, rest: &[String], mut json: bool) {
    scan_help_and_json(rest, "list", &mut json);
    for a in rest {
        if handle_common_sub_flag(a, "list", &mut json) {
            continue;
        }
        crate::emit_error(json, &AfuseError::new(22, "unknown list option or argument"));
    }
    match list_snapshots(workspace) {
        Ok(list) => {
            if json {
                let items: Vec<String> = list
                    .iter()
                    .map(|m| {
                        let fmt_opt = |o: &Option<String>| o.as_ref().map(|s| format!("\"{}\"", json_escape(s))).unwrap_or_else(|| "null".to_string());
                        format!(
                            "{{\"id\":\"{}\",\"label\":\"{}\",\"origin\":\"{}\",\"retention_pin\":{},\"restored_from_id\":{},\"based_on\":{},\"stage\":{},\"memo\":{},\"user_pinned\":{},\"note\":{},\"dataless_skipped\":{},\"created_ms\":{},\"file_count\":{},\"project_files\":{},\"logical_bytes\":{},\"tree_sha256\":\"{}\",\"elapsed_us\":{},\"summary\":{}}}",
                            json_escape(&m.id), json_escape(&m.label), m.origin.as_str(),
                            fmt_opt(&m.retention_pin), fmt_opt(&m.restored_from_id), fmt_opt(&m.based_on), fmt_opt(&m.stage), fmt_opt(&m.memo), m.user_pinned, fmt_opt(&m.note), m.dataless_skipped,
                            m.created_ms, m.file_count, m.project_files, m.logical_bytes,
                            json_escape(&m.tree_sha256), m.elapsed_us, fmt_opt(&m.summary)
                        )
                    })
                    .collect();
                let dir = versions_dir(workspace).map(|d| json_escape(&d.to_string_lossy())).unwrap_or_default();
                println!("{{\"ok\":true,\"snapshots\":[{}],\"dir\":\"{}\"}}", items.join(","), dir);
            } else if list.is_empty() {
                println!("No snapshots found for {}", sanitize_terminal_text(&workspace.to_string_lossy()));
            } else {
                for m in list {
                    println!(
                        "{}  files={:<5}  clone={:>6}us  sha256={:<12}  [{}]",
                        sanitize_terminal_text(&m.id), m.file_count, m.elapsed_us,
                        short_hash(&m.tree_sha256, 12), sanitize_terminal_text(&m.label)
                    );
                }
            }
        }
        Err(e) => crate::emit_error(json, &e),
    }
}

pub(crate) fn cmd_diff(workspace: &Path, rest: &[String], mut json: bool) {
    scan_help_and_json(rest, "diff", &mut json);
    let mut target: Option<String> = None;
    let mut fast = false;
    let mut end_of_opts = false;
    let mut with: Option<String> = None;
    let mut want_with = false;
    for a in rest {
        if want_with {
            with = Some(a.clone());
            want_with = false;
            continue;
        }
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a == "--with" {
            want_with = true;
            continue;
        }
        if !end_of_opts && handle_common_sub_flag(a, "diff", &mut json) {
            continue;
        }
        if !end_of_opts && a == "--fast" {
            fast = true;
            continue;
        }
        if !end_of_opts && a.starts_with('-') {
            crate::emit_error(json, &AfuseError::new(22, "unknown diff option"));
        }
        if target.is_some() {
            crate::emit_error(json, &AfuseError::new(22, "diff accepts at most one snapshot target"));
        }
        target = Some(a.clone());
    }
    let snap_ref = target.as_deref().unwrap_or("latest");
    if want_with {
        crate::emit_error(json, &AfuseError::new(22, "--with requires a snapshot id"));
    }
    let res = match with {
        Some(other) => diff_versions_with_vault(workspace, None, snap_ref, &other),
        None if fast => diff_snapshot_fast(workspace, snap_ref),
        None => diff_snapshot(workspace, snap_ref),
    };
    match res {
        Ok(d) => {
            if json {
                let fmt_vec = |v: &[String]| -> String {
                    v.iter().map(|x| format!("\"{}\"", json_escape(x))).collect::<Vec<_>>().join(",")
                };
                let fmt_ren = d.renamed.iter()
                    .map(|r| format!("{{\"from\":\"{}\",\"to\":\"{}\"}}", json_escape(&r.from), json_escape(&r.to)))
                    .collect::<Vec<_>>()
                    .join(",");
                println!(
                    "{{\"ok\":true,\"snapshot_id\":\"{}\",\"added\":[{}],\"modified\":[{}],\"deleted\":[{}],\"renamed\":[{}],\"snapshot_project_files\":{},\"live_project_files\":{}}}",
                    json_escape(&d.snapshot_id), fmt_vec(&d.added), fmt_vec(&d.modified), fmt_vec(&d.deleted), fmt_ren,
                    d.snapshot_project_files.unwrap_or(0), d.live_project_files.unwrap_or(0)
                );
            } else {
                println!(
                    "DIFF against {} -> +{} added, ~{} modified, -{} deleted, R{} renamed",
                    sanitize_terminal_text(&d.snapshot_id), d.added.len(), d.modified.len(), d.deleted.len(), d.renamed.len()
                );
                for p in d.added { println!("  + {}", sanitize_terminal_text(&p)); }
                for p in d.modified { println!("  ~ {}", sanitize_terminal_text(&p)); }
                for p in d.deleted { println!("  - {}", sanitize_terminal_text(&p)); }
                for r in d.renamed {
                    println!("  R {} -> {}", sanitize_terminal_text(&r.from), sanitize_terminal_text(&r.to));
                }
            }
        }
        Err(e) => crate::emit_error(json, &e),
    }
}

pub(crate) fn cmd_restore(workspace: &Path, rest: &[String], mut json: bool) {
    scan_help_and_json(rest, "restore", &mut json);
    let mut target: Option<String> = None;
    let mut safety_backup = true;
    let mut fast = false;
    let mut rel_paths: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < rest.len() {
        let a = rest[i].as_str();
        if a == "--" {
            rel_paths.extend(rest[i + 1..].iter().cloned());
            break;
        }
        if handle_common_sub_flag(a, "restore", &mut json) {
            i += 1;
            continue;
        }
        match a {
            "--no-backup" => safety_backup = false,
            "--fast" => fast = true,
            flag if flag.starts_with('-') => {
                crate::emit_error(json, &AfuseError::new(22, "unknown restore option"));
            }
            other => {
                if target.is_some() {
                    crate::emit_error(json, &AfuseError::new(22, "restore accepts one snapshot target before '--'"));
                }
                target = Some(other.to_string());
            }
        }
        i += 1;
    }
    let t = target.as_deref().unwrap_or("latest");
    let res = if !rel_paths.is_empty() {
        restore_snapshot_paths(workspace, t, safety_backup, &rel_paths)
    } else if fast {
        restore_snapshot_fast(workspace, t, safety_backup)
    } else {
        restore_snapshot(workspace, t, safety_backup)
    };
    match res {
        Ok(r) => print_restore_report(&r, json),
        Err(e) => crate::emit_error(json, &e),
    }
}

pub(crate) fn cmd_prune(workspace: &Path, rest: &[String], mut json: bool) {
    scan_help_and_json(rest, "prune", &mut json);
    for a in rest {
        if handle_common_sub_flag(a, "prune", &mut json) {
            continue;
        }
    }
    crate::cli_extra::run_prune(workspace, rest, json);
}
