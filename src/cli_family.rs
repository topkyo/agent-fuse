use crate::cli_adopt::{size, str_list};
use agent_fuse::{
    add_copies, forget_copy, json_escape, list_copies, pull_copy, push_copies, sanitize_terminal_text, space_use, undo_push,
    AfuseError, CopyRecord, CopyState, PushResult,
};
use std::path::{Path, PathBuf};

const USAGE: &str = "USAGE: afuse [-w <MASTER>] [--json] copies add --dir <DIR> --name <NAME> [--name <NAME>]... [--from <SNAP_ID>]\n       afuse [-w <MASTER>] [--json] copies list\n       afuse [-w <MASTER>] [--json] copies preview|update [<COPY_ID>...]\n       afuse [-w <MASTER>] [--json] copies undo|pull|forget <COPY_ID>";

fn bad(json: bool, msg: String) -> ! {
    crate::emit_error(json, &AfuseError::new(22, msg))
}

fn record_json(r: &CopyRecord) -> String {
    format!(
        "\"id\":\"{}\",\"name\":\"{}\",\"path\":\"{}\",\"created_ms\":{},\"updated_ms\":{}",
        json_escape(&r.id), json_escape(&r.name), json_escape(&r.path.to_string_lossy()), r.created_ms, r.updated_ms
    )
}

fn push_json(r: &PushResult) -> String {
    let changes: Vec<String> = r.plan.changes.iter()
        .map(|(p, a)| format!("{{\"path\":\"{}\",\"action\":\"{}\"}}", json_escape(&p.to_string_lossy()), a.as_str())).collect();
    let kept: Vec<String> = r.plan.kept.iter()
        .map(|(p, why)| format!("{{\"path\":\"{}\",\"reason\":\"{}\"}}", json_escape(&p.to_string_lossy()), why)).collect();
    let error = r.error.as_ref().map(|e| format!("\"{}\"", json_escape(e))).unwrap_or_else(|| "null".into());
    format!("{{{},\"changes\":[{}],\"kept\":[{}],\"error\":{}}}", record_json(&r.record), changes.join(","), kept.join(","), error)
}

fn print_push(r: &PushResult, verb: &str) {
    let name = sanitize_terminal_text(&r.record.name);
    match &r.error {
        Some(e) => println!("{}: skipped ({})", name, sanitize_terminal_text(e)),
        None => println!("{}: {} {} file(s), left {} alone", name, verb, r.plan.changes.len(), r.plan.kept.len()),
    }
    for (p, why) in &r.plan.kept {
        println!("  kept {} ({})", sanitize_terminal_text(&p.to_string_lossy()), why);
    }
}

pub(crate) fn cmd_space(workspace: &Path, rest: &[String], json: bool) {
    if let Some(a) = rest.first() {
        bad(json, format!("unknown space option '{}'", sanitize_terminal_text(a)));
    }
    match space_use(workspace, None) {
        Ok(s) if json => println!("{{\"ok\":true,\"versions\":{},\"extra_bytes\":{},\"copy_bytes\":{}}}", s.versions, s.extra_bytes, s.copy_bytes),
        Ok(s) => println!("{} version(s) take {} extra on disk; plain copies would take {}", s.versions, size(s.extra_bytes), size(s.copy_bytes)),
        Err(e) => crate::emit_error(json, &e),
    }
}

pub(crate) fn cmd_copies(workspace: &Path, rest: &[String], json: bool) {
    let (mut names, mut words): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    let (mut dir, mut from): (Option<PathBuf>, Option<String>) = (None, None);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut value = |flag: &str| it.next().cloned().unwrap_or_else(|| bad(json, format!("{} requires a value", flag)));
        match a.as_str() {
            "--name" => names.push(value("--name")),
            "--dir" => dir = Some(PathBuf::from(value("--dir"))),
            "--from" => from = Some(value("--from")),
            "--help" | "-h" => {
                if json { println!("{{\"ok\":true,\"usage\":\"{}\"}}", json_escape(USAGE)) } else { println!("{}", USAGE) }
                return;
            }
            s if s.starts_with('-') => bad(json, format!("unknown copies option '{}'", sanitize_terminal_text(s))),
            s => words.push(s.to_string()),
        }
    }
    let Some((verb, ids)) = words.split_first() else { bad(json, USAGE.into()) };
    let one = || ids.first().filter(|_| ids.len() == 1).unwrap_or_else(|| bad(json, format!("copies {} takes one copy id", verb)));
    let done = match verb.as_str() {
        "add" => {
            let Some(dir) = dir else { bad(json, "copies add requires --dir <DIR>".into()) };
            add_copies(workspace, None, from.as_deref(), &dir, &names).map(|r| {
                if json {
                    let c: Vec<String> = r.copies.iter().map(|c| format!("{{{}}}", record_json(c))).collect();
                    println!("{{\"ok\":true,\"copies\":[{}],\"sensitive\":[{}],\"not_downloaded\":{}}}", c.join(","), str_list(&r.sensitive), r.not_downloaded);
                } else {
                    r.copies.iter().for_each(|c| println!("COPIED {} ({})", sanitize_terminal_text(&c.path.to_string_lossy()), c.id));
                    r.sensitive.iter().for_each(|s| println!("NOTE {} may hold passwords; remove it before you hand a copy to someone", sanitize_terminal_text(s)));
                }
            })
        }
        "list" => list_copies(workspace, None).map(|l| {
            let state = |s: CopyState| match s { CopyState::Ok => "ok", CopyState::Trashed => "trashed", CopyState::Missing => "missing" };
            if json {
                let c: Vec<String> = l.iter().map(|c| format!(
                    "{{{},\"state\":\"{}\",\"changed_files\":{},\"behind_files\":{},\"own_bytes\":{},\"logical_bytes\":{},\"can_undo\":{}}}",
                    record_json(&c.record), state(c.state), c.changed_files, c.behind_files, c.own_bytes, c.logical_bytes, c.can_undo
                )).collect();
                println!("{{\"ok\":true,\"copies\":[{}]}}", c.join(","));
            } else {
                for c in &l {
                    println!("{}  {}  [{}] own changes={} behind={} real size={} of {}", c.record.id, sanitize_terminal_text(&c.record.path.to_string_lossy()),
                        state(c.state), c.changed_files, c.behind_files, size(c.own_bytes), size(c.logical_bytes));
                }
            }
        }),
        "preview" | "update" => push_copies(workspace, None, ids, verb == "preview").map(|l| {
            if json {
                println!("{{\"ok\":true,\"copies\":[{}]}}", l.iter().map(push_json).collect::<Vec<_>>().join(","));
            } else {
                l.iter().for_each(|r| print_push(r, if verb == "preview" { "would update" } else { "updated" }));
            }
        }),
        "undo" => undo_push(workspace, None, one()).map(|r| if json { println!("{{\"ok\":true,\"copies\":[{}]}}", push_json(&r)) } else { print_push(&r, "put back") }),
        "pull" => pull_copy(workspace, None, one()).map(|m| if json {
            println!("{{\"ok\":true,\"id\":\"{}\",\"label\":\"{}\"}}", json_escape(&m.id), json_escape(&m.label))
        } else {
            println!("STORED {} [{}]", m.id, sanitize_terminal_text(&m.label))
        }),
        "forget" => forget_copy(workspace, None, one()).map(|r| if json {
            println!("{{\"ok\":true,{}}}", record_json(&r))
        } else {
            println!("FORGOT {} (the copy itself was not touched)", sanitize_terminal_text(&r.path.to_string_lossy()))
        }),
        other => bad(json, format!("unknown copies command '{}'; {}", sanitize_terminal_text(other), USAGE)),
    };
    if let Err(e) = done {
        crate::emit_error(json, &e);
    }
}
