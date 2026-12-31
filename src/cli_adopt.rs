use agent_fuse::{json_escape, plan_adoption, run_adoption, same_series, sanitize_terminal_text, scan_for_versions, AdoptReport, AfuseError};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const USAGE: &str = "USAGE: afuse [--json] adopt scan <DIR> [--shallow]\n       afuse [--json] adopt plan <V1> <V2>... [--ordered] [--quick]\n       afuse [--json] adopt run <V1> <V2>... [--ordered] [--progress]";
const SCAN_DEPTH: usize = 4;
const PROGRESS_EVERY: Duration = Duration::from_millis(150);

fn bad(json: bool, msg: String) -> ! {
    crate::emit_error(json, &AfuseError::new(22, msg))
}

pub(crate) fn str_list(items: &[String]) -> String {
    items.iter().map(|s| format!("\"{}\"", json_escape(s))).collect::<Vec<_>>().join(",")
}

fn opt(o: &Option<String>) -> String {
    o.as_ref().map(|s| format!("\"{}\"", json_escape(s))).unwrap_or_else(|| "null".into())
}

fn report_json(r: &AdoptReport) -> String {
    let items: Vec<String> = r.items.iter().map(|i| format!(
        "{{\"path\":\"{}\",\"version_ms\":{},\"files\":{},\"logical_bytes\":{},\"reclaim_bytes\":{},\"keep_reasons\":[{}],\"snapshot_id\":{},\"reused\":{},\"failure\":{}}}",
        json_escape(&i.path.to_string_lossy()), i.version_ms, i.files, i.logical_bytes, i.reclaim_bytes,
        str_list(&i.keep_reasons), opt(&i.snapshot_id), i.reused, opt(&i.failure)
    )).collect();
    format!("\"kind\":\"{}\",\"reclaim_bytes\":{},\"occupied_bytes\":{},\"elapsed_us\":{},\"items\":[{}]", r.kind.as_str(), r.reclaim_bytes, r.occupied_bytes, r.elapsed_us, items.join(","))
}

pub(crate) fn size(b: u64) -> String {
    match b {
        0..=999_999 => format!("{:.0} KB", b as f64 / 1e3),
        1_000_000..=999_999_999 => format!("{:.1} MB", b as f64 / 1e6),
        _ => format!("{:.2} GB", b as f64 / 1e9),
    }
}

fn print_report(r: &AdoptReport, merged: bool) {
    let last = r.items.len().saturating_sub(1);
    for (n, i) in r.items.iter().enumerate() {
        let state = if n == last {
            "stays in place, in use".to_string()
        } else if i.keep_reasons.is_empty() {
            format!("{} {}", if merged { "stored and checked, frees" } else { "would free" }, size(i.reclaim_bytes))
        } else {
            format!("original must stay ({})", i.keep_reasons.join(", "))
        };
        println!("  {}. {}  {}", n + 1, sanitize_terminal_text(&i.path.to_string_lossy()), sanitize_terminal_text(&state));
    }
    println!("{} {}", if merged { "Space freed after you move the checked originals to the Trash and empty it:" } else { "Space this would free:" }, size(r.reclaim_bytes));
}

pub(crate) fn cmd_adopt(rest: &[String], json: bool) {
    let (mut ordered, mut quick, mut progress, mut shallow) = (false, false, false, false);
    let mut words: Vec<&String> = Vec::new();
    let mut literal = false;
    for a in rest {
        match a.as_str() {
            _ if literal => words.push(a),
            "--" => literal = true,
            "--ordered" => ordered = true,
            "--quick" => quick = true,
            "--progress" => progress = true,
            "--shallow" => shallow = true,
            "--help" | "-h" => {
                if json { println!("{{\"ok\":true,\"usage\":\"{}\"}}", json_escape(USAGE)) } else { println!("{}", USAGE) }
                return;
            }
            s if s.starts_with('-') => bad(json, format!("unknown adopt option '{}'", sanitize_terminal_text(s))),
            _ => words.push(a),
        }
    }
    let Some((verb, args)) = words.split_first() else { bad(json, USAGE.into()) };
    let paths: Vec<PathBuf> = args.iter().map(PathBuf::from).collect();
    let mut last = Instant::now();
    let mut tick = |done: u64, total: u64| {
        if progress && (done >= total || last.elapsed() >= PROGRESS_EVERY) {
            last = Instant::now();
            let _ = writeln!(std::io::stderr(), "progress {} {}", done, total);
        }
    };
    let merged = verb.as_str() == "run";
    let series = same_series(&paths);
    let result = match verb.as_str() {
        "scan" => return scan(&paths, shallow, json),
        "plan" => plan_adoption(&paths, None, ordered, !quick, &mut tick),
        "run" => run_adoption(&paths, None, ordered, &mut tick),
        other => bad(json, format!("unknown adopt command '{}'; {}", sanitize_terminal_text(other), USAGE)),
    };
    match result {
        Ok(r) if json => println!("{{\"ok\":true,\"series\":{},{}}}", opt(&series), report_json(&r)),
        Ok(r) => print_report(&r, merged),
        Err(e) => crate::emit_error(json, &e),
    }
}

fn scan(paths: &[PathBuf], shallow: bool, json: bool) {
    let [dir] = paths else { bad(json, "adopt scan takes exactly one folder".into()) };
    match scan_for_versions(dir, None, if shallow { 0 } else { SCAN_DEPTH }) {
        Ok(groups) if json => {
            let g: Vec<String> = groups.iter().map(|g| format!("{{\"name\":\"{}\",{}}}", json_escape(&g.name), report_json(&g.plan))).collect();
            println!("{{\"ok\":true,\"groups\":[{}]}}", g.join(","));
        }
        Ok(groups) if groups.is_empty() => println!("No piles of old versions found."),
        Ok(groups) => {
            for g in &groups {
                println!("{} - {} versions", sanitize_terminal_text(&g.name), g.plan.items.len());
                print_report(&g.plan, false);
            }
        }
        Err(e) => crate::emit_error(json, &e),
    }
}
