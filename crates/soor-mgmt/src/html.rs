//! Minimal server-rendered views (no scripts): clusters, one cluster.

use serde_json::Value;

fn esc(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            '&' => "&amp;".to_owned(),
            '"' => "&quot;".to_owned(),
            '\'' => "&#39;".to_owned(),
            c => c.to_string(),
        })
        .collect()
}

/// `%xx` and `+` decoding for a form field.
pub fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b.get(i) {
            Some(b'+') => out.push(b' '),
            Some(b'%') => {
                let v = b
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(v) = v {
                    out.push(v);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            Some(c) => out.push(*c),
            None => {}
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>{}</title>\
<style>body{{font:14px system-ui,sans-serif;margin:16px;max-width:1100px}}table{{border-collapse:collapse;width:100%;margin:8px 0 20px}}\
td,th{{border-bottom:1px solid #ddd;padding:4px 6px;text-align:left}}code{{font-size:12px}}.bad{{color:#b00}}</style></head>\
<body><h1>{}</h1>{body}</body></html>",
        esc(title),
        esc(title)
    )
}

pub fn login(problem: &str) -> String {
    let p = if problem.is_empty() {
        String::new()
    } else {
        format!("<p class=\"bad\">{}</p>", esc(problem))
    };
    page(
        "SOOR management",
        &format!(
            "{p}<form method=\"post\" action=\"/login\"><label>API token <input name=\"token\" type=\"password\" size=\"70\"></label> <button>Sign in</button></form>"
        ),
    )
}

pub fn error(msg: &str) -> String {
    page(
        "SOOR management",
        &format!("<p class=\"bad\">{}</p>", esc(msg)),
    )
}

fn s(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(x)) => x.clone(),
        Some(x) => x.to_string(),
        None => String::new(),
    }
}

fn short(id: &str) -> String {
    id.get(..12).unwrap_or(id).to_owned()
}

pub fn clusters(v: &Value) -> String {
    let rows: String = v
        .as_array()
        .map(|a| {
            a.iter()
                .map(|c| {
                    let name = s(c, "name");
                    format!(
                        "<tr><td><a href=\"/clusters/{0}\">{0}</a></td><td>{1}</td></tr>",
                        esc(&name),
                        if c.get("reachable").and_then(Value::as_bool) == Some(true) {
                            "reachable"
                        } else {
                            "<span class=\"bad\">no DR reachable</span>"
                        }
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    page(
        "SOOR clusters",
        &format!("<table><tr><th>Cluster</th><th>State</th></tr>{rows}</table>"),
    )
}

fn table(v: &Value, key: &str, cols: &[(&str, &str)]) -> String {
    let head: String = cols
        .iter()
        .map(|(_, h)| format!("<th>{}</th>", esc(h)))
        .collect();
    let rows: String = v
        .get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|r| {
                    let cells: String = cols
                        .iter()
                        .map(|(k, _)| {
                            let x = s(r, k);
                            let x = if x.len() == 64 { short(&x) } else { x };
                            format!("<td>{}</td>", esc(&x))
                        })
                        .collect();
                    format!("<tr>{cells}</tr>")
                })
                .collect()
        })
        .unwrap_or_default();
    format!("<table><tr>{head}</tr>{rows}</table>")
}

pub fn cluster(v: &Value) -> String {
    let l = v.get("licence").cloned().unwrap_or_default();
    let mut b = format!(
        "<p>Cluster <code>{}</code>, software {}, key {}, pushed update {}</p><p>Licence: {} — {} agents in use, {} allowed</p>",
        esc(&s(v, "cluster_id")),
        esc(&s(v, "software")),
        esc(&s(v, "key_id")),
        esc(&if s(v, "update_version").is_empty() {
            "none".into()
        } else {
            s(v, "update_version")
        }),
        esc(&s(&l, "standing")),
        esc(&s(&l, "agents_in_use")),
        esc(&s(&l, "agent_limit")),
    );
    b.push_str("<h2>DRs</h2>");
    b.push_str(&table(
        v,
        "drs",
        &[
            ("node", "Node"),
            ("address", "Address"),
            ("removed", "Removed"),
            ("immutable", "Immutable"),
            ("log_seq", "Log"),
        ],
    ));
    b.push_str("<h2>Agents</h2>");
    b.push_str(&table(
        v,
        "agents",
        &[
            ("node", "Node"),
            ("hostname", "Host"),
            ("revoked", "Revoked"),
            ("retired", "Retired"),
        ],
    ));
    b.push_str("<h2>Versions</h2>");
    b.push_str(&table(
        v,
        "versions",
        &[
            ("node", "Node"),
            ("software", "Release"),
            ("agent", "Agent"),
        ],
    ));
    b.push_str("<h2>Restore tests</h2>");
    b.push_str(&table(
        v,
        "verified",
        &[
            ("agent", "Agent"),
            ("level", "Level"),
            ("ok", "OK"),
            ("problem", "Problem"),
        ],
    ));
    b.push_str("<h2>Snapshots</h2>");
    b.push_str(&table(
        v,
        "snapshots",
        &[
            ("snapshot_id", "Snapshot"),
            ("agent", "Agent"),
            ("priority", "Priority"),
            ("committed_ms", "Committed"),
            ("partial", "Partial"),
        ],
    ));
    page(&format!("Cluster {}", s(v, "cluster")), &b)
}
