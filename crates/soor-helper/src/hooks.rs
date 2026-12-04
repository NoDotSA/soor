//! Application hooks run for the agent, as root, around a group's backup.
//!
//! Only the commands in the agent's configuration are run (the agent names
//! folders, never commands). A session registers the group's post hooks
//! before any pre hook runs and runs them when the agent says `end`, or
//! when the connection closes without it (the agent died). The pending
//! post hooks are also kept in a file, so that if the helper itself dies
//! the next session runs them.
//!
//! - `begin <priority> <folder>...` -> `ok`, or `no <reason>`.
//! - `pre <folder>` -> `ok`, or `failed <reason>`.
//! - `end` -> `ok`, or `failed <reasons>`.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use crate::proto;
use crate::scope::Scope;

/// One hook to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hook {
    pub command: String,
    pub timeout_ms: u64,
    pub env: Vec<(String, String)>,
}

/// Where hooks meet the system. `System` on Linux; tests use fakes.
pub trait Exec {
    /// Runs a command through the shell, stopping it after its timeout.
    fn run(&mut self, hook: &Hook) -> Result<(), String>;
    /// Keeps the pending post hooks (an empty list removes them).
    fn keep(&mut self, pending: &[Hook]);
}

/// A pending hook as one line: timeout, command, then environment pairs,
/// all hex but the timeout.
pub fn encode(h: &Hook) -> String {
    let mut w = vec![h.timeout_ms.to_string(), hex::encode(&h.command)];
    for (k, v) in &h.env {
        w.push(hex::encode(k));
        w.push(hex::encode(v));
    }
    w.join(" ")
}

pub fn decode(line: &str) -> Option<Hook> {
    let mut w = line.split(' ');
    let timeout_ms = w.next()?.parse().ok()?;
    let text = |s: &str| String::from_utf8(hex::decode(s).ok()?).ok();
    let command = text(w.next()?)?;
    let rest: Vec<&str> = w.collect();
    if !rest.len().is_multiple_of(2) {
        return None;
    }
    let env = rest
        .chunks(2)
        .map(|p| Some((text(p.first()?)?, text(p.get(1)?)?)))
        .collect::<Option<Vec<_>>>()?;
    Some(Hook {
        command,
        timeout_ms,
        env,
    })
}

fn reply(out: &mut dyn Write, line: &str) -> Result<(), String> {
    out.write_all(line.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
        .map_err(|e| format!("writing to the agent: {e}"))
}

fn env(phase: &str, folder: &Path, priority: &str) -> Vec<(String, String)> {
    vec![
        ("SOOR_HOOK".into(), phase.into()),
        ("SOOR_FOLDER".into(), folder.display().to_string()),
        ("SOOR_PRIORITY".into(), priority.into()),
    ]
}

/// Runs post hooks; the failures.
pub fn run_posts(exec: &mut dyn Exec, posts: &[Hook]) -> Vec<String> {
    let errors = posts.iter().filter_map(|h| exec.run(h).err()).collect();
    exec.keep(&[]);
    errors
}

/// One agent connection.
pub fn session(
    exec: &mut dyn Exec,
    scope: &Scope,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), String> {
    let mut begun: Option<(String, Vec<PathBuf>, Vec<Hook>)> = None;
    let r = session_inner(exec, scope, input, out, &mut begun);
    // Ended without `end`: the agent died or the connection broke.
    if let Some((_, _, posts)) = begun {
        for e in run_posts(exec, &posts) {
            eprintln!("post hook failed: {e}");
        }
    }
    r
}

fn session_inner(
    exec: &mut dyn Exec,
    scope: &Scope,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    begun: &mut Option<(String, Vec<PathBuf>, Vec<Hook>)>,
) -> Result<(), String> {
    loop {
        let Some(line) =
            proto::read_line(input).map_err(|e| format!("reading from the agent: {e}"))?
        else {
            return Ok(());
        };
        let words: Vec<&str> = line.split(' ').collect();
        match words.as_slice() {
            ["begin", priority, rest @ ..] if begun.is_none() && !rest.is_empty() => {
                if !matches!(*priority, "high" | "normal" | "low") {
                    reply(out, "no unknown priority")?;
                    continue;
                }
                let Some(paths) = proto::paths(rest) else {
                    reply(out, "err malformed path")?;
                    continue;
                };
                let mut folders = Vec::new();
                let mut posts = Vec::new();
                let mut bad = None;
                for p in &paths {
                    match scope.folder(p) {
                        Some(f) => {
                            if let Some(c) = &f.post {
                                posts.push(Hook {
                                    command: c.clone(),
                                    timeout_ms: f.timeout_ms,
                                    env: env("post", &f.path, priority),
                                });
                            }
                            folders.push(f.path.clone());
                        }
                        None => bad = Some(p.clone()),
                    }
                }
                if let Some(p) = bad {
                    reply(
                        out,
                        &format!("no {} is not a configured folder", p.display()),
                    )?;
                    continue;
                }
                // Post hooks undo pre hooks in reverse order.
                posts.reverse();
                exec.keep(&posts);
                *begun = Some(((*priority).to_owned(), folders, posts));
                reply(out, "ok")?;
            }
            ["pre", folder] => {
                let Some((priority, folders, _)) = begun.as_ref() else {
                    reply(out, "err no group begun")?;
                    continue;
                };
                let Some(p) = proto::hex_path(folder) else {
                    reply(out, "err malformed path")?;
                    continue;
                };
                let Some(f) = scope.folder(&p).filter(|f| folders.contains(&f.path)) else {
                    reply(out, "failed not a folder of this group")?;
                    continue;
                };
                let Some(c) = &f.pre else {
                    reply(out, "ok")?;
                    continue;
                };
                let h = Hook {
                    command: c.clone(),
                    timeout_ms: f.timeout_ms,
                    env: env("pre", &f.path, priority),
                };
                match exec.run(&h) {
                    Ok(()) => reply(out, "ok")?,
                    Err(e) => reply(out, &format!("failed {}", proto::one_line(&e)))?,
                }
            }
            ["end"] => {
                let posts = begun.take().map(|(_, _, p)| p).unwrap_or_default();
                let errors = run_posts(exec, &posts);
                if errors.is_empty() {
                    reply(out, "ok")?;
                } else {
                    reply(
                        out,
                        &format!("failed {}", proto::one_line(&errors.join("; "))),
                    )?;
                }
                return Ok(());
            }
            _ => reply(out, "err unknown request")?,
        }
    }
}
