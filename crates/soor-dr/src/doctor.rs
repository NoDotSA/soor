//! `soor-dr doctor`: checks a DR host and the running DR (through its local
//! admin service) and prints a fix for each problem.

use std::net::SocketAddr;
use std::path::Path;

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warn,
    Fail,
}

#[derive(Clone, Debug, Serialize)]
pub struct Check {
    pub name: String,
    pub status: Status,
    pub detail: String,
    pub fix: String,
}

fn check(name: &str, status: Status, detail: impl Into<String>, fix: impl Into<String>) -> Check {
    Check {
        name: name.to_owned(),
        status,
        detail: detail.into(),
        fix: fix.into(),
    }
}

/// Runs the checks for the DR whose data directory is `data`.
pub async fn run(data: &Path, admin: SocketAddr) -> Vec<Check> {
    let mut out = Vec::new();
    if !crate::NodeKey::path(data).exists() {
        out.push(check(
            "data directory",
            Status::Fail,
            format!("{} is not initialized", data.display()),
            "run `soor-dr init --data DIR`",
        ));
        return out;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = std::fs::metadata(data)
            && m.permissions().mode() & 0o077 != 0
        {
            out.push(check(
                "data directory",
                Status::Warn,
                "readable by other users",
                format!("chmod 700 {}", data.display()),
            ));
        }
    }
    match crate::disks::load(data) {
        Ok(disks) => {
            let dirs: Vec<std::path::PathBuf> = if disks.is_empty() {
                vec![data.to_path_buf()]
            } else {
                disks.into_iter().map(|d| d.path).collect()
            };
            for d in dirs {
                let name = format!("disk {}", d.display());
                out.push(match fs4::available_space(&d) {
                    Err(e) => check(
                        &name,
                        Status::Fail,
                        e.to_string(),
                        "check that the disk is mounted",
                    ),
                    Ok(n) if n < 1 << 30 => check(
                        &name,
                        Status::Warn,
                        format!("{} MiB free", n >> 20),
                        "add a disk (`soor-dr disk add`) or free space",
                    ),
                    Ok(n) => check(&name, Status::Ok, format!("{} GiB free", n >> 30), ""),
                });
            }
        }
        Err(e) => out.push(check(
            "disks",
            Status::Fail,
            e.to_string(),
            "fix the disk list",
        )),
    }
    let status = match crate::admin::AdminConn::connect(data, admin).await {
        Ok(mut c) => c.status().await,
        Err(e) => Err(e),
    };
    let s = match status {
        Ok(s) => s,
        Err(e) => {
            out.push(check(
                "DR service",
                Status::Fail,
                e.to_string(),
                "start it (`systemctl start soor-dr`) and check its log",
            ));
            return out;
        }
    };
    out.push(check(
        "DR service",
        Status::Ok,
        format!("running release {}", s.software),
        "",
    ));
    if s.cluster_id.is_empty() {
        out.push(check(
            "cluster",
            Status::Warn,
            "this DR is in no cluster",
            "`soor-dr cluster init` on the first DR, `cluster join` on the others",
        ));
    } else {
        let current = s.members.iter().filter(|m| !m.removed).count();
        out.push(check("cluster", Status::Ok, format!("{current} DR(s)"), ""));
        if current == 1 {
            out.push(check(
                "redundancy",
                Status::Warn,
                "a single DR",
                "join a second DR so a lost DR loses no backups",
            ));
        }
    }
    if s.refusing_agents {
        out.push(check(
            "replication",
            Status::Warn,
            format!(
                "catching up with peers ({} entries behind); agents are refused meanwhile",
                s.log_lag
            ),
            "check the network to the other DRs",
        ));
    } else if s.log_lag > 0 {
        out.push(check(
            "replication",
            Status::Warn,
            format!("{} log entries behind", s.log_lag),
            "it catches up at the next pull",
        ));
    }
    let behind: Vec<String> = s
        .versions
        .iter()
        .filter(|v| v.software != s.software)
        .map(|v| {
            format!(
                "{} {}",
                hex::encode(
                    v.node
                        .as_ref()
                        .map(|n| n.id.get(..4).unwrap_or_default().to_vec())
                        .unwrap_or_default()
                ),
                v.software
            )
        })
        .collect();
    if !behind.is_empty() {
        out.push(check(
            "versions",
            Status::Warn,
            format!("other releases in use: {}", behind.join(", ")),
            "update them (DRs first, then agents)",
        ));
    }
    match s.licence_standing.as_str() {
        "grace" => out.push(check(
            "licence",
            Status::Warn,
            "expired, within its 30-day grace period",
            "install a new licence",
        )),
        _ if s.agents_in_use > s.agent_limit => out.push(check(
            "licence",
            Status::Warn,
            format!(
                "{} agents in use, {} allowed: new approvals are blocked",
                s.agents_in_use, s.agent_limit
            ),
            "retire agents or install a larger licence",
        )),
        _ => out.push(check(
            "licence",
            Status::Ok,
            format!(
                "{}: {} of {} agents",
                s.licence_standing, s.agents_in_use, s.agent_limit
            ),
            "",
        )),
    }
    let failed: Vec<&soor_proto::v1::AgentVerified> = s.verified.iter().filter(|v| !v.ok).collect();
    if !failed.is_empty() {
        out.push(check(
            "restore tests",
            Status::Warn,
            format!(
                "{} machine(s) failed their latest restore test",
                failed.len()
            ),
            "see `soor-dr cluster status --admin`",
        ));
    }
    out
}

pub fn render(checks: &[Check]) -> String {
    let mut s = String::new();
    for c in checks {
        let tag = match c.status {
            Status::Ok => "ok  ",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
        };
        s.push_str(&format!("{tag} {}: {}\n", c.name, c.detail));
        if c.status != Status::Ok && !c.fix.is_empty() {
            s.push_str(&format!("     fix: {}\n", c.fix));
        }
    }
    s
}
