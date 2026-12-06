//! `soor-server`: the all-in-one build for home users, a DR node and its
//! dashboard in one binary.
//!
//! - `soor-server serve --data DIR [--dashboard-config FILE] [DR options]`
//!   runs the DR and the dashboard in one process. On first start the
//!   dashboard gets its identity under `DIR/mgmt` and a `mgmt.toml` naming
//!   this DR (loopback, port 8443); admins approve it once.
//! - `soor-server mgmt ...` is the dashboard's command line.
//! - Anything else is the DR's command line (`soor-server init --data DIR`,
//!   `soor-server admin ...`).

use std::ffi::OsString;
use std::path::PathBuf;

fn main() {
    std::process::exit(run(std::env::args_os().collect()));
}

fn run(args: Vec<OsString>) -> i32 {
    let rest: Vec<OsString> = args.iter().skip(2).cloned().collect();
    match args.get(1).and_then(|a| a.to_str()) {
        Some("mgmt") => {
            soor_mgmt::run_with(std::iter::once(OsString::from("soor-mgmt")).chain(rest))
        }
        Some("serve") if rest.iter().any(|a| a == "--help" || a == "-h") => {
            println!("{SERVE_HELP}");
            0
        }
        Some("serve") => match parse(&rest).and_then(|p| prepare(&p).map(|d| (p, d))) {
            Ok((p, d)) => serve(p, d),
            Err(e) => {
                eprintln!("soor-server: {e}");
                2
            }
        },
        _ => dr(args),
    }
}

const SERVE_HELP: &str = "Run a DR and its dashboard in one process

Usage: soor-server serve --data <DATA> [--dashboard-config <FILE>] [DR options]

Options:
      --data <DATA>               The DR's data directory (`soor-server init` creates it)
      --dashboard-config <FILE>   The dashboard's configuration [default: DATA/mgmt/mgmt.toml,
                                  written on first start: dashboard on 127.0.0.1:8443]
  -h, --help                      Print help

Every other option goes to the DR, as for `soor-dr serve`: --listen (agents,
default 127.0.0.1:7443), --peer-listen (default 0.0.0.0:7445), --data-listen,
--admin-listen, --time-zone, --no-cleanup, ... (see `soor-server help serve`).";

/// The DR command line on a thread with room for its frames.
fn dr(args: Vec<OsString>) -> i32 {
    std::thread::Builder::new()
        .name("soor-dr".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || soor_dr::run_with(args))
        .map_or(1, |t| t.join().unwrap_or(101))
}

/// `serve`'s options: ours, and the rest for the DR.
#[derive(Debug, PartialEq, Eq)]
struct Parsed {
    data: PathBuf,
    dashboard_config: Option<PathBuf>,
    /// Where the DR's peer port listens (the dashboard reads from it).
    peer_port: u16,
    /// Everything for `soor-dr serve` but `--data`.
    dr_args: Vec<OsString>,
}

fn parse(rest: &[OsString]) -> Result<Parsed, String> {
    let mut data = None;
    let mut dashboard_config = None;
    let mut peer_port = None;
    let mut dr_args = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let s = a.to_string_lossy();
        let (flag, inline) = match s.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_owned(), Some(OsString::from(v))),
            _ => (s.to_string(), None),
        };
        let mut value = |name: &str| -> Result<OsString, String> {
            inline
                .clone()
                .or_else(|| it.next().cloned())
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match flag.as_str() {
            "--data" => data = Some(PathBuf::from(value("--data")?)),
            "--dashboard-config" => {
                dashboard_config = Some(PathBuf::from(value("--dashboard-config")?));
            }
            "--peer-listen" => {
                let v = value("--peer-listen")?;
                let addr: std::net::SocketAddr = v
                    .to_string_lossy()
                    .parse()
                    .map_err(|_| "--peer-listen must be host:port".to_owned())?;
                peer_port = Some(addr.port());
                dr_args.push(OsString::from("--peer-listen"));
                dr_args.push(v);
            }
            _ => dr_args.push(a.clone()),
        }
    }
    let default_peer: std::net::SocketAddr = soor_dr::peer::DEFAULT_PEER_LISTEN
        .parse()
        .map_err(|_| "bad default peer address".to_owned())?;
    Ok(Parsed {
        data: data.ok_or("--data is required")?,
        dashboard_config,
        peer_port: peer_port.unwrap_or(default_peer.port()),
        dr_args,
    })
}

/// What the dashboard runs with.
#[derive(Debug)]
struct Dashboard {
    data: PathBuf,
    config: PathBuf,
    public_key: [u8; 32],
}

/// The dashboard's identity, and its config unless one is given (written
/// once; edited by hand after that).
fn prepare(p: &Parsed) -> Result<Dashboard, String> {
    let dr = soor_dr::NodeKey::load(&p.data).map_err(|_| {
        format!(
            "no DR in {}: run `soor-server init --data {}` first",
            p.data.display(),
            p.data.display()
        )
    })?;
    let data = p.data.join("mgmt");
    let key = soor_mgmt::init(&data).map_err(|e| e.to_string())?;
    let config = match &p.dashboard_config {
        Some(c) => c.clone(),
        None => {
            let c = data.join("mgmt.toml");
            if !c.exists() {
                let text = format!(
                    "# Written by soor-server on first start: the dashboard for the DR in\n\
                     # this directory. Passkey sign-in needs rp_id and origin (and TLS\n\
                     # beyond loopback); API tokens work without them.\n\
                     listen = \"127.0.0.1:8443\"\n\
                     \n\
                     [[cluster]]\n\
                     name = \"home\"\n\
                     \n\
                     [[cluster.dr]]\n\
                     address = \"127.0.0.1:{}\"\n\
                     node_id = \"{}\"\n",
                    p.peer_port,
                    hex::encode(dr.node_id())
                );
                std::fs::write(&c, text).map_err(|e| format!("{}: {e}", c.display()))?;
            }
            c
        }
    };
    Ok(Dashboard {
        data,
        config,
        public_key: key.public_key(),
    })
}

/// The dashboard on its own thread, the DR in the foreground: the process
/// lives as long as the DR.
fn serve(p: Parsed, d: Dashboard) -> i32 {
    eprintln!(
        "soor-server: dashboard identity {}; approve it once with `soor-server admin management-approve --public-key {} --name home-dashboard ...`",
        hex::encode(d.public_key),
        hex::encode(d.public_key)
    );
    let mgmt: Vec<OsString> = vec![
        "soor-mgmt".into(),
        "serve".into(),
        "--data".into(),
        d.data.into_os_string(),
        "--config".into(),
        d.config.into_os_string(),
    ];
    let _ = std::thread::Builder::new()
        .name("soor-mgmt".into())
        .spawn(move || {
            let code = soor_mgmt::run_with(mgmt);
            // The DR keeps running: backups do not need the dashboard.
            eprintln!(
                "soor-server: the dashboard stopped (exit code {code}); the DR keeps running"
            );
        });
    let mut args: Vec<OsString> = vec![
        "soor-dr".into(),
        "serve".into(),
        "--data".into(),
        p.data.into_os_string(),
    ];
    args.extend(p.dr_args);
    dr(args)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn serve_has_help() {
        assert_eq!(run(os(&["soor-server", "serve", "--help"])), 0);
        assert!(SERVE_HELP.contains("--dashboard-config"));
    }

    #[test]
    fn serve_keeps_its_own_options_and_passes_the_rest_to_the_dr() {
        let p = parse(&os(&[
            "--data",
            "/d",
            "--dashboard-config=/m.toml",
            "--peer-listen",
            "0.0.0.0:9445",
            "--time-zone",
            "Asia/Riyadh",
        ]))
        .unwrap();
        assert_eq!(p.data, PathBuf::from("/d"));
        assert_eq!(p.dashboard_config, Some(PathBuf::from("/m.toml")));
        assert_eq!(p.peer_port, 9445);
        assert_eq!(
            p.dr_args,
            os(&[
                "--peer-listen",
                "0.0.0.0:9445",
                "--time-zone",
                "Asia/Riyadh"
            ])
        );
        assert_eq!(parse(&os(&["--data", "/d"])).unwrap().peer_port, 7445);
        assert!(parse(&os(&["--time-zone", "UTC"])).is_err());
        assert!(parse(&os(&["--data"])).is_err());
    }

    #[test]
    fn the_first_start_sets_the_dashboard_up_for_this_dr() {
        let dir = tempfile::tempdir().unwrap();
        let p = parse(&os(&["--data", dir.path().to_str().unwrap()])).unwrap();
        // No DR yet: told how to make one.
        assert!(prepare(&p).unwrap_err().contains("soor-server init"));
        soor_dr::init(dir.path(), soor_dr::system_now()()).unwrap();
        let d = prepare(&p).unwrap();
        let cfg = soor_mgmt::load_config(&d.config).unwrap();
        let node = soor_dr::NodeKey::load(dir.path()).unwrap().node_id();
        assert_eq!(cfg.cluster[0].dr[0].address, "127.0.0.1:7445");
        assert_eq!(cfg.cluster[0].dr[0].node_id, hex::encode(node));
        assert!(cfg.listen.ip().is_loopback());
        // Again: the same identity, the config left as edited.
        std::fs::write(&d.config, "listen = \"127.0.0.1:9000\"\n").unwrap();
        let again = prepare(&p).unwrap();
        assert_eq!(again.public_key, d.public_key);
        assert_eq!(
            soor_mgmt::load_config(&again.config).unwrap().listen.port(),
            9000
        );
    }
}
