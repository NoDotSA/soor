//! The config file and `soor config check`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};

use soor_agent::config::{
    self, Chunking, Options, Priority, Report, Schedule, Severity, Source, parse_size,
};

const NO_FS: Options = Options {
    allow_unknown: false,
    skip_fs_checks: true,
};

fn root() -> &'static str {
    if cfg!(windows) { "C:/" } else { "/" }
}

/// Replaces `/X/` with an absolute root valid on this OS.
fn abs(s: &str) -> String {
    s.replace("@/", root())
}

fn check(src: &str) -> Report {
    config::parse(Path::new("agent.toml"), &abs(src), NO_FS)
}

fn messages(r: &Report, sev: Severity) -> Vec<(Option<usize>, String)> {
    r.diagnostics
        .iter()
        .filter(|d| d.severity == sev)
        .map(|d| (d.line, d.message.clone()))
        .collect()
}

fn p(s: &str) -> PathBuf {
    PathBuf::from(abs(s)).components().collect()
}

const GOOD: &str = r#"config_version = 1

[[dr]]
address = "dr1.example.internal:7443"
[[dr]]
address = "10.0.0.2:7443"

[[folder]]
path = "@/srv/postgresql"
priority = "high"
chunking = "fixed"
schedule = "every 4h"

[[folder]]
path = "@/home/app1"
exclude = ["*.tmp", "node_modules/", "!keep.tmp"]
max_file_size = "50GB"

[[folder]]
path = "@/home/app1/pictures"
priority = "high"
schedule = "every 4h"
"#;

#[test]
fn valid_file_is_understood() {
    let r = check(GOOD);
    assert!(r.diagnostics.is_empty(), "{:?}", r.diagnostics);
    assert_eq!(r.exit_code(), 0);
    let c = r.config.unwrap();
    assert_eq!(c.config_version, 1);
    assert_eq!(c.drs, ["dr1.example.internal:7443", "10.0.0.2:7443"]);
    assert_eq!(c.state_dir.source, Source::Default);

    let pg = &c.folders[0];
    assert_eq!(pg.path, p("@/srv/postgresql"));
    assert_eq!(pg.priority.value, Priority::High);
    assert_eq!(pg.chunking.value, Chunking::Fixed);
    assert_eq!(pg.schedule.value, Schedule::Every { seconds: 4 * 3600 });

    let app = &c.folders[1];
    assert_eq!(app.priority.value, Priority::Normal);
    assert_eq!(app.priority.source, Source::Default);
    assert_eq!(app.chunking.value, Chunking::Cdc);
    assert_eq!(app.schedule.value, Schedule::Daily { hour: 2, minute: 0 });
    assert_eq!(app.max_file_size, Some(50_000_000_000));
    assert_eq!(app.nested, [p("@/home/app1/pictures")]);
    assert_eq!(app.parent, None);

    let pics = &c.folders[2];
    assert_eq!(pics.parent, Some(p("@/home/app1")));
    assert_eq!(pics.schedule.value, Schedule::Every { seconds: 4 * 3600 });

    let groups = c.groups();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].priority, Priority::High);
    assert_eq!(groups[0].folders.len(), 2);
    assert_eq!(groups[1].priority, Priority::Normal);
}

#[test]
fn version_rules() {
    let r = check("[[dr]]\naddress = \"a:1\"\n");
    assert_eq!(r.exit_code(), 2);
    assert!(r.config.is_none());
    assert!(
        messages(&r, Severity::Error)[0]
            .1
            .contains("config_version")
    );

    let r = check("config_version = 2\n[[dr]]\naddress = \"a:1\"\n");
    assert_eq!(r.exit_code(), 3);
    assert!(r.unsupported_version);
    assert_eq!(messages(&r, Severity::Error)[0].0, Some(1));

    let r = check("config_version = 0\n[[dr]]\naddress = \"a:1\"\n");
    assert_eq!(r.exit_code(), 2);
}

#[test]
fn errors_carry_line_numbers() {
    let src = r#"config_version = 1
[[dr]]
address = "no-port"

[[folder]]
path = "relative/dir"

[[folder]]
path = "@/data"
priority = "urgent"
chunking = "rabin"
schedule = "sometimes"
max_file_size = "big"
exclude = ["[z-a]"]
"#;
    let r = check(src);
    assert_eq!(r.exit_code(), 2);
    let errs = messages(&r, Severity::Error);
    let lines: Vec<usize> = errs.iter().map(|e| e.0.unwrap()).collect();
    assert_eq!(lines, [3, 6, 10, 11, 12, 13, 14], "{errs:?}");
    assert!(errs[0].1.contains("host:port"));
    assert!(errs[1].1.contains("absolute"));
    assert!(errs[2].1.contains("priority"));
}

#[test]
fn unknown_fields_are_errors_unless_allowed() {
    let src = "config_version = 1\nfrobnicate = true\n[[dr]]\naddress = \"a:1\"\nport = 3\n[[folder]]\npath = \"@/x\"\nprio = \"high\"\n";
    let r = check(src);
    assert_eq!(r.exit_code(), 2);
    let errs = messages(&r, Severity::Error);
    assert_eq!(
        errs,
        [
            (Some(2), "unknown field `frobnicate`".to_owned()),
            (Some(5), "unknown field `dr.port`".to_owned()),
            (Some(8), "unknown field `folder.prio`".to_owned()),
        ]
    );

    let r = config::parse(
        Path::new("agent.toml"),
        &abs(src),
        Options {
            allow_unknown: true,
            skip_fs_checks: true,
        },
    );
    assert_eq!(r.exit_code(), 1);
    assert!(r.config.is_some());
}

#[test]
fn limits_cache_and_hooks_are_understood() {
    let src = r#"config_version = 1
[[dr]]
address = "a:7443"
[limits]
cpu_cores = 2
memory_mb = 1024
[offline]
mode = "cache"
cache_dir = "@/var/cache/soor"
[[folder]]
path = "@/srv/db"
hooks.pre = "/bin/true"
"#;
    let r = check(src);
    // Limits, cache mode and hooks are all supported now.
    assert_eq!(r.exit_code(), 0, "{:?}", r.diagnostics);
    assert_eq!(r.config.as_ref().unwrap().limits.cpu_millicores, Some(2000));
    // Cache mode is supported.
    let c = r.config.as_ref().unwrap();
    assert_eq!(c.offline.value, soor_agent::config::OfflineMode::Cache);
    assert!(c.cache_dir.value.ends_with("soor"));
    // Hooks are supported: parsed with the default timeout.
    let h = r.config.as_ref().unwrap().folders[0].hooks.clone().unwrap();
    assert_eq!(h.pre.as_deref(), Some("/bin/true"));
    assert_eq!(h.timeout_ms, soor_agent::config::DEFAULT_HOOK_TIMEOUT_MS);
}

#[test]
fn bad_hooks_are_errors() {
    for bad in [
        "hooks = \"/bin/true\"",
        "hooks = { pre = 3 }",
        "hooks = { pre = \"x\", timeout = \"soon\" }",
    ] {
        let src = format!(
            "config_version = 1
[[dr]]
address = \"a:7443\"
[[folder]]
path = \"@/srv/db\"
{bad}
"
        );
        assert_eq!(check(&src).exit_code(), 2, "{bad}");
    }
}

#[test]
fn refused_settings() {
    let src = r#"config_version = 1
[[dr]]
address = "a:7443"
[limits]
memory_mb = 128
[offline]
cache_dir = "@/home/cache"
[[folder]]
path = "@/home"
[[folder]]
path = "@/home/"
"#;
    let r = check(src);
    let errs = messages(&r, Severity::Error);
    assert!(errs.iter().any(|e| e.0 == Some(5) && e.1.contains("256")));
    assert!(
        errs.iter()
            .any(|e| e.0 == Some(7) && e.1.contains("inside backup folder"))
    );
    assert!(errs.iter().any(|e| e.1.contains("configured twice")));
}

#[test]
fn no_dr_and_no_folder() {
    let r = check("config_version = 1\n");
    assert_eq!(r.exit_code(), 2);
    assert!(
        messages(&r, Severity::Error)
            .iter()
            .any(|e| e.1.contains("[[dr]]"))
    );
    assert!(
        messages(&r, Severity::Warning)
            .iter()
            .any(|e| e.1.contains("nothing will be backed up"))
    );
}

#[test]
fn explicit_folder_beats_parent_exclusion() {
    let src = r#"config_version = 1
[[dr]]
address = "a:7443"
[[folder]]
path = "@/home/app1"
exclude = ["cache/"]
[[folder]]
path = "@/home/app1/cache"
"#;
    let r = check(src);
    assert_eq!(r.exit_code(), 1);
    let w = messages(&r, Severity::Warning);
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].0, Some(7));
    assert!(w[0].1.contains("configured explicitly"));
}

#[test]
fn fixed_chunking_on_odd_paths_warns() {
    let r = check(
        "config_version = 1\n[[dr]]\naddress = \"a:1\"\n[[folder]]\npath = \"@/home/me\"\nchunking = \"fixed\"\n",
    );
    assert_eq!(r.exit_code(), 1);
    assert_eq!(messages(&r, Severity::Warning)[0].0, Some(6));
}

#[test]
fn folders_are_checked_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("f.txt");
    std::fs::write(&file, b"x").unwrap();
    let missing = dir.path().join("missing");
    let src = format!(
        "config_version = 1\n[[dr]]\naddress = \"a:1\"\n[[folder]]\npath = {:?}\n[[folder]]\npath = {:?}\n[[folder]]\npath = {:?}\n",
        dir.path().to_str().unwrap(),
        file.to_str().unwrap(),
        missing.to_str().unwrap()
    );
    let r = config::parse(Path::new("agent.toml"), &src, Options::default());
    assert_eq!(
        messages(&r, Severity::Error),
        [(Some(7), format!("{} is not a directory", file.display()))]
    );
    assert_eq!(
        messages(&r, Severity::Warning),
        [(Some(9), format!("{} does not exist", missing.display()))]
    );
}

#[test]
fn schedules() {
    let ok = [
        ("every 30m", Schedule::Every { seconds: 1800 }),
        ("every 1d", Schedule::Every { seconds: 86_400 }),
        (
            "daily 23:59",
            Schedule::Daily {
                hour: 23,
                minute: 59,
            },
        ),
        (
            "15 3 * * 1-5",
            Schedule::Cron {
                expr: "15 3 * * 1-5".into(),
            },
        ),
    ];
    for (s, want) in ok {
        assert_eq!(s.parse::<Schedule>().unwrap(), want, "{s}");
    }
    for bad in [
        "every 0h",
        "every 4",
        "every 4w",
        "daily 24:00",
        "daily 2:5",
        "* * *",
        "61 * * * *",
        "",
    ] {
        assert!(bad.parse::<Schedule>().is_err(), "{bad}");
    }
}

#[test]
fn sizes() {
    assert_eq!(parse_size("50GB"), Some(50_000_000_000));
    assert_eq!(parse_size("512MiB"), Some(512 << 20));
    assert_eq!(parse_size("1 tib"), Some(1 << 40));
    assert_eq!(parse_size("1024"), Some(1024));
    assert_eq!(parse_size("1.5GB"), None);
    assert_eq!(parse_size("GB"), None);
    assert_eq!(parse_size("99999999999TB"), None);
}

#[test]
fn cli_exit_codes_and_json() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("agent.toml");
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let run = |src: String| {
        std::fs::write(&f, src).unwrap();
        soor_agent::cli::run([
            "soor",
            "config",
            "check",
            "--file",
            f.to_str().unwrap(),
            "--json",
        ])
    };
    let base = format!(
        "config_version = 1\n[[dr]]\naddress = \"a:1\"\n[[folder]]\npath = {:?}\n",
        data.to_str().unwrap()
    );
    assert_eq!(run(base.clone()), 0);
    assert_eq!(run(format!("{base}retention = 1\n")), 2);
    assert_eq!(run(format!("{base}retention = {{ daily = 30 }}\n")), 0);
    assert_eq!(run(format!("{base}bogus = 1\n")), 2);
    assert_eq!(run(base.replace("= 1\n[[dr]]", "= 9\n[[dr]]")), 3);
    let missing = dir.path().join("nope.toml");
    assert_eq!(
        soor_agent::cli::run([
            "soor",
            "config",
            "check",
            "--file",
            missing.to_str().unwrap()
        ]),
        2
    );

    // The JSON document is stable and complete.
    std::fs::write(&f, &base).unwrap();
    let r = config::load(&f, Options::default());
    let v: serde_json::Value = serde_json::to_value(&r).unwrap();
    assert_eq!(v["config_version"], 1);
    assert_eq!(v["supported_versions"], serde_json::json!([1, 1]));
    assert_eq!(v["config"]["folders"][0]["priority"]["value"], "normal");
    assert_eq!(v["config"]["folders"][0]["priority"]["source"], "default");
    assert_eq!(
        v["config"]["folders"][0]["schedule"]["value"]["kind"],
        "daily"
    );
    assert_eq!(v["diagnostics"], serde_json::json!([]));
}

#[test]
fn rendered_report_names_overrides() {
    let out = soor_agent::cli::render(&check(GOOD));
    let pics = p("@/home/app1/pictures");
    let app = p("@/home/app1");
    assert!(
        out.contains(&format!("folder {}\n", pics.display())),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "  overrides {}: priority high, schedule every 4h\n",
            app.display()
        )),
        "{out}"
    );
    assert!(
        out.contains("chunking fixed [file], schedule every 4h [file]"),
        "{out}"
    );
    assert!(out.ends_with("result: valid\n"), "{out}");
}

#[test]
fn differing_schedules_in_one_group_warn() {
    let r = check(
        "config_version = 1\n[[dr]]\naddress = \"a:1\"\n[[folder]]\npath = \"@/a\"\nschedule = \"every 1h\"\n[[folder]]\npath = \"@/b\"\nschedule = \"daily 03:00\"\n[[folder]]\npath = \"@/c\"\npriority = \"low\"\n",
    );
    assert_eq!(r.exit_code(), 1);
    let w = messages(&r, Severity::Warning);
    assert_eq!(w.len(), 1, "{w:?}");
    assert_eq!(w[0].0, Some(7));
    assert!(w[0].1.contains("priority normal have different schedules"));
}

#[test]
fn retention_overrides_the_priority_defaults_per_field() {
    let src = r#"
config_version = 1
[[dr]]
address = "a:1"
[[folder]]
path = "@/a"
priority = "high"
retention = { daily = 60, keep_forever = false }
[[folder]]
path = "@/b"
[[folder]]
path = "@/c"
retention = { weekly = 8 }
"#;
    let r = check(src);
    assert_eq!(r.exit_code(), 0, "{:?}", r.diagnostics);
    let c = r.config.as_ref().unwrap();
    let a = c.folders[0].retention.value;
    assert_eq!((a.keep_last, a.hourly, a.daily, a.weekly), (1, 48, 60, 12));
    assert_eq!(
        c.folders[1].retention.value,
        config::Retention::default_for(Priority::Normal)
    );
    // b and c share priority and (effective) policy: one snapshot group.
    let groups = c.groups();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[1].folders.len(), 2);

    for (bad, what) in [
        ("retention = { daily = -1 }", "whole number"),
        ("retention = { daily = 1.5 }", "whole number"),
        ("retention = { keep_forever = 1 }", "true or false"),
        ("retention = { dayly = 3 }", "unknown field"),
        ("retention = \"30d\"", "must be a table"),
    ] {
        let r = check(&format!(
            "config_version = 1
[[dr]]
address = \"a:1\"
[[folder]]
path = \"@/a\"
{bad}
"
        ));
        assert!(
            r.diagnostics.iter().any(|d| d.message.contains(what)),
            "{bad}: {:?}",
            r.diagnostics
        );
    }
}
