//! Postgres pieces that need no server: log positions, replication
//! messages, WAL file names, the base backup's tar reader and the tree it
//! becomes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashMap;

use soor_agent::pg::tar::{Event, Kind as TarKind, Reader};
use soor_agent::pg::tree::TreeBuilder;
use soor_agent::pg::{conninfo, wire};
use soor_agent::scan::Sink;
use soor_core::catalogue::pb::entry::Type;
use soor_core::seal::Sealed;
use soor_core::{ChunkPtr, KeyRing, MasterKey};

#[test]
fn lsns_and_wal_file_names() {
    assert_eq!(wire::parse_lsn("0/4AD2EA0"), Some(0x4AD_2EA0));
    assert_eq!(
        wire::parse_lsn("16/B374D848"),
        Some((0x16 << 32) | 0xB374_D848)
    );
    assert_eq!(wire::format_lsn((0x16 << 32) | 0xB374_D848), "16/B374D848");
    assert!(wire::parse_lsn("x/1").is_none());
    let seg = 16 << 20;
    // As Postgres names them (pg_walfile_name).
    assert_eq!(
        wire::wal_file_name(1, 0x4AD_2EA0, seg),
        "000000010000000000000004"
    );
    assert_eq!(
        wire::wal_file_name(2, (0x16 << 32) | 0xB374_D848, seg),
        "0000000200000016000000B3"
    );
    assert_eq!(
        wire::parse_wal_file_name("0000000200000016000000B3", seg),
        Some((2, (0x16 << 32) | 0xB300_0000))
    );
    assert!(wire::parse_wal_file_name("00000002.history", seg).is_none());
}

#[test]
fn replication_messages() {
    let mut w = vec![b'w'];
    w.extend_from_slice(&100u64.to_be_bytes());
    w.extend_from_slice(&200u64.to_be_bytes());
    w.extend_from_slice(&(1_000_000i64).to_be_bytes()); // 1 s after 2000-01-01
    w.extend_from_slice(b"wal!");
    assert_eq!(
        wire::parse(&w).unwrap(),
        wire::Msg::XLogData {
            start: 100,
            end: 200,
            send_ms: 946_684_801_000,
            data: b"wal!",
        }
    );
    let mut k = vec![b'k'];
    k.extend_from_slice(&300u64.to_be_bytes());
    k.extend_from_slice(&0i64.to_be_bytes());
    k.push(1);
    assert_eq!(
        wire::parse(&k).unwrap(),
        wire::Msg::Keepalive {
            end: 300,
            send_ms: 946_684_800_000,
            reply: true,
        }
    );
    assert!(wire::parse(&k[..10]).is_err());
    assert!(wire::parse(b"z").is_err());
    let r = wire::status_update(10, 9, 946_684_800_000);
    assert_eq!(r.len(), 34);
    assert_eq!(r[0], b'r');
    assert_eq!(&r[1..9], &10u64.to_be_bytes());
    assert_eq!(&r[9..17], &9u64.to_be_bytes());
}

#[test]
fn connection_strings() {
    let c =
        conninfo::parse("postgresql://u%40x:p%3Aw@db.example:6543/app?sslmode=require").unwrap();
    assert_eq!(
        (
            c.user.as_str(),
            c.password.as_deref(),
            c.host.as_str(),
            c.port,
            c.dbname.as_str()
        ),
        ("u@x", Some("p:w"), "db.example", 6543, "app")
    );
    assert_eq!(c.sslmode, conninfo::SslMode::Require);
    assert!(
        !format!("{c:?}").contains("p:w"),
        "no password in debug output"
    );
    let c =
        conninfo::parse("host=/var/run/postgresql user=soor_backup password='a b\\'c'").unwrap();
    assert!(c.is_socket());
    assert_eq!(c.password.as_deref(), Some("a b'c"));
    assert_eq!(c.dbname, "soor_backup");
    assert!(c.socket_path().ends_with(".s.PGSQL.5432"));
    assert!(conninfo::parse("host=x").is_err(), "needs a user");
    assert!(conninfo::parse("user=x bogus=1").is_err());
}

/// A ustar member.
fn member(path: &str, typ: u8, mode: u32, data: &[u8], link: &str) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    let (prefix, name) = if path.len() > 100 {
        let cut = path[..path.len() - 100].len().max(path.rfind('/').unwrap());
        (&path[..cut], &path[cut + 1..])
    } else {
        ("", path)
    };
    h[..name.len()].copy_from_slice(name.as_bytes());
    let oct = |v: u64, w: usize| format!("{v:0w$o}\0", w = w - 1).into_bytes();
    h[100..108].copy_from_slice(&oct(u64::from(mode), 8));
    h[108..116].copy_from_slice(&oct(26, 8));
    h[116..124].copy_from_slice(&oct(26, 8));
    h[124..136].copy_from_slice(&oct(data.len() as u64, 12));
    h[136..148].copy_from_slice(&oct(1_700_000_000, 12));
    h[148..156].copy_from_slice(b"        ");
    h[156] = typ;
    h[157..157 + link.len()].copy_from_slice(link.as_bytes());
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[265..273].copy_from_slice(b"postgres");
    h[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(&oct(u64::from(sum), 8));
    h.extend_from_slice(data);
    h.resize(h.len().next_multiple_of(512), 0);
    h
}

fn archive(members: &[Vec<u8>]) -> Vec<u8> {
    let mut v: Vec<u8> = members.concat();
    v.extend_from_slice(&[0u8; 1024]);
    v
}

fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_u32;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

#[test]
fn the_tar_reader_streams_members_across_any_split() {
    let long = format!("base/{}/file", "d".repeat(120));
    let big = noise(3 * 1024 * 1024 + 17);
    let tar = archive(&[
        member("base", b'5', 0o700, b"", ""),
        member("PG_VERSION", b'0', 0o600, b"16\n", ""),
        member(&long, b'0', 0o600, b"long", ""),
        member("pg_wal/x", b'0', 0o600, &big, ""),
        member("pg_tblspc/16384", b'2', 0o777, b"", "/srv/ts"),
        member("empty", b'0', 0o600, b"", ""),
    ]);
    for step in [1usize, 7, 512, 100_000, tar.len()] {
        let mut r = Reader::new();
        let mut evs = Vec::new();
        for part in tar.chunks(step) {
            evs.extend(r.feed(part).unwrap());
        }
        assert!(r.finished());
        let mut files: HashMap<String, Vec<u8>> = HashMap::new();
        let mut cur = None;
        let mut kinds = Vec::new();
        for e in evs {
            match e {
                Event::Start(h) => {
                    kinds.push((h.path.clone(), h.kind.clone(), h.link.clone()));
                    cur = Some(h.path);
                    files.entry(cur.clone().unwrap()).or_default();
                }
                Event::Data(d) => files.get_mut(cur.as_ref().unwrap()).unwrap().extend(d),
                Event::End => {}
            }
        }
        assert_eq!(files["PG_VERSION"], b"16\n");
        assert_eq!(files[&long], b"long");
        assert_eq!(files["pg_wal/x"], big);
        assert!(files["empty"].is_empty());
        assert!(kinds.contains(&("pg_tblspc/16384".into(), TarKind::Symlink, "/srv/ts".into())));
        assert!(kinds.contains(&("base".into(), TarKind::Dir, String::new())));
    }
}

#[derive(Default)]
struct Mem {
    chunks: HashMap<ChunkPtr, Vec<u8>>,
}

impl Sink for Mem {
    fn data(&mut self, s: Sealed, _: u32) -> Result<(), soor_agent::Error> {
        self.chunks.insert(s.ptr(), s.framed);
        Ok(())
    }
    fn reuse(&mut self, _: &[ChunkPtr]) -> Result<(), soor_agent::Error> {
        Ok(())
    }
    fn catalogue(&mut self, s: Sealed) -> Result<(), soor_agent::Error> {
        self.chunks.insert(s.ptr(), s.framed);
        Ok(())
    }
}

#[test]
fn a_base_backup_becomes_a_tree_of_files() {
    let ring = KeyRing::new(MasterKey::from_bytes([5; 32]));
    let big = noise(2 * 1024 * 1024 + 5);
    let base = archive(&[
        member("global", b'5', 0o700, b"", ""),
        member("global/pg_control", b'0', 0o600, &big, ""),
        member("PG_VERSION", b'0', 0o600, b"16\n", ""),
    ]);
    let ts = archive(&[member("PG_16_202307071/1/2", b'0', 0o600, b"table", "")]);
    let mut sink = Mem::default();
    let mut b = TreeBuilder::new(&ring);
    for (prefix, tar) in [(vec!["data"], base), (vec!["tablespaces", "16384"], ts)] {
        b.archive(&prefix);
        let mut r = Reader::new();
        for part in tar.chunks(4096) {
            for e in r.feed(part).unwrap() {
                b.event(e, &mut sink).unwrap();
            }
        }
    }
    let (root, totals) = b.finish(&mut sink).unwrap();
    assert_eq!(totals.files, 3);
    assert_eq!(totals.bytes, big.len() as u64 + 3 + 5);

    let open_dir = |p: &ChunkPtr| ring.open_tree(&sink.chunks[p]).unwrap();
    let find = |t: &soor_core::catalogue::pb::Tree, n: &str| {
        t.entries
            .iter()
            .find(|e| e.name == soor_agent::meta::name_bytes(std::ffi::OsStr::new(n)))
            .unwrap()
            .clone()
    };
    let top = open_dir(&root);
    let data = find(&top, "data");
    assert_eq!(data.r#type, Type::Dir as i32);
    let data_t = open_dir(&ChunkPtr::try_from(data.subtree.as_ref().unwrap()).unwrap());
    let global = find(&data_t, "global");
    let gt = open_dir(&ChunkPtr::try_from(global.subtree.as_ref().unwrap()).unwrap());
    let ctl = find(&gt, "pg_control");
    assert_eq!(ctl.size, big.len() as u64);
    assert_eq!(ctl.mode, 0o600);
    assert_eq!(ctl.content.len(), 3, "fixed 1 MiB chunks");
    let mut got = Vec::new();
    for r in &ctl.content {
        let id = soor_core::ChunkId::try_from(r.id.as_ref().unwrap()).unwrap();
        let ptr = ChunkPtr {
            id,
            hash: r.hash.as_slice().try_into().unwrap(),
        };
        got.extend(ring.open(&sink.chunks[&ptr]).unwrap().plaintext);
    }
    assert_eq!(got, big);
    let ts_t =
        open_dir(&ChunkPtr::try_from(find(&top, "tablespaces").subtree.as_ref().unwrap()).unwrap());
    assert_eq!(find(&ts_t, "16384").r#type, Type::Dir as i32);
}

#[test]
fn restore_picks_the_log_it_needs() {
    use soor_agent::pg::restore::{Stop, backup_label, needed, recovery_settings};
    use soor_core::catalogue::pb::WalSegment;
    let label = "START WAL LOCATION: 0/5000028 (file 000000010000000000000005)\nCHECKPOINT LOCATION: 0/5000060\nSTART TIMELINE: 1\n";
    assert_eq!(backup_label(label), Some((0x500_0028, 1)));
    assert_eq!(backup_label("nothing"), None);
    let seg = |tli, start, end, first_ms| WalSegment {
        timeline: tli,
        start_lsn: start,
        end_lsn: end,
        first_ms,
        ..WalSegment::default()
    };
    let segs = vec![
        seg(1, 0, 100, 1_000),   // before the base backup
        seg(1, 100, 200, 2_000), // holds the start
        seg(1, 200, 300, 3_000),
        seg(1, 300, 400, 4_000),
        seg(2, 350, 500, 5_000), // after a timeline switch
    ];
    let mut all = needed(&segs, 150, &Stop::Latest);
    all.sort_unstable();
    assert_eq!(all, [1, 2, 3, 4]);
    // Up to a time: and one more per timeline.
    let mut t = needed(&segs, 150, &Stop::Time(2_500));
    t.sort_unstable();
    assert_eq!(t, [1, 2, 4]);
    let mut l = needed(&segs, 150, &Stop::Lsn(250));
    l.sort_unstable();
    assert_eq!(l, [1, 2, 3, 4]);

    let s = recovery_settings(
        std::path::Path::new("/srv/pg.wal"),
        &Stop::Time(1_700_000_000_000),
    );
    assert!(
        s.contains("recovery_target_time = '2023-11-14 22:13:20.000+00'"),
        "{s}"
    );
    assert!(s.contains("recovery_target_action = 'promote'"));
    assert!(s.contains("restore_command = '"));
    let s = recovery_settings(std::path::Path::new("/x"), &Stop::Name("it's".into()));
    assert!(s.contains("recovery_target_name = 'it''s'"), "{s}");
    assert!(
        !recovery_settings(std::path::Path::new("/x"), &Stop::Latest).contains("recovery_target")
    );
}

#[test]
fn databases_in_the_configuration() {
    use soor_agent::config::{self, Options};
    let parse = |extra: &str| {
        config::parse(
            std::path::Path::new("agent.toml"),
            &format!("config_version = 1\n[[dr]]\naddress = \"a:7443\"\n{extra}"),
            Options {
                allow_unknown: false,
                skip_fs_checks: true,
            },
        )
    };
    let r = parse(
        "[[database]]\nengine = \"postgres\"\nconnection = \"host=/var/run/postgresql user=soor_backup password=secret\"\nslot = \"soor_agent\"\nbase_backup_every = \"2d\"\nwal_flush_seconds = 3\nslot_lag_alert = \"5GB\"\nretention = { keep_last = 3 }\n",
    );
    let c = r.config.expect("valid");
    let d = &c.databases[0];
    assert_eq!(d.slot, "soor_agent");
    assert_eq!(d.base_backup_every_ms, 2 * 86_400_000);
    assert_eq!(d.wal_flush_ms, 3000);
    assert_eq!(d.slot_lag_alert_bytes, 5_000_000_000);
    assert_eq!(d.slot_lag_drop_bytes, None);
    assert_eq!(d.retention.keep_last, 3);
    assert!(!format!("{d:?}").contains("secret"));
    assert!(!serde_json::to_string(&c).unwrap().contains("secret"));
    for bad in [
        "[[database]]\nengine = \"mysql\"\nconnection = \"user=x\"\nslot = \"s\"\n",
        "[[database]]\nengine = \"postgres\"\nconnection = \"user=x\"\nslot = \"Bad-Slot\"\n",
        "[[database]]\nengine = \"postgres\"\nslot = \"s\"\n",
        "[[database]]\nengine = \"postgres\"\nconnection = \"user=x\"\nslot = \"s\"\nwal_flush_seconds = 0\n",
        "[[database]]\nengine = \"postgres\"\nconnection = \"user=x\"\nslot = \"s\"\n[[database]]\nengine = \"postgres\"\nconnection = \"user=y\"\nslot = \"s\"\n",
    ] {
        assert_eq!(parse(bad).exit_code(), 2, "{bad}");
    }
}
