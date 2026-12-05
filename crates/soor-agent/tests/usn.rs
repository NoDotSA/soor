//! The NTFS change journal: record parsing, and with
//! `SOOR_TEST_PRIVILEGED=1` the real journal (an NTFS volume that keeps
//! one; administrators read the volume, others its root folder).
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashSet;

use soor_agent::usn;

/// A USN record of `major` version with parent reference `parent`.
fn record(major: u16, parent: u128, name: &str) -> Vec<u8> {
    let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let fixed = if major == 2 { 60 } else { 76 };
    let len = (fixed + name.len()).next_multiple_of(8);
    let mut r = vec![0u8; len];
    r[0..4].copy_from_slice(&u32::try_from(len).unwrap().to_le_bytes());
    r[4..6].copy_from_slice(&major.to_le_bytes());
    if major == 2 {
        r[8..16].copy_from_slice(&7u64.to_le_bytes());
        r[16..24].copy_from_slice(&u64::try_from(parent).unwrap().to_le_bytes());
    } else {
        r[8..24].copy_from_slice(&7u128.to_le_bytes());
        r[24..40].copy_from_slice(&parent.to_le_bytes());
    }
    r[fixed..fixed + name.len()].copy_from_slice(&name);
    r
}

#[test]
fn parent_references_are_read_from_v2_and_v3_records() {
    let mut buf = record(2, 0x0001_0000_0000_0042, "a.txt");
    buf.extend(record(3, (5u128 << 64) | 9, "b.txt"));
    buf.extend(record(2, 0x0001_0000_0000_0042, "c.txt"));
    let mut out = HashSet::new();
    usn::parents(&buf, &mut out).unwrap();
    assert_eq!(
        out,
        HashSet::from([0x0001_0000_0000_0042, (5u128 << 64) | 9])
    );
    // Truncated or unknown records are errors, never guesses.
    assert!(usn::parents(&buf[..buf.len() - 4], &mut HashSet::new()).is_err());
    let mut bad = record(2, 1, "x");
    bad[4] = 9;
    assert!(usn::parents(&bad, &mut HashSet::new()).is_err());
}

#[test]
fn the_journal_names_the_directory_a_file_changed_in() {
    if std::env::var_os("SOOR_TEST_PRIVILEGED").is_none_or(|v| v != "1") {
        eprintln!("skipped: set SOOR_TEST_PRIVILEGED=1 (an NTFS volume with a change journal)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("changed");
    std::fs::create_dir(&sub).unwrap();
    let root = soor_agent::vss::volume_of(dir.path()).unwrap();
    let before = usn::position(&root).unwrap();
    std::fs::write(sub.join("new.txt"), b"hello").unwrap();
    let after = usn::position(&root).unwrap();
    assert!(after.next_usn > before.next_usn);
    let dirs = usn::changed_dirs(&root, &before, after.next_usn)
        .unwrap()
        .expect("the journal answers");
    let want = std::fs::canonicalize(&sub).unwrap();
    let want = want
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_lowercase();
    assert!(
        dirs.iter()
            .any(|d| d.to_string_lossy().to_lowercase() == want),
        "{want} not in {dirs:?}"
    );
    // A position from another journal cannot answer.
    let other = usn::Position {
        journal_id: before.journal_id ^ 1,
        ..before
    };
    assert!(
        usn::changed_dirs(&root, &other, after.next_usn)
            .unwrap()
            .is_none()
    );
}
