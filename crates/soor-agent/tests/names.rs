//! Entry names across systems: the snapshot's system decides how names
//! read, and names from the other system become valid names here.
#![allow(clippy::unwrap_used)]

use std::ffi::OsStr;

use soor_agent::meta::{SourceOs, name_from, safe_component};

#[test]
fn the_source_system_is_recorded_or_guessed() {
    assert_eq!(SourceOs::of_record(1, &[]), SourceOs::Unix);
    assert_eq!(SourceOs::of_record(2, &[]), SourceOs::Windows);
    // Older snapshots: a drive letter means Windows.
    assert_eq!(SourceOs::of_record(0, &["D:/x".into()]), SourceOs::Windows);
    assert_eq!(SourceOs::of_record(0, &["/home/u".into()]), SourceOs::Unix);
    assert_eq!(SourceOs::local().wire(), if cfg!(windows) { 2 } else { 1 });
}

#[test]
fn names_convert_between_systems() {
    let utf16: Vec<u8> = "caf\u{e9}.txt"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let utf8 = "caf\u{e9}.txt".as_bytes();
    assert_eq!(
        name_from(&utf16, SourceOs::Windows).unwrap(),
        "caf\u{e9}.txt"
    );
    assert_eq!(name_from(utf8, SourceOs::Unix).unwrap(), "caf\u{e9}.txt");
    // A broken UTF-16 name (odd length) is refused.
    assert!(name_from(&[0x61, 0, 0x62], SourceOs::Windows).is_none());
    // Characters this system forbids become `_`.
    let other = if cfg!(windows) {
        SourceOs::Unix
    } else {
        SourceOs::Windows
    };
    let odd = safe_component(OsStr::new("a:b?c"), other);
    if cfg!(windows) {
        assert_eq!(odd, "a_b_c");
    } else {
        assert_eq!(odd, "a:b?c");
        assert_eq!(safe_component(OsStr::new("a/b"), other), "a_b");
    }
    // Same system: untouched.
    assert_eq!(safe_component(OsStr::new("a:b"), SourceOs::local()), "a:b");
}
