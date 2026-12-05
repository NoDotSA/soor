//! The SOOR agent: configuration, scanning, backup and restore.

pub mod ads;
pub mod alerts;
pub mod backup;
pub mod cache;
pub mod cli;
pub mod client;
pub mod config;
pub mod daemon;
pub mod db;
pub mod doctor;
pub mod enroll;
mod error;
#[cfg(target_os = "linux")]
mod fdpass;
#[cfg(target_os = "linux")]
pub mod helper;
pub mod hooks;
pub mod keys;
pub mod keystore;
pub use soor_lane as lane;
pub mod limits;
pub mod meta;
pub mod pg;
pub mod rekey;
pub mod remote;
pub mod restore;
pub mod restorefs;
pub mod scan;
pub mod schedule;
pub mod secattr;
pub mod setup;
pub mod state;
pub mod ui;
pub mod update;
#[cfg(windows)]
pub mod usn;
pub mod verify;
#[cfg(windows)]
pub mod vss;
#[cfg(windows)]
pub mod winbeneath;
#[cfg(windows)]
pub mod winrestore;
pub mod winsvc;

pub use error::Error;
