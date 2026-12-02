//! The SOOR agent: configuration, scanning, backup and restore.

pub mod backup;
pub mod cli;
pub mod client;
pub mod config;
pub mod daemon;
pub mod db;
mod error;
pub mod meta;
pub mod restore;
pub mod scan;
pub mod schedule;
pub mod setup;
pub mod state;

pub use error::Error;
