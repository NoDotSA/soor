//! Postgres: continuous WAL streaming over a physical replication slot,
//! weekly base backups, and point-in-time restore (replay is done by
//! Postgres itself).

pub mod base;
pub mod conn;
pub mod conninfo;
pub mod restore;
pub mod stream;
pub mod tar;
pub mod tree;
pub mod wire;
