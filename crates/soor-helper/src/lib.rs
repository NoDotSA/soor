//! Privileged helpers for the SOOR agent on Linux.
//!
//! The agent runs as an unprivileged user that can read every file and
//! nothing more. Work that needs more power is done here, in a small
//! separate program started by the service manager:
//!
//! - `journal`: a long-running service holding `CAP_SYS_ADMIN` (filesystem
//!   fanotify marks) and `CAP_DAC_READ_SEARCH` (turning event handles into
//!   paths). It tells the agent which directories changed since a position.
//! - `snapshot`: started per connection; takes LVM, ZFS or Btrfs snapshots
//!   of the filesystems of configured folders and removes them when the
//!   connection closes, also when the agent dies.
//! - `hook`: started per connection; runs the pre and post hooks named in
//!   the configuration as root, and the post hooks if the agent dies.
//! - `restore`: started per connection; creates and changes files for a
//!   restore, as root, only under a target the configuration allows.
//!
//! What a helper may touch comes from the agent's configuration file, read
//! by the helper itself and only when root owns it and nobody else can
//! write it: the agent cannot widen the scope by asking.

pub mod changes;
pub mod events;
pub mod hooks;
pub mod mountinfo;
pub mod proto;
pub mod restore;
pub mod scope;
pub mod snapshot;

#[cfg(target_os = "linux")]
pub mod beneath;
#[cfg(target_os = "linux")]
pub mod journal;
#[cfg(target_os = "linux")]
pub mod sys;

/// Default socket of the change-journal helper.
pub const JOURNAL_SOCKET: &str = "/run/soor/journal.sock";
/// Default socket of the snapshot helper.
pub const SNAPSHOT_SOCKET: &str = "/run/soor/snapshot.sock";
/// Default socket of the hook helper.
pub const HOOK_SOCKET: &str = "/run/soor/hook.sock";
/// Default socket of the restore helper.
pub const RESTORE_SOCKET: &str = "/run/soor/restore.sock";
