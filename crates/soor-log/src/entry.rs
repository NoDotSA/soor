//! Log entries: one signed kind-3 chunk each.
//!
//! The chunk's signature (by the DR's node key) is the entry's signature.
//! An entry is valid only in the log of the DR that signed it, and only
//! when read from its stored bytes.

use prost::Message;
use soor_core::signed::{self, Verified};
use soor_core::{ChunkPtr, Kind, NodeKey, Sealed};

use crate::hlc::Hlc;
use crate::pb;

/// Entry type names.
pub mod types {
    pub const CLUSTER_GENESIS: &str = "ClusterGenesis";
    pub const DR_JOINED: &str = "DrJoined";
    pub const DR_REMOVED: &str = "DrRemoved";
    pub const SNAPSHOT_COMMITTED: &str = "SnapshotCommitted";
    pub const SNAPSHOT_DELETED: &str = "SnapshotDeleted";
    pub const GC_COMPLETED: &str = "GcCompleted";
    pub const INDEX_SNAPSHOT: &str = "IndexSnapshot";
    pub const EXPORT_COMPLETED: &str = "ExportCompleted";
    pub const ADMINS_INITIALIZED: &str = "AdminsInitialized";
    pub const ADMIN_ADDED: &str = "AdminAdded";
    pub const ADMIN_REMOVED: &str = "AdminRemoved";
    pub const RECOVERY_KEY_USED: &str = "RecoveryKeyUsed";
    pub const RECOVERY_KEY_ROTATED: &str = "RecoveryKeyRotated";
    pub const SETTING_CHANGED: &str = "SettingChanged";
    pub const RETENTION_SHRINK_APPROVED: &str = "RetentionShrinkApproved";
    pub const QUORUM_MODE_CHANGED: &str = "QuorumModeChanged";
    pub const LEGAL_DELETION: &str = "LegalDeletion";
    pub const SNAPSHOT_REKEYED: &str = "SnapshotRekeyed";
    pub const LICENCE_INSTALLED: &str = "LicenceInstalled";
    pub const LICENCE_RELEASED: &str = "LicenceReleased";
    pub const ROOT_CA_SET: &str = "RootCaSet";
    pub const CERTIFICATE_ISSUED: &str = "CertificateIssued";
    pub const CERTIFICATE_REVOKED: &str = "CertificateRevoked";
    pub const AGENT_APPROVED: &str = "AgentApproved";
    pub const AGENT_REVOKED: &str = "AgentRevoked";
    pub const AGENT_RETIRED: &str = "AgentRetired";
    pub const AGENT_SUCCEEDED: &str = "AgentSucceeded";
    pub const ENROLLMENT_TOKEN_CREATED: &str = "EnrollmentTokenCreated";
    pub const ENROLLMENT_TOKEN_REVOKED: &str = "EnrollmentTokenRevoked";
    pub const REQUEST_CREATED: &str = "RequestCreated";
    pub const REQUEST_APPROVED: &str = "RequestApproved";
    pub const REQUEST_CANCELLED: &str = "RequestCancelled";
    pub const REQUEST_OBJECTED: &str = "RequestObjected";
    pub const REQUEST_EXECUTED: &str = "RequestExecuted";
    pub const RESTORE_VERIFIED: &str = "RestoreVerified";
    pub const KEY_RING_UPDATED: &str = "KeyRingUpdated";
    pub const UPDATE_PUBLISHED: &str = "UpdatePublished";
    pub const MANAGEMENT_APPROVED: &str = "ManagementApproved";
    pub const MANAGEMENT_REVOKED: &str = "ManagementRevoked";
    pub const ALERT_TARGET_CHANGED: &str = "AlertTargetChanged";
    pub const ALERT_SECRET_SHARED: &str = "AlertSecretShared";
    pub const ALERT_RAISED: &str = "AlertRaised";
    pub const USER_ADDED: &str = "UserAdded";
    pub const USER_REMOVED: &str = "UserRemoved";
    pub const USER_ROLE_CHANGED: &str = "UserRoleChanged";
    pub const CATALOGUE_BROWSED: &str = "CatalogueBrowsed";
    pub const RESTORE_STARTED: &str = "RestoreStarted";
    pub const AUDIT_EXPORTED: &str = "AuditExported";
    pub const RESTORE_REQUESTED: &str = "RestoreRequested";
    pub const RESTORE_FINISHED: &str = "RestoreFinished";

    /// Setting keys (unknown keys are kept and ignored).
    pub mod settings {
        pub const TIME_ZONE: &str = "cluster.time_zone";
        pub const CLEANUP_GRACE_HOURS: &str = "cluster.cleanup_grace_hours";
        pub const FORMATS: &str = "cluster.formats";
        pub const LINKS: &str = "cluster.links";
        /// The release version nodes update to (DRs one at a time, then
        /// agents); unset: no pushed updates.
        pub const UPDATE_VERSION: &str = "update.version";
        /// Days between one DR's update and the next (default 7).
        pub const UPDATE_SOAK_DAYS: &str = "update.soak_days";
        /// `dr.<node hex>.immutable`
        pub const IMMUTABLE_SUFFIX: &str = ".immutable";
        /// `dr.<node hex>.address`: where peers reach that DR (host:port).
        pub const ADDRESS_SUFFIX: &str = ".address";
    }

    /// Request bookkeeping types (never the action of a request).
    pub fn is_request(t: &str) -> bool {
        matches!(
            t,
            REQUEST_CREATED
                | REQUEST_APPROVED
                | REQUEST_CANCELLED
                | REQUEST_OBJECTED
                | REQUEST_EXECUTED
        )
    }

    /// Types that change who is in the cluster or who administers it.
    pub fn is_membership(t: &str) -> bool {
        matches!(
            t,
            CLUSTER_GENESIS
                | DR_JOINED
                | DR_REMOVED
                | ADMINS_INITIALIZED
                | ADMIN_ADDED
                | ADMIN_REMOVED
                | RECOVERY_KEY_USED
                | RECOVERY_KEY_ROTATED
                | SETTING_CHANGED
                | RETENTION_SHRINK_APPROVED
                | QUORUM_MODE_CHANGED
                | LEGAL_DELETION
                | SNAPSHOT_REKEYED
                | LICENCE_INSTALLED
                | LICENCE_RELEASED
                | ROOT_CA_SET
                | CERTIFICATE_ISSUED
                | CERTIFICATE_REVOKED
                | AGENT_APPROVED
                | AGENT_REVOKED
                | AGENT_RETIRED
                | AGENT_SUCCEEDED
                | ENROLLMENT_TOKEN_CREATED
                | ENROLLMENT_TOKEN_REVOKED
                | REQUEST_CREATED
                | REQUEST_APPROVED
                | REQUEST_CANCELLED
                | REQUEST_OBJECTED
                | REQUEST_EXECUTED
                | RESTORE_VERIFIED
                | KEY_RING_UPDATED
                | UPDATE_PUBLISHED
                | MANAGEMENT_APPROVED
                | MANAGEMENT_REVOKED
                | ALERT_TARGET_CHANGED
                | ALERT_SECRET_SHARED
                | ALERT_RAISED
                | USER_ADDED
                | USER_REMOVED
                | USER_ROLE_CHANGED
                | RESTORE_REQUESTED
                | RESTORE_STARTED
                | RESTORE_FINISHED
        )
    }
}

impl Entry {
    /// Whether the entry belongs in the control fold: membership, admins,
    /// settings, and admin-signed deletions (a DR's own retention deletions
    /// are informational).
    pub fn is_control(&self) -> bool {
        types::is_membership(&self.kind)
            || (self.kind == types::SNAPSHOT_DELETED && !self.admin_sigs.is_empty())
    }
}

/// Errors reading or writing log entries.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("invalid log chunk: {0}")]
    Chunk(#[from] soor_core::Error),
    #[error("malformed log entry")]
    Malformed,
    #[error("log entry signed by a DR other than the log's owner")]
    WrongSigner,
}

/// A log entry, as written or as verified from its chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub dr_id: [u8; 32],
    pub seq: u64,
    pub hlc: Hlc,
    pub kind: String,
    pub payload: Vec<u8>,
    /// Admin assertions (encoded `AdminAssertion`) authorising the entry.
    pub admin_sigs: Vec<Vec<u8>>,
}

impl Entry {
    fn to_pb(&self) -> pb::LogEntry {
        pb::LogEntry {
            dr_id: self.dr_id.to_vec(),
            seq: self.seq,
            hlc_wall_ms: self.hlc.wall_ms,
            hlc_logical: self.hlc.logical,
            r#type: self.kind.clone(),
            payload: self.payload.clone(),
            admin_sigs: self.admin_sigs.clone(),
        }
    }

    /// Signs the entry as a kind-3 chunk. The key must be the log owner's.
    pub fn seal(&self, key: &NodeKey) -> Result<Sealed, Error> {
        if key.node_id() != self.dr_id {
            return Err(Error::WrongSigner);
        }
        Ok(key.seal_signed(Kind::Log, &self.to_pb().encode_to_vec())?)
    }

    /// Verifies a stored entry: chunk signature, and that the signer owns
    /// the log it claims to be in.
    pub fn open(framed: &[u8]) -> Result<(Self, ChunkPtr), Error> {
        let v: Verified = signed::open_signed(framed)?;
        if v.kind != Kind::Log {
            return Err(Error::Malformed);
        }
        let e = pb::LogEntry::decode(v.payload.as_slice()).map_err(|_| Error::Malformed)?;
        let dr_id: [u8; 32] = e
            .dr_id
            .as_slice()
            .try_into()
            .map_err(|_| Error::Malformed)?;
        if dr_id != v.signer {
            return Err(Error::WrongSigner);
        }
        if e.seq == 0 {
            return Err(Error::Malformed);
        }
        let ptr = ChunkPtr::of_framed(framed)?;
        Ok((
            Self {
                dr_id,
                seq: e.seq,
                hlc: Hlc {
                    wall_ms: e.hlc_wall_ms,
                    logical: e.hlc_logical,
                    node: dr_id,
                },
                kind: e.r#type,
                payload: e.payload,
                admin_sigs: e.admin_sigs,
            },
            ptr,
        ))
    }
}

/// BLAKE3 over sorted 64-byte chunk keys: names a snapshot's manifest in
/// its `SnapshotCommitted` entry.
pub fn manifest_hash<'a>(sorted_keys: impl IntoIterator<Item = &'a [u8; 64]>) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for k in sorted_keys {
        h.update(k);
    }
    *h.finalize().as_bytes()
}
