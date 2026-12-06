//! Who is in the cluster and who administers it, folded from the control
//! entries of every DR's log in HLC order.
//!
//! - The founding DR's genesis entry names the cluster and its first
//!   member. Until the cluster has admins, a current member DR may add or
//!   remove members on its own.
//! - `AdminsInitialized`, written once by a member DR and signed by the
//!   first admin, names the first admin and the recovery admin key. From
//!   then on every control entry needs an admin signature binding its exact
//!   payload; a DR alone can no longer change membership.
//! - An admin signature is good in the fold if it verifies, comes from a
//!   current admin, authorises this entry type and payload, and the entry
//!   was stamped no later than 5 minutes after the signature expired. The
//!   same signed action applies once, whichever DRs' logs carry it.

use std::collections::{BTreeMap, HashMap, HashSet};

use prost::Message;
use soor_auth::action::{self, Signer, admin_id};
use soor_auth::ca;
use soor_auth::pb::{AdminAssertion, WebAuthnCredential};

use crate::entry::{Entry, Error, types};
use crate::hlc::Hlc;
use crate::pb;

/// Slack between a signature's expiry and the entry carrying it.
pub const SKEW_MS: u64 = 300_000;
/// Delay before a legal deletion is carried out.
pub const LEGAL_DELAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Most snapshots legally deleted per day, cluster-wide.
pub const LEGAL_DAILY_CAP: usize = 10;
/// Delay before turning a DR's immutability off takes effect, outside
/// Quorum mode.
pub const SLOW_TRACK_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// One DR the cluster knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub node: [u8; 32],
    pub public_key: [u8; 32],
    pub address: String,
    pub immutable: bool,
    pub joined: Hlc,
    pub removed: Option<Hlc>,
}

/// One admin the cluster knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admin {
    pub id: [u8; 32],
    pub name: String,
    pub public_key: Option<[u8; 32]>,
    pub passkeys: Vec<WebAuthnCredential>,
    pub added: Hlc,
    pub removed: Option<Hlc>,
}

/// A restore test's result, as a DR logged it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub snapshot_id: Vec<u8>,
    pub level: u32,
    pub ok: bool,
    pub at: Hlc,
    pub files_checked: u64,
    pub failures: u64,
    pub test_machine: String,
    pub problem: String,
}

/// A snapshot's re-sealed copies, as an admin swapped them in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rekey {
    pub root: soor_core::ChunkPtr,
    pub snapshot_record: soor_core::ChunkPtr,
    pub manifest_hash: [u8; 32],
    pub manifest_chunks: u64,
    pub key_id: u32,
    /// The DR holding the staged chunk list.
    pub staged_on: [u8; 32],
    pub at: Hlc,
}

/// The cluster as the control entries describe it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Cluster {
    pub cluster_id: Option<[u8; 16]>,
    pub members: BTreeMap<[u8; 32], Member>,
    pub admins: BTreeMap<[u8; 32], Admin>,
    pub recovery_key: Option<[u8; 32]>,
    pub root_ca: Vec<u8>,
    /// Each current DR's intermediate certificate (DER), by node.
    pub intermediates: BTreeMap<[u8; 32], Vec<u8>>,
    /// Agents admins approved, by node.
    pub agents: BTreeMap<[u8; 32], AgentRecord>,
    /// The latest certificate issued to each agent.
    pub issued: BTreeMap<[u8; 32], Issued>,
    /// Revoked certificates: (node, serial).
    pub revoked: HashSet<([u8; 32], Vec<u8>)>,
    /// Enrollment tokens, by ID.
    pub tokens: BTreeMap<[u8; 16], EnrollmentToken>,
    /// Signed actions already applied (by hash).
    pub applied: HashSet<[u8; 32]>,
    /// Nonces used by applied actions, by requester.
    pub nonces: HashSet<([u8; 32], [u8; 16])>,
    /// Highest signature counter seen per passkey.
    pub counters: HashMap<Vec<u8>, u32>,
    /// Admin-controlled settings in force.
    pub settings: BTreeMap<String, String>,
    /// Snapshots admins deleted, and when.
    pub deletions: BTreeMap<[u8; 16], Hlc>,
    /// The latest restore test of each agent.
    pub verified: BTreeMap<[u8; 32], Verified>,
    /// Retention shrinks admins approved, by (agent, series).
    pub retention_approvals:
        BTreeMap<([u8; 32], [u8; 16]), soor_core::catalogue::pb::RetentionPolicy>,
    /// When an admin turned a DR's immutability off (effective after the
    /// slow-track period).
    pub immutable_off: BTreeMap<[u8; 32], Hlc>,
    /// Legal deletions: snapshot, when it takes effect, its reference.
    pub legal: BTreeMap<[u8; 16], (u64, String)>,
    /// Snapshots swapped to re-sealed copies (the latest swap of each).
    pub rekeys: BTreeMap<[u8; 16], Rekey>,
    /// When each legally deleted snapshot was asked for (for the cap).
    legal_times: Vec<u64>,
    /// The licence in force, if one was installed.
    pub licence: Option<InstalledLicence>,
    /// The published key file (none until an admin publishes it).
    pub key_ring: Option<KeyRingState>,
    /// Webhook targets, by ID.
    pub alert_targets: BTreeMap<String, AlertTarget>,
    /// The latest alerts, oldest first (at most `RECENT_ALERTS`).
    pub alerts: std::collections::VecDeque<Alert>,
    /// Restores admins requested, by ID.
    pub restores: BTreeMap<[u8; 16], RestoreJob>,
    /// Dashboard users, by ID.
    pub users: BTreeMap<[u8; 16], User>,
    /// Approved management servers.
    pub managements: BTreeMap<[u8; 32], Management>,
    /// Published release binaries, by (component, platform, version).
    pub updates: BTreeMap<(String, String, String), Publication>,
    /// Quorum mode, when on.
    pub quorum: Option<Quorum>,
    /// Requests, by ID.
    pub requests: BTreeMap<[u8; 16], Request>,
    /// While a request is carried out: its requester (no new signature is
    /// needed for its action).
    executing: Option<[u8; 32]>,
}

/// An approved agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentRecord {
    pub node: [u8; 32],
    pub public_key: [u8; 32],
    pub hostname: String,
    pub approved: Hlc,
    pub revoked: Option<Hlc>,
    /// The first agent of its line (itself, or the predecessor's lineage
    /// for a successor): snapshot history and retention are per lineage.
    pub lineage: [u8; 32],
    /// Retired, and whether its snapshots are kept until an admin decides.
    pub retired: Option<(Hlc, bool)>,
    /// The enrollment token it was approved with.
    pub token: Option<[u8; 16]>,
}

/// An enrollment token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentToken {
    pub id: [u8; 16],
    pub public_key: [u8; 32],
    pub max_uses: u32,
    pub expires_ms: u64,
    pub name: String,
    pub revoked: bool,
    /// Uses by the DR that wrote them.
    pub uses: BTreeMap<[u8; 32], u32>,
}

impl EnrollmentToken {
    pub fn total_uses(&self) -> u32 {
        self.uses.values().sum()
    }

    /// Whether `dr` may still admit an agent with it at `now_ms`.
    pub fn usable_by(&self, dr: &[u8; 32], now_ms: u64) -> bool {
        !self.revoked
            && now_ms < self.expires_ms
            && self.uses.get(dr).copied().unwrap_or(0) < self.max_uses
            && self.total_uses() < self.max_uses
    }
}

/// A certificate a DR issued to an agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issued {
    pub certificate: Vec<u8>,
    pub serial: Vec<u8>,
    pub not_after_ms: u64,
    /// The DR that issued it.
    pub by: [u8; 32],
}

/// An installed licence.
#[derive(Clone, Debug, PartialEq)]
pub struct InstalledLicence {
    pub licence: soor_auth::pb::Licence,
    /// The vendor file, as installed.
    pub file: Vec<u8>,
    /// Released to move to another cluster: no new agent approvals.
    pub released: bool,
}

/// Quorum mode settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quorum {
    pub slow_track_ms: u64,
    /// Never below the default formula.
    pub required_approvals: u32,
}

/// The repository's published key file and the keys added since.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyRingState {
    /// master_key_id of the key file.
    pub repository: [u8; 32],
    pub key_file: Vec<u8>,
    pub current_key_id: u32,
    /// Per added key: its reason and the copies sealed to each agent.
    pub added: BTreeMap<u32, (u32, SealedCopies)>,
}

/// A webhook alerts go to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertTarget {
    pub id: String,
    pub url: String,
    pub secret_hash: [u8; 32],
    /// The secret, sealed to each DR that holds it.
    pub secrets: BTreeMap<[u8; 32], Vec<u8>>,
    pub quiet_hours: String,
    pub min_severity: u32,
}

/// An alert as the log has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alert {
    pub event_id: [u8; 16],
    pub kind: String,
    pub severity: u32,
    pub source: [u8; 32],
    pub source_name: String,
    pub summary: String,
    pub details: String,
    pub cluster_wide: bool,
    /// Delivered before it reached the log (an agent's own webhook).
    pub delivered: bool,
    /// The DR that wrote it, and when.
    pub writer: [u8; 32],
    pub at: Hlc,
}

/// Alerts kept in the fold (older ones stay in the log).
pub const RECENT_ALERTS: usize = 2000;

/// Dashboard roles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Viewer = 1,
    Auditor = 2,
    Admin = 3,
}

impl Role {
    pub fn from_wire(r: u32) -> Option<Self> {
        match r {
            1 => Some(Self::Viewer),
            2 => Some(Self::Auditor),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Auditor => "auditor",
            Self::Admin => "admin",
        }
    }
}

/// A dashboard user (viewers and auditors; admins are `Admin`s).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub id: [u8; 16],
    pub name: String,
    pub role: Role,
    pub passkeys: Vec<WebAuthnCredential>,
    pub removed: Option<Hlc>,
}

/// Who may sign in: current users and admins with passkeys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    /// A user ID (16 bytes) or an admin ID (32).
    pub id: Vec<u8>,
    pub name: String,
    pub role: Role,
    pub passkeys: Vec<WebAuthnCredential>,
}

/// Where a requested restore stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreState {
    Requested,
    Running,
    Finished {
        ok: bool,
        restored: u64,
        failed: u64,
        message: String,
    },
}

/// A restore admins asked a machine to carry out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreJob {
    pub id: [u8; 16],
    pub agent: [u8; 32],
    pub snapshot_id: Vec<u8>,
    pub paths: Vec<String>,
    pub target: String,
    pub existing: String,
    pub requested_by: [u8; 32],
    pub requested: Hlc,
    pub state: RestoreState,
}

/// A management server admins approved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Management {
    pub node: [u8; 32],
    pub public_key: [u8; 32],
    pub name: String,
    pub approved: Hlc,
    pub revoked: Option<Hlc>,
}

/// A published release binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Publication {
    pub component: String,
    pub version: String,
    pub platform: String,
    pub blake3: [u8; 32],
    pub size: u64,
    pub signature: String,
}

/// A key's copies sealed to each agent, by node ID.
pub type SealedCopies = BTreeMap<[u8; 32], Vec<u8>>;

/// Free tier: agents and DRs a cluster may have without a licence.
pub const FREE_AGENTS: u32 = 3;
pub const FREE_DRS: u32 = 2;

/// What the licence allows at a given time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The licence in force (valid or in grace), if any.
    pub standing: Option<soor_auth::licence::Standing>,
    pub max_agents: u32,
    /// `None`: no limit (DRs are free with a licence).
    pub max_drs: Option<u32>,
    /// Whether Quorum mode may be switched on.
    pub quorum_mode: bool,
}

/// Where a request stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestState {
    Pending,
    Executed(Hlc),
    Cancelled(Hlc),
    Expired,
    /// Approved or due, but its action no longer applies.
    Failed(String),
}

/// A request to carry out an action once approved or after the slow track.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub id: [u8; 16],
    pub requester: [u8; 32],
    pub kind: String,
    pub payload: Vec<u8>,
    pub reason: String,
    /// The admin it would remove, who may object but not vote or cancel.
    pub target: Option<[u8; 32]>,
    pub created: Hlc,
    pub deadline_ms: u64,
    pub expires_ms: u64,
    /// Made with the recovery key: slow track only.
    pub slow_only: bool,
    pub approvals: HashSet<[u8; 32]>,
    pub objections: Vec<([u8; 32], String)>,
    /// DRs whose clock passed the deadline (they wrote RequestExecuted).
    pub past_deadline: HashSet<[u8; 32]>,
    pub state: RequestState,
}

/// What an applied signature used (recorded by the fold).
struct Used {
    hash: [u8; 32],
    nonce: ([u8; 32], [u8; 16]),
    counter: Option<(Vec<u8>, u32)>,
}

/// Why a control entry was not applied (it is kept in the log anyway).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("the cluster already has a genesis entry")]
    SecondGenesis,
    #[error("genesis must name its own signer as founder")]
    BadGenesis,
    #[error("only a current member may change membership")]
    NotAMember,
    #[error("the cluster already has admins")]
    AlreadyInitialized,
    #[error("this needs a valid signature of a current admin")]
    NeedsAdmin,
    #[error("this signed action was already applied")]
    Duplicate,
    #[error("the cluster cannot be left without admins")]
    LastAdmin,
    #[error("in Quorum mode this needs an approved request")]
    NeedsQuorum,
    #[error("Quorum mode needs at least 3 admins")]
    TooFewAdmins,
    #[error("no such pending request, or not allowed on it")]
    BadRequest,
    #[error("more than 10 snapshots legally deleted within a day")]
    OverCap,
    #[error("the licence is not valid for this cluster")]
    BadLicence,
    #[error("{0}")]
    LicenceLimit(String),
    #[error("certificate refused: {0}")]
    BadCertificate(String),
    #[error("the agent is not approved, or was revoked")]
    NotApproved,
    #[error("the enrollment token is unknown, revoked, expired, used up or its signature is wrong")]
    BadToken,
    #[error(
        "the key ring update does not follow the published key ring (another repository, or not the next key ID)"
    )]
    KeyRing,
    #[error("the update is not signed by the SOOR release key for what it names")]
    BadRelease,
    #[error("malformed control entry")]
    Malformed,
}

fn node_of(n: Option<&soor_core::catalogue::pb::NodeId>) -> Result<[u8; 32], Refused> {
    n.and_then(|n| n.id.as_slice().try_into().ok())
        .ok_or(Refused::Malformed)
}

fn bad_cert(e: soor_auth::Error) -> Refused {
    Refused::BadCertificate(e.to_string())
}

fn key32(b: &[u8]) -> Result<[u8; 32], Refused> {
    b.try_into().map_err(|_| Refused::Malformed)
}

/// Decodes 64 hex characters into `out`.
fn hex_into(s: &str, out: &mut [u8; 32]) -> bool {
    if s.len() != 64 {
        return false;
    }
    for (i, b) in out.iter_mut().enumerate() {
        match s
            .get(i * 2..i * 2 + 2)
            .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            Some(v) => *b = v,
            None => return false,
        }
    }
    true
}

/// Node ID of an Ed25519 public key.
fn node_id_of(public_key: &[u8; 32]) -> [u8; 32] {
    *blake3::hash(public_key).as_bytes()
}

/// Who may have signed an entry.
enum By<'a> {
    /// A current admin.
    Admin,
    /// Exactly this key (first admin, recovery key).
    Key(&'a [u8; 32]),
}

impl Cluster {
    /// What the licence allows at `now_ms`: a valid licence, or one within
    /// its grace period, sets the agent limit (DRs are then free); without
    /// one (none, released, or past grace) the free tier applies.
    pub fn limits(&self, now_ms: u64) -> Limits {
        let free = Limits {
            standing: None,
            max_agents: FREE_AGENTS,
            max_drs: Some(FREE_DRS),
            quorum_mode: false,
        };
        let Some(l) = self.licence.as_ref().filter(|l| !l.released) else {
            return free;
        };
        let standing = soor_auth::licence::standing(&l.licence, now_ms);
        if standing == soor_auth::licence::Standing::Expired {
            return free;
        }
        let quorum_feature = l.licence.features.iter().find_map(|f| {
            (f.name == "quorum_mode").then_some(match f.value {
                Some(soor_auth::pb::feature::Value::Flag(b)) => b,
                _ => true,
            })
        });
        Limits {
            standing: Some(standing),
            max_agents: l.licence.max_agents,
            max_drs: None,
            quorum_mode: quorum_feature.unwrap_or(true),
        }
    }

    /// Agents counting toward the licence: approved and not revoked or
    /// retired (a successor replaces its predecessor, which is retired).
    pub fn agents_in_use(&self) -> u32 {
        let n = self.agents.values().filter(|a| a.revoked.is_none()).count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    fn check_agent_limit(&self, now_ms: u64) -> Result<(), Refused> {
        let l = self.limits(now_ms);
        let used = self.agents_in_use();
        if used >= l.max_agents {
            return Err(Refused::LicenceLimit(if l.standing.is_some() {
                format!(
                    "{used} agents in use, the licence allows {}: retire agents or install a larger licence",
                    l.max_agents
                )
            } else {
                format!(
                    "{used} agents in use, the free tier allows {}: install a licence",
                    l.max_agents
                )
            }));
        }
        Ok(())
    }

    fn check_dr_limit(&self, now_ms: u64) -> Result<(), Refused> {
        let l = self.limits(now_ms);
        let used = u32::try_from(self.current().count()).unwrap_or(u32::MAX);
        match l.max_drs {
            Some(max) if used >= max => Err(Refused::LicenceLimit(format!(
                "{used} DRs in the cluster, the free tier allows {max}: install a licence"
            ))),
            _ => Ok(()),
        }
    }

    /// Whether one more agent may be approved at `now_ms` (for a clear
    /// answer before an approval is written).
    pub fn may_approve_agent(&self, now_ms: u64) -> Result<(), Refused> {
        if self.licence.as_ref().is_some_and(|l| l.released) {
            return Err(Refused::BadLicence);
        }
        self.check_agent_limit(now_ms)
    }

    /// Whether one more DR may join at `now_ms`.
    pub fn may_join_dr(&self, now_ms: u64) -> Result<(), Refused> {
        self.check_dr_limit(now_ms)
    }

    /// Everyone who may sign in to a dashboard: current admins with
    /// passkeys (role admin) and current users.
    pub fn principals(&self) -> Vec<Principal> {
        let mut v: Vec<Principal> = self
            .current_admins()
            .filter(|a| !a.passkeys.is_empty())
            .map(|a| Principal {
                id: a.id.to_vec(),
                name: a.name.clone(),
                role: Role::Admin,
                passkeys: a.passkeys.clone(),
            })
            .collect();
        v.extend(
            self.users
                .values()
                .filter(|u| u.removed.is_none())
                .map(|u| Principal {
                    id: u.id.to_vec(),
                    name: u.name.clone(),
                    role: u.role,
                    passkeys: u.passkeys.clone(),
                }),
        );
        v
    }

    /// Whether `node` is an approved, not revoked, management server.
    pub fn is_management(&self, node: &[u8; 32]) -> bool {
        self.managements
            .get(node)
            .is_some_and(|m| m.revoked.is_none())
    }

    /// Whether `node` is a member now.
    pub fn is_member(&self, node: &[u8; 32]) -> bool {
        self.members.get(node).is_some_and(|m| m.removed.is_none())
    }

    /// Current members.
    pub fn current(&self) -> impl Iterator<Item = &Member> {
        self.members.values().filter(|m| m.removed.is_none())
    }

    /// Whether the cluster has admins (control entries need their signatures).
    pub fn has_admins(&self) -> bool {
        !self.admins.is_empty()
    }

    /// Whether DR `node` is immutable at `now_ms`.
    pub fn is_immutable(&self, node: &[u8; 32], now_ms: u64) -> bool {
        let Some(m) = self.members.get(node) else {
            return false;
        };
        m.immutable
            && !self
                .immutable_off
                .get(node)
                .is_some_and(|h| now_ms >= h.wall_ms.saturating_add(self.slow_track_ms()))
    }

    /// Current admins.
    pub fn current_admins(&self) -> impl Iterator<Item = &Admin> {
        self.admins.values().filter(|a| a.removed.is_none())
    }

    pub fn is_admin(&self, id: &[u8; 32]) -> bool {
        self.admins.get(id).is_some_and(|a| a.removed.is_none())
    }

    /// A current admin's registered passkey.
    pub fn passkey(&self, credential_id: &[u8]) -> Option<WebAuthnCredential> {
        self.current_admins()
            .flat_map(|a| a.passkeys.iter())
            .find(|c| c.credential_id == credential_id)
            .cloned()
    }

    fn passkey_owner(&self, credential_id: &[u8]) -> Option<[u8; 32]> {
        self.current_admins()
            .find(|a| a.passkeys.iter().any(|c| c.credential_id == credential_id))
            .map(|a| a.id)
    }

    /// The admin (or key) that authorised `e`, checking every rule of the
    /// fold; records the action as applied by the caller on success.
    fn authorised(&self, e: &Entry, by: By<'_>) -> Result<([u8; 32], Used), Refused> {
        if let Some(requester) = self.executing {
            return Ok((
                requester,
                Used {
                    hash: *blake3::hash(&e.payload).as_bytes(),
                    nonce: (requester, [0; 16]),
                    counter: None,
                },
            ));
        }
        let mut duplicate = false;
        for raw in &e.admin_sigs {
            let Ok(a) = AdminAssertion::decode(raw.as_slice()) else {
                continue;
            };
            let Ok(v) = action::verify(&a, |id| self.passkey(id)) else {
                continue;
            };
            if !v.action.authorises(&e.kind, &e.payload)
                || e.hlc.wall_ms > v.action.not_after_ms.saturating_add(SKEW_MS)
            {
                continue;
            }
            let signer = match (&v.signer, &by) {
                (Signer::Key { public_key }, By::Key(k)) if public_key == *k => {
                    admin_id(public_key)
                }
                (Signer::Key { public_key }, By::Admin) => {
                    let id = admin_id(public_key);
                    let ok = self.admins.get(&id).is_some_and(|ad| {
                        ad.removed.is_none() && ad.public_key == Some(*public_key)
                    });
                    if !ok {
                        continue;
                    }
                    id
                }
                (Signer::Passkey { credential_id, .. }, By::Admin) => {
                    match self.passkey_owner(credential_id) {
                        Some(owner) if owner == v.action.requester => owner,
                        _ => continue,
                    }
                }
                _ => continue,
            };
            let hash = v.action.hash();
            if self.applied.contains(&hash) {
                duplicate = true;
                continue;
            }
            let counter = match &v.signer {
                Signer::Passkey {
                    credential_id,
                    sign_count,
                } => Some((credential_id.clone(), *sign_count)),
                Signer::Key { .. } => None,
            };
            return Ok((
                signer,
                Used {
                    hash,
                    nonce: (v.action.requester, v.action.nonce),
                    counter,
                },
            ));
        }
        Err(if duplicate {
            Refused::Duplicate
        } else {
            Refused::NeedsAdmin
        })
    }

    /// Who may change membership: before admins, the writing member DR;
    /// after, an admin signature. Returns the action to record, if any.
    fn membership_authority(&self, e: &Entry) -> Result<Option<Used>, Refused> {
        if self.has_admins() {
            Ok(Some(self.authorised(e, By::Admin)?.1))
        } else if self.is_member(&e.dr_id) {
            Ok(None)
        } else {
            Err(Refused::NotAMember)
        }
    }

    fn record(&mut self, used: Option<Used>) {
        if let Some(u) = used {
            self.applied.insert(u.hash);
            self.nonces.insert(u.nonce);
            if let Some((cred, n)) = u.counter {
                let c = self.counters.entry(cred).or_insert(0);
                *c = (*c).max(n);
            }
        }
    }

    /// Admission check of a signed action a DR is about to log: fresh on
    /// its clock, nonce never used, passkey counter not going back.
    pub fn admissible(&self, a: &soor_auth::action::Verified, now_ms: u64) -> Result<(), String> {
        a.action.check_fresh(now_ms).map_err(|e| e.to_string())?;
        if self.nonces.contains(&(a.action.requester, a.action.nonce)) {
            return Err("this signed action was already used".into());
        }
        if let Signer::Passkey {
            credential_id,
            sign_count,
        } = &a.signer
            && *sign_count != 0
            && self
                .counters
                .get(credential_id)
                .is_some_and(|seen| sign_count <= seen)
        {
            return Err("the passkey's signature counter went back (cloned key?)".into());
        }
        Ok(())
    }

    /// Applies one entry; entries must come in HLC order. Entries of other
    /// types are ignored. Afterwards, requests that became due run.
    pub fn apply(&mut self, e: &Entry) -> Result<(), Refused> {
        let r = self.apply_one(e);
        self.settle(e);
        r
    }

    fn apply_one(&mut self, e: &Entry) -> Result<(), Refused> {
        match e.kind.as_str() {
            types::REQUEST_CREATED
            | types::REQUEST_APPROVED
            | types::REQUEST_CANCELLED
            | types::REQUEST_OBJECTED
            | types::REQUEST_EXECUTED => return self.apply_request(e),
            // Only through a request.
            types::QUORUM_MODE_CHANGED if self.executing.is_none() => {
                return Err(Refused::NeedsQuorum);
            }
            k if self.executing.is_none()
                && self.quorum.is_some()
                && self.is_quorum_action(k, &e.payload) =>
            {
                return Err(Refused::NeedsQuorum);
            }
            _ => {}
        }
        self.apply_direct(e)
    }

    fn apply_direct(&mut self, e: &Entry) -> Result<(), Refused> {
        match e.kind.as_str() {
            types::CLUSTER_GENESIS => {
                if self.cluster_id.is_some() {
                    return Err(Refused::SecondGenesis);
                }
                let g = pb::ClusterGenesis::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let founder = node_of(g.founder.as_ref())?;
                let public_key = key32(&g.founder_public_key)?;
                if founder != e.dr_id || node_id_of(&public_key) != founder {
                    return Err(Refused::BadGenesis);
                }
                self.cluster_id = Some(
                    g.cluster_id
                        .as_slice()
                        .try_into()
                        .map_err(|_| Refused::Malformed)?,
                );
                self.members.insert(
                    founder,
                    Member {
                        node: founder,
                        public_key,
                        address: g.founder_address,
                        immutable: g.founder_immutable,
                        joined: e.hlc,
                        removed: None,
                    },
                );
                Ok(())
            }
            types::DR_JOINED => {
                let j =
                    pb::DrJoined::decode(e.payload.as_slice()).map_err(|_| Refused::Malformed)?;
                let node = node_of(j.node.as_ref())?;
                let public_key = key32(&j.public_key)?;
                if node_id_of(&public_key) != node {
                    return Err(Refused::Malformed);
                }
                let used = self.membership_authority(e)?;
                if !self.is_member(&node) {
                    self.check_dr_limit(e.hlc.wall_ms)?;
                }
                self.record(used);
                self.members.insert(
                    node,
                    Member {
                        node,
                        public_key,
                        address: j.address,
                        immutable: j.immutable,
                        joined: e.hlc,
                        removed: None,
                    },
                );
                Ok(())
            }
            types::DR_REMOVED => {
                let r =
                    pb::DrRemoved::decode(e.payload.as_slice()).map_err(|_| Refused::Malformed)?;
                let node = node_of(r.node.as_ref())?;
                let used = self.membership_authority(e)?;
                self.record(used);
                if let Some(m) = self.members.get_mut(&node)
                    && m.removed.is_none()
                {
                    m.removed = Some(e.hlc);
                }
                // Its intermediate is revoked with it.
                self.intermediates.remove(&node);
                Ok(())
            }
            types::ROOT_CA_SET => {
                let r =
                    pb::RootCaSet::decode(e.payload.as_slice()).map_err(|_| Refused::Malformed)?;
                let now = e.hlc.wall_ms;
                ca::check_root(&r.root_ca_certificate, now).map_err(bad_cert)?;
                let mut inter = BTreeMap::new();
                for der in &r.intermediates {
                    let node = self.intermediate_node(der, &r.root_ca_certificate, now)?;
                    if inter.insert(node, der.clone()).is_some() {
                        return Err(Refused::BadCertificate(
                            "two intermediates for one DR".into(),
                        ));
                    }
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                self.root_ca = r.root_ca_certificate;
                self.intermediates = inter;
                Ok(())
            }
            types::CERTIFICATE_ISSUED => {
                let c = pb::CertificateIssued::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let node = node_of(c.node.as_ref())?;
                let now = e.hlc.wall_ms;
                if self.root_ca.is_empty() {
                    return Err(Refused::BadCertificate("the cluster has no CA".into()));
                }
                if e.admin_sigs.is_empty() {
                    // An agent's certificate, issued by the writing DR.
                    let by = e.dr_id;
                    if !self.is_member(&by) {
                        return Err(Refused::NotAMember);
                    }
                    let inter = self.intermediates.get(&by).ok_or_else(|| {
                        Refused::BadCertificate("the DR has no intermediate".into())
                    })?;
                    let (leaf, _) = ca::check_chain(&c.certificate, inter, &self.root_ca, now)
                        .map_err(bad_cert)?;
                    let agent = self.approved_agent(&node).ok_or(Refused::NotApproved)?;
                    if agent.public_key != leaf.public_key {
                        return Err(Refused::BadCertificate("not the approved agent key".into()));
                    }
                    self.issued.insert(
                        node,
                        Issued {
                            certificate: c.certificate,
                            serial: leaf.serial,
                            not_after_ms: leaf.not_after_ms,
                            by,
                        },
                    );
                    return Ok(());
                }
                let got = self.intermediate_node(&c.certificate, &self.root_ca, now)?;
                if got != node {
                    return Err(Refused::Malformed);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                self.intermediates.insert(node, c.certificate);
                Ok(())
            }
            types::CERTIFICATE_REVOKED => {
                let r = pb::CertificateRevoked::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let node = node_of(r.node.as_ref())?;
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                if self
                    .intermediates
                    .get(&node)
                    .is_some_and(|der| ca::info(der).is_ok_and(|i| i.serial == r.serial))
                {
                    self.intermediates.remove(&node);
                }
                self.revoked.insert((node, r.serial));
                Ok(())
            }
            types::AGENT_APPROVED => {
                let a = pb::AgentApproved::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let node = node_of(a.node.as_ref())?;
                let public_key = key32(&a.public_key)?;
                if node_id_of(&public_key) != node {
                    return Err(Refused::Malformed);
                }
                if self.licence.as_ref().is_some_and(|l| l.released) {
                    return Err(Refused::BadLicence);
                }
                // A new agent, or a revoked one coming back, adds one.
                if self.agents.get(&node).is_none_or(|r| r.revoked.is_some()) {
                    self.check_agent_limit(e.hlc.wall_ms)?;
                }
                let token = if e.admin_sigs.is_empty() && !a.token_id.is_empty() {
                    // With a token: written by the DR the agent enrolled
                    // with, proven by the token key's signature.
                    let id: [u8; 16] = a
                        .token_id
                        .as_slice()
                        .try_into()
                        .map_err(|_| Refused::Malformed)?;
                    if !self.is_member(&e.dr_id) {
                        return Err(Refused::NotAMember);
                    }
                    // Only new agents: a revoked or retired one never comes
                    // back with a token (an admin may re-approve it).
                    if self.agents.contains_key(&node) {
                        return Err(Refused::BadToken);
                    }
                    let t = self.tokens.get(&id).ok_or(Refused::BadToken)?;
                    // Each DR counts its own uses (they cannot be counted
                    // exactly across DRs): at most max_uses per DR.
                    if t.revoked
                        || e.hlc.wall_ms >= t.expires_ms
                        || t.uses.get(&e.dr_id).copied().unwrap_or(0) >= t.max_uses
                    {
                        return Err(Refused::BadToken);
                    }
                    soor_auth::token::verify(&t.public_key, &id, &public_key, &a.token_signature)
                        .map_err(|_| Refused::BadToken)?;
                    if let Some(t) = self.tokens.get_mut(&id) {
                        *t.uses.entry(e.dr_id).or_insert(0) += 1;
                    }
                    Some(id)
                } else {
                    let used = self.authorised(e, By::Admin)?.1;
                    self.record(Some(used));
                    None
                };
                let lineage = self.agents.get(&node).map_or(node, |r| r.lineage);
                self.agents.insert(
                    node,
                    AgentRecord {
                        node,
                        public_key,
                        hostname: a.hostname,
                        approved: e.hlc,
                        revoked: None,
                        lineage,
                        retired: None,
                        token,
                    },
                );
                Ok(())
            }
            types::ENROLLMENT_TOKEN_CREATED => {
                let t = pb::EnrollmentTokenCreated::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let id: [u8; 16] = t
                    .token_id
                    .as_slice()
                    .try_into()
                    .map_err(|_| Refused::Malformed)?;
                let public_key = key32(&t.public_key)?;
                if t.max_uses == 0 || self.tokens.contains_key(&id) {
                    return Err(Refused::BadToken);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                self.tokens.insert(
                    id,
                    EnrollmentToken {
                        id,
                        public_key,
                        max_uses: t.max_uses,
                        expires_ms: t.expires_ms,
                        name: t.name,
                        revoked: false,
                        uses: BTreeMap::new(),
                    },
                );
                Ok(())
            }
            types::ENROLLMENT_TOKEN_REVOKED => {
                let r = pb::EnrollmentTokenRevoked::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let id: [u8; 16] = r
                    .token_id
                    .as_slice()
                    .try_into()
                    .map_err(|_| Refused::Malformed)?;
                if !self.tokens.contains_key(&id) {
                    return Err(Refused::BadToken);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                if let Some(t) = self.tokens.get_mut(&id) {
                    t.revoked = true;
                }
                Ok(())
            }
            types::AGENT_RETIRED => {
                let r = pb::AgentRetired::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let node = node_of(r.node.as_ref())?;
                if !self.agents.contains_key(&node) {
                    return Err(Refused::NotApproved);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                if let Some(a) = self.agents.get_mut(&node) {
                    a.revoked.get_or_insert(e.hlc);
                    a.retired = Some((e.hlc, r.keep_snapshots));
                }
                Ok(())
            }
            types::AGENT_SUCCEEDED => {
                let s = pb::AgentSucceeded::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let old = node_of(s.old_node.as_ref())?;
                let node = node_of(s.node.as_ref())?;
                let public_key = key32(&s.public_key)?;
                if node_id_of(&public_key) != node || old == node {
                    return Err(Refused::Malformed);
                }
                if self.licence.as_ref().is_some_and(|l| l.released) {
                    return Err(Refused::BadLicence);
                }
                let lineage = self
                    .agents
                    .get(&old)
                    .map(|a| a.lineage)
                    .ok_or(Refused::NotApproved)?;
                if self.agents.contains_key(&node) {
                    return Err(Refused::Malformed);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                if let Some(a) = self.agents.get_mut(&old) {
                    a.revoked.get_or_insert(e.hlc);
                    // Its history continues in the successor.
                    a.retired = Some((e.hlc, false));
                }
                self.agents.insert(
                    node,
                    AgentRecord {
                        node,
                        public_key,
                        hostname: s.hostname,
                        approved: e.hlc,
                        revoked: None,
                        lineage,
                        retired: None,
                        token: None,
                    },
                );
                Ok(())
            }
            types::AGENT_REVOKED => {
                let r = pb::AgentRevoked::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let node = node_of(r.node.as_ref())?;
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                if let Some(a) = self.agents.get_mut(&node)
                    && a.revoked.is_none()
                {
                    a.revoked = Some(e.hlc);
                }
                Ok(())
            }
            types::ADMINS_INITIALIZED => {
                if self.has_admins() {
                    return Err(Refused::AlreadyInitialized);
                }
                if !self.is_member(&e.dr_id) {
                    return Err(Refused::NotAMember);
                }
                let i = pb::AdminsInitialized::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let first = key32(&i.first_admin_public_key)?;
                let recovery = key32(&i.recovery_public_key)?;
                let (id, used) = self.authorised(e, By::Key(&first))?;
                self.record(Some(used));
                self.admins.insert(
                    id,
                    Admin {
                        id,
                        name: i.first_admin_name,
                        public_key: Some(first),
                        passkeys: Vec::new(),
                        added: e.hlc,
                        removed: None,
                    },
                );
                if !i.root_ca_certificate.is_empty() {
                    ca::check_root(&i.root_ca_certificate, e.hlc.wall_ms).map_err(bad_cert)?;
                }
                self.recovery_key = Some(recovery);
                self.root_ca = i.root_ca_certificate;
                Ok(())
            }
            types::ADMIN_ADDED | types::RECOVERY_KEY_USED => {
                let add =
                    pb::AdminAdded::decode(e.payload.as_slice()).map_err(|_| Refused::Malformed)?;
                let id = key32(&add.admin_id)?;
                let public_key = if add.public_key.is_empty() {
                    None
                } else {
                    let pk = key32(&add.public_key)?;
                    if admin_id(&pk) != id {
                        return Err(Refused::Malformed);
                    }
                    Some(pk)
                };
                let passkeys = add
                    .passkeys
                    .iter()
                    .map(|p| WebAuthnCredential::decode(p.as_slice()))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| Refused::Malformed)?;
                if public_key.is_none() && passkeys.is_empty() {
                    return Err(Refused::Malformed);
                }
                let used = if e.kind == types::RECOVERY_KEY_USED {
                    let rk = self.recovery_key.ok_or(Refused::NeedsAdmin)?;
                    self.authorised(e, By::Key(&rk))?.1
                } else {
                    self.authorised(e, By::Admin)?.1
                };
                self.record(Some(used));
                self.admins.insert(
                    id,
                    Admin {
                        id,
                        name: add.name,
                        public_key,
                        passkeys,
                        added: e.hlc,
                        removed: None,
                    },
                );
                Ok(())
            }
            types::ADMIN_REMOVED => {
                let r = pb::AdminRemoved::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let id = key32(&r.admin_id)?;
                let used = self.authorised(e, By::Admin)?.1;
                let floor = if self.quorum.is_some() { 3 } else { 1 };
                if self.is_admin(&id) && self.current_admins().count() <= floor {
                    return Err(Refused::LastAdmin);
                }
                self.record(Some(used));
                if let Some(a) = self.admins.get_mut(&id)
                    && a.removed.is_none()
                {
                    a.removed = Some(e.hlc);
                }
                Ok(())
            }
            types::SETTING_CHANGED => {
                let s = pb::SettingChanged::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let node_key = |suffix: &str| {
                    s.key
                        .strip_prefix("dr.")
                        .and_then(|k| k.strip_suffix(suffix))
                        .map(|h| {
                            let mut id = [0u8; 32];
                            hex_into(h, &mut id).then_some(id)
                        })
                };
                let immutable_of = node_key(types::settings::IMMUTABLE_SUFFIX);
                let address_of = node_key(types::settings::ADDRESS_SUFFIX);
                let used = self.authorised(e, By::Admin)?.1;
                // Where peers reach a DR (it moved to another host or port).
                if let Some(target) = address_of {
                    let node = target.ok_or(Refused::Malformed)?;
                    let valid = s.value.rsplit_once(':').is_some_and(|(h, p)| {
                        !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p != 0)
                    });
                    if !valid {
                        return Err(Refused::Malformed);
                    }
                    let m = self.members.get_mut(&node).ok_or(Refused::Malformed)?;
                    m.address = s.value;
                    self.record(Some(used));
                    return Ok(());
                }
                match immutable_of {
                    // Immutability is chosen at join and only turned off.
                    Some(Some(node)) if s.value == "false" => {
                        self.record(Some(used));
                        self.immutable_off.entry(node).or_insert(e.hlc);
                    }
                    Some(_) => return Err(Refused::Malformed),
                    None => {
                        self.record(Some(used));
                        self.settings.insert(s.key, s.value);
                    }
                }
                Ok(())
            }
            types::SNAPSHOT_DELETED => {
                let d = pb::SnapshotDeleted::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let id: [u8; 16] = d
                    .snapshot_id
                    .as_slice()
                    .try_into()
                    .map_err(|_| Refused::Malformed)?;
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                self.deletions.entry(id).or_insert(e.hlc);
                Ok(())
            }
            types::RETENTION_SHRINK_APPROVED => {
                let r = pb::RetentionShrinkApproved::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let agent = key32(&r.agent)?;
                let series: [u8; 16] = r
                    .series
                    .as_slice()
                    .try_into()
                    .map_err(|_| Refused::Malformed)?;
                let policy = r.policy.ok_or(Refused::Malformed)?;
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                self.retention_approvals.insert((agent, series), policy);
                Ok(())
            }
            types::RECOVERY_KEY_ROTATED => {
                let r = pb::RecoveryKeyRotated::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let pk = key32(&r.public_key)?;
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                self.recovery_key = Some(pk);
                Ok(())
            }
            types::SNAPSHOT_REKEYED => {
                let r = pb::SnapshotRekeyed::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let id = Self::request_id(&r.snapshot_id)?;
                let ptr = |p: Option<&soor_core::catalogue::pb::ChunkPtr>| {
                    p.and_then(|p| soor_core::ChunkPtr::try_from(p).ok())
                        .ok_or(Refused::Malformed)
                };
                let rekey = Rekey {
                    root: ptr(r.root.as_ref())?,
                    snapshot_record: ptr(r.snapshot_record.as_ref())?,
                    manifest_hash: key32(&r.manifest_hash)?,
                    manifest_chunks: r.manifest_chunks,
                    key_id: r.key_id,
                    staged_on: key32(&r.staged_on)?,
                    at: e.hlc,
                };
                if rekey.manifest_chunks == 0 || rekey.key_id == 0 {
                    return Err(Refused::Malformed);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                self.rekeys.insert(id, rekey);
                Ok(())
            }
            types::LEGAL_DELETION => {
                let l = pb::LegalDeletion::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                if l.snapshot_ids.is_empty()
                    || l.reference.trim().is_empty()
                    || l.reason.trim().is_empty()
                {
                    return Err(Refused::Malformed);
                }
                let ids = l
                    .snapshot_ids
                    .iter()
                    .map(|i| Self::request_id(i))
                    .collect::<Result<Vec<_>, _>>()?;
                let day_ago = e.hlc.wall_ms.saturating_sub(86_400_000);
                let recent = self.legal_times.iter().filter(|t| **t > day_ago).count();
                if recent + ids.len() > LEGAL_DAILY_CAP {
                    return Err(Refused::OverCap);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                let effective = e.hlc.wall_ms.saturating_add(LEGAL_DELAY_MS);
                for id in ids {
                    self.legal_times.push(e.hlc.wall_ms);
                    self.legal
                        .entry(id)
                        .or_insert((effective, l.reference.clone()));
                }
                Ok(())
            }
            types::LICENCE_INSTALLED => {
                let i = pb::LicenceInstalled::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let cluster = self.cluster_id.ok_or(Refused::Malformed)?;
                let l = soor_auth::licence::verify(
                    &i.licence_file,
                    &soor_auth::licence::vendor_keys(),
                    &cluster,
                )
                .map_err(|_| Refused::BadLicence)?;
                if self
                    .licence
                    .as_ref()
                    .is_some_and(|cur| cur.licence.issued_ms > l.issued_ms)
                {
                    return Err(Refused::BadLicence);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                self.licence = Some(InstalledLicence {
                    licence: l,
                    file: i.licence_file,
                    released: false,
                });
                Ok(())
            }
            types::LICENCE_RELEASED => {
                let r = pb::LicenceReleased::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let ok = self.licence.as_ref().is_some_and(|cur| {
                    !cur.released
                        && cur.licence.licence_id == r.licence_id
                        && self
                            .cluster_id
                            .is_some_and(|c| c.as_slice() == r.cluster_id)
                });
                if !ok {
                    return Err(Refused::BadLicence);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                if let Some(cur) = self.licence.as_mut() {
                    cur.released = true;
                }
                Ok(())
            }
            types::QUORUM_MODE_CHANGED => {
                let q = pb::QuorumModeChanged::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                if q.enabled {
                    if !(7..=30).contains(&q.slow_track_days) {
                        return Err(Refused::Malformed);
                    }
                    if self.current_admins().count() < 3 {
                        return Err(Refused::TooFewAdmins);
                    }
                    // Switching it on needs a licence; a lapsed licence never
                    // switches it off (that would lower protection).
                    if self.quorum.is_none() && !self.limits(e.hlc.wall_ms).quorum_mode {
                        return Err(Refused::LicenceLimit(
                            "Quorum mode needs a licence (the free tier has none)".into(),
                        ));
                    }
                    self.quorum = Some(Quorum {
                        slow_track_ms: u64::from(q.slow_track_days) * 86_400_000,
                        required_approvals: q.required_approvals,
                    });
                } else {
                    self.quorum = None;
                }
                Ok(())
            }
            types::KEY_RING_UPDATED => {
                let k = pb::KeyRingUpdated::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let repository = key32(&k.repository)?;
                if soor_auth::ringfile::master_key_id_of(&k.key_file).ok() != Some(repository) {
                    return Err(Refused::Malformed);
                }
                let fits = match &self.key_ring {
                    None => k.key_id == 1 && k.reason == 0 && k.keys.is_empty(),
                    Some(cur) if cur.repository != repository => false,
                    // A new key file for the same keys.
                    Some(cur) if k.key_id == cur.current_key_id => k.keys.is_empty(),
                    Some(cur) => {
                        k.key_id == cur.current_key_id.saturating_add(1)
                            && (k.reason == 1 || k.reason == 2)
                    }
                };
                if !fits {
                    return Err(Refused::KeyRing);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                let mut sealed = BTreeMap::new();
                for s in k.keys {
                    sealed.insert(node_of(s.node.as_ref())?, s.sealed);
                }
                let st = self.key_ring.get_or_insert_with(|| KeyRingState {
                    repository,
                    ..KeyRingState::default()
                });
                st.key_file = k.key_file;
                if k.key_id > st.current_key_id {
                    st.current_key_id = k.key_id;
                    if k.key_id > 1 {
                        st.added.insert(k.key_id, (k.reason, sealed));
                    }
                }
                Ok(())
            }
            types::ALERT_TARGET_CHANGED => {
                let t = pb::AlertTargetChanged::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                if t.target_id.is_empty() || t.target_id.len() > 64 {
                    return Err(Refused::Malformed);
                }
                if !t.removed
                    && (t.kind != "webhook" || !t.url.starts_with("http") || t.min_severity > 2)
                {
                    return Err(Refused::Malformed);
                }
                let secret_hash = if t.removed {
                    [0; 32]
                } else {
                    key32(&t.secret_hash)?
                };
                let mut secrets = BTreeMap::new();
                for s in t.secrets {
                    secrets.insert(node_of(s.node.as_ref())?, s.sealed);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                if t.removed {
                    self.alert_targets.remove(&t.target_id);
                } else {
                    self.alert_targets.insert(
                        t.target_id.clone(),
                        AlertTarget {
                            id: t.target_id,
                            url: t.url,
                            secret_hash,
                            secrets,
                            quiet_hours: t.quiet_hours,
                            min_severity: t.min_severity,
                        },
                    );
                }
                Ok(())
            }
            types::ALERT_SECRET_SHARED => {
                if !self.is_member(&e.dr_id) {
                    return Err(Refused::NotAMember);
                }
                let s = pb::AlertSecretShared::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let sealed = s.secret.ok_or(Refused::Malformed)?;
                let node = node_of(sealed.node.as_ref())?;
                let t = self
                    .alert_targets
                    .get_mut(&s.target_id)
                    .ok_or(Refused::Malformed)?;
                // Only for a DR that lacks it; the receiver checks the hash.
                t.secrets.entry(node).or_insert(sealed.sealed);
                Ok(())
            }
            types::ALERT_RAISED => {
                if !self.is_member(&e.dr_id) {
                    return Err(Refused::NotAMember);
                }
                let a = pb::AlertRaised::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let event_id: [u8; 16] = a
                    .event_id
                    .as_slice()
                    .try_into()
                    .map_err(|_| Refused::Malformed)?;
                self.alerts.push_back(Alert {
                    event_id,
                    kind: a.r#type,
                    severity: a.severity.min(2),
                    source: node_of(a.source.as_ref())?,
                    source_name: a.source_name,
                    summary: a.summary,
                    details: a.details,
                    cluster_wide: a.cluster_wide,
                    delivered: a.delivered,
                    writer: e.dr_id,
                    at: e.hlc,
                });
                while self.alerts.len() > RECENT_ALERTS {
                    self.alerts.pop_front();
                }
                Ok(())
            }
            types::RESTORE_REQUESTED => {
                let r = pb::RestoreRequested::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let id: [u8; 16] = r
                    .request_id
                    .as_slice()
                    .try_into()
                    .map_err(|_| Refused::Malformed)?;
                let agent = node_of(r.agent.as_ref())?;
                if self.restores.contains_key(&id)
                    || !matches!(
                        r.existing.as_str(),
                        "" | "skip" | "overwrite" | "keep-both" | "overwrite-if-newer"
                    )
                {
                    return Err(Refused::Malformed);
                }
                if !self.agents.get(&agent).is_some_and(|a| a.revoked.is_none()) {
                    return Err(Refused::NotApproved);
                }
                let (requester, used) = self.authorised(e, By::Admin)?;
                self.record(Some(used));
                self.restores.insert(
                    id,
                    RestoreJob {
                        id,
                        agent,
                        snapshot_id: r.snapshot_id,
                        paths: r.paths,
                        target: r.target,
                        existing: r.existing,
                        requested_by: requester,
                        requested: e.hlc,
                        state: RestoreState::Requested,
                    },
                );
                Ok(())
            }
            types::RESTORE_STARTED | types::RESTORE_FINISHED => {
                if !self.is_member(&e.dr_id) {
                    return Err(Refused::NotAMember);
                }
                let (id, finished) = if e.kind == types::RESTORE_STARTED {
                    let s = pb::RestoreStarted::decode(e.payload.as_slice())
                        .map_err(|_| Refused::Malformed)?;
                    (s.request_id, None)
                } else {
                    let f = pb::RestoreFinished::decode(e.payload.as_slice())
                        .map_err(|_| Refused::Malformed)?;
                    let state = RestoreState::Finished {
                        ok: f.ok,
                        restored: f.restored,
                        failed: f.failed,
                        message: f.message,
                    };
                    (f.request_id, Some(state))
                };
                // A read event of a restore not requested through the log
                // is kept but changes nothing.
                if let Ok(id) = <[u8; 16]>::try_from(id.as_slice())
                    && let Some(j) = self.restores.get_mut(&id)
                {
                    j.state = match finished {
                        Some(f) => f,
                        None if j.state == RestoreState::Requested => RestoreState::Running,
                        None => j.state.clone(),
                    };
                }
                Ok(())
            }
            types::USER_ADDED => {
                let u =
                    pb::UserAdded::decode(e.payload.as_slice()).map_err(|_| Refused::Malformed)?;
                let id: [u8; 16] = u
                    .user_id
                    .as_slice()
                    .try_into()
                    .map_err(|_| Refused::Malformed)?;
                let role = Role::from_wire(u.role).ok_or(Refused::Malformed)?;
                let passkeys = u
                    .passkeys
                    .iter()
                    .map(|p| WebAuthnCredential::decode(p.as_slice()))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| Refused::Malformed)?;
                if passkeys.is_empty() || self.users.contains_key(&id) {
                    return Err(Refused::Malformed);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                self.users.insert(
                    id,
                    User {
                        id,
                        name: u.name,
                        role,
                        passkeys,
                        removed: None,
                    },
                );
                Ok(())
            }
            types::USER_REMOVED | types::USER_ROLE_CHANGED => {
                let (id, role) = if e.kind == types::USER_REMOVED {
                    let r = pb::UserRemoved::decode(e.payload.as_slice())
                        .map_err(|_| Refused::Malformed)?;
                    (r.user_id, None)
                } else {
                    let r = pb::UserRoleChanged::decode(e.payload.as_slice())
                        .map_err(|_| Refused::Malformed)?;
                    (
                        r.user_id,
                        Some(Role::from_wire(r.role).ok_or(Refused::Malformed)?),
                    )
                };
                let id: [u8; 16] = id.as_slice().try_into().map_err(|_| Refused::Malformed)?;
                if !self.users.get(&id).is_some_and(|u| u.removed.is_none()) {
                    return Err(Refused::Malformed);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                if let Some(u) = self.users.get_mut(&id) {
                    match role {
                        Some(r) => u.role = r,
                        None => u.removed = Some(e.hlc),
                    }
                }
                Ok(())
            }
            types::MANAGEMENT_APPROVED => {
                let m = pb::ManagementApproved::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let node = node_of(m.node.as_ref())?;
                let public_key = key32(&m.public_key)?;
                if node_id_of(&public_key) != node {
                    return Err(Refused::Malformed);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                self.managements.insert(
                    node,
                    Management {
                        node,
                        public_key,
                        name: m.name,
                        approved: e.hlc,
                        revoked: None,
                    },
                );
                Ok(())
            }
            types::MANAGEMENT_REVOKED => {
                let r = pb::ManagementRevoked::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let node = node_of(r.node.as_ref())?;
                if !self.managements.contains_key(&node) {
                    return Err(Refused::Malformed);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                if let Some(m) = self.managements.get_mut(&node) {
                    m.revoked.get_or_insert(e.hlc);
                }
                Ok(())
            }
            types::UPDATE_PUBLISHED => {
                let u = pb::UpdatePublished::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let blake3 = key32(&u.blake3)?;
                let signed = soor_auth::release::verify_comment(
                    &u.signature,
                    &soor_auth::release::release_keys(),
                )
                .map_err(|_| Refused::BadRelease)?;
                let names = soor_auth::release::update_comment(
                    &u.component,
                    &u.version,
                    &u.platform,
                    &blake3,
                );
                if signed.trusted_comment != names || u.size == 0 {
                    return Err(Refused::BadRelease);
                }
                let used = self.authorised(e, By::Admin)?.1;
                self.record(Some(used));
                self.updates.insert(
                    (u.component.clone(), u.platform.clone(), u.version.clone()),
                    Publication {
                        component: u.component,
                        version: u.version,
                        platform: u.platform,
                        blake3,
                        size: u.size,
                        signature: u.signature,
                    },
                );
                Ok(())
            }
            types::RESTORE_VERIFIED => {
                if !self.is_member(&e.dr_id) {
                    return Err(Refused::NotAMember);
                }
                let v = pb::RestoreVerified::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let agent = node_of(v.agent.as_ref())?;
                self.verified.insert(
                    agent,
                    Verified {
                        snapshot_id: v.snapshot_id,
                        level: v.level,
                        ok: v.ok,
                        at: e.hlc,
                        files_checked: v.files_checked,
                        failures: v.failures,
                        test_machine: v.test_machine,
                        problem: v.problem,
                    },
                );
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// The slow-track period in force.
    pub fn slow_track_ms(&self) -> u64 {
        self.quorum.map_or(SLOW_TRACK_MS, |q| q.slow_track_ms)
    }

    /// Approvals a request needs from admins other than its requester:
    /// max(1, admins / 2), at least 2 with 4 or more admins, never below
    /// the configured number.
    pub fn required_approvals(&self) -> usize {
        let admins = self.current_admins().count();
        let mut n = (admins / 2).max(1);
        if admins >= 4 {
            n = n.max(2);
        }
        let configured = self.quorum.map_or(0, |q| q.required_approvals as usize);
        n.max(configured)
    }

    /// Whether `kind` (with `payload`) needs a request in Quorum mode.
    pub fn is_quorum_action(&self, kind: &str, payload: &[u8]) -> bool {
        use types::settings;
        match kind {
            types::SNAPSHOT_DELETED
            | types::RETENTION_SHRINK_APPROVED
            | types::ADMIN_ADDED
            | types::ADMIN_REMOVED
            | types::DR_REMOVED
            | types::RECOVERY_KEY_USED
            | types::RECOVERY_KEY_ROTATED
            | types::QUORUM_MODE_CHANGED
            | types::LEGAL_DELETION
            | types::SNAPSHOT_REKEYED
            | types::LICENCE_RELEASED
            | types::KEY_RING_UPDATED => true,
            // Replacing the root re-keys the whole cluster; setting the
            // first one is not.
            types::ROOT_CA_SET => !self.root_ca.is_empty(),
            types::SETTING_CHANGED => {
                pb::SettingChanged::decode(payload).is_ok_and(|s| match s.key.as_str() {
                    settings::TIME_ZONE | settings::FORMATS => true,
                    settings::CLEANUP_GRACE_HOURS => {
                        let cur = self
                            .settings
                            .get(settings::CLEANUP_GRACE_HOURS)
                            .and_then(|v| v.parse::<u64>().ok())
                            .unwrap_or(48);
                        s.value.parse::<u64>().map_or(true, |v| v < cur)
                    }
                    k => k.ends_with(settings::IMMUTABLE_SUFFIX),
                })
            }
            _ => false,
        }
    }

    /// The admin an action would remove (who may not vote on it).
    fn target_of(kind: &str, payload: &[u8]) -> Option<[u8; 32]> {
        (kind == types::ADMIN_REMOVED)
            .then(|| pb::AdminRemoved::decode(payload).ok())
            .flatten()
            .and_then(|r| r.admin_id.as_slice().try_into().ok())
    }

    fn request_id(b: &[u8]) -> Result<[u8; 16], Refused> {
        b.try_into().map_err(|_| Refused::Malformed)
    }

    fn apply_request(&mut self, e: &Entry) -> Result<(), Refused> {
        match e.kind.as_str() {
            types::REQUEST_CREATED => {
                let r = pb::RequestCreated::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let id = Self::request_id(&r.request_id)?;
                if self.requests.contains_key(&id) || types::is_request(&r.entry_type) {
                    return Err(Refused::BadRequest);
                }
                // The recovery key may only ask to add an admin.
                let (requester, used, slow_only) = match self.authorised(e, By::Admin) {
                    Ok((who, used)) => (who, used, false),
                    Err(err) => {
                        let rk = self.recovery_key.ok_or(err.clone())?;
                        if r.entry_type != types::RECOVERY_KEY_USED {
                            return Err(err);
                        }
                        let (who, used) = self.authorised(e, By::Key(&rk))?;
                        (who, used, true)
                    }
                };
                if !slow_only && r.entry_type == types::RECOVERY_KEY_USED {
                    return Err(Refused::BadRequest);
                }
                self.record(Some(used));
                let period = self.slow_track_ms();
                let deadline_ms = e.hlc.wall_ms.saturating_add(period);
                self.requests.insert(
                    id,
                    Request {
                        id,
                        requester,
                        target: Self::target_of(&r.entry_type, &r.payload),
                        kind: r.entry_type,
                        payload: r.payload,
                        reason: r.reason,
                        created: e.hlc,
                        deadline_ms,
                        expires_ms: deadline_ms.saturating_add(7 * 86_400_000),
                        slow_only,
                        approvals: HashSet::new(),
                        objections: Vec::new(),
                        past_deadline: HashSet::new(),
                        state: RequestState::Pending,
                    },
                );
                Ok(())
            }
            types::REQUEST_APPROVED | types::REQUEST_CANCELLED | types::REQUEST_OBJECTED => {
                let (id, note) = match e.kind.as_str() {
                    types::REQUEST_APPROVED => {
                        let r = pb::RequestApproved::decode(e.payload.as_slice())
                            .map_err(|_| Refused::Malformed)?;
                        (r.request_id, String::new())
                    }
                    types::REQUEST_CANCELLED => {
                        let r = pb::RequestCancelled::decode(e.payload.as_slice())
                            .map_err(|_| Refused::Malformed)?;
                        (r.request_id, r.reason)
                    }
                    _ => {
                        let r = pb::RequestObjected::decode(e.payload.as_slice())
                            .map_err(|_| Refused::Malformed)?;
                        (r.request_id, r.note)
                    }
                };
                let id = Self::request_id(&id)?;
                // The target of an admin removal is no longer a voter but
                // may still object.
                let (who, used) = match self.authorised(e, By::Admin) {
                    Ok(x) => x,
                    Err(_) if e.kind == types::REQUEST_OBJECTED => {
                        let target = self.requests.get(&id).and_then(|r| r.target);
                        let t = target.ok_or(Refused::NeedsAdmin)?;
                        let pk = self
                            .admins
                            .get(&t)
                            .and_then(|a| a.public_key)
                            .ok_or(Refused::NeedsAdmin)?;
                        self.authorised(e, By::Key(&pk))?
                    }
                    Err(err) => return Err(err),
                };
                let req = self.requests.get_mut(&id).ok_or(Refused::BadRequest)?;
                if req.state != RequestState::Pending {
                    return Err(Refused::BadRequest);
                }
                match e.kind.as_str() {
                    types::REQUEST_APPROVED => {
                        if who == req.requester || Some(who) == req.target || req.slow_only {
                            return Err(Refused::BadRequest);
                        }
                        req.approvals.insert(who);
                    }
                    types::REQUEST_CANCELLED => {
                        // Too late once the deadline passed; never by the
                        // admin the request would remove.
                        if Some(who) == req.target || e.hlc.wall_ms >= req.deadline_ms {
                            return Err(Refused::BadRequest);
                        }
                        req.state = RequestState::Cancelled(e.hlc);
                        let _ = note;
                    }
                    _ => req.objections.push((who, note)),
                }
                self.record(Some(used));
                Ok(())
            }
            _ => {
                // RequestExecuted: a member DR's clock passed the deadline.
                let r = pb::RequestExecuted::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let id = Self::request_id(&r.request_id)?;
                if !self.is_member(&e.dr_id) {
                    return Err(Refused::NotAMember);
                }
                let req = self.requests.get_mut(&id).ok_or(Refused::BadRequest)?;
                if e.hlc.wall_ms < req.deadline_ms {
                    return Err(Refused::BadRequest);
                }
                req.past_deadline.insert(e.dr_id);
                Ok(())
            }
        }
    }

    /// Runs requests that became due, and expires stale ones.
    fn settle(&mut self, e: &Entry) {
        let required = self.required_approvals();
        let admins: HashSet<[u8; 32]> = self.current_admins().map(|a| a.id).collect();
        let members: HashSet<[u8; 32]> = self.current().map(|m| m.node).collect();
        let mut due = Vec::new();
        for (id, r) in &mut self.requests {
            if r.state != RequestState::Pending {
                continue;
            }
            if !admins.contains(&r.requester) && !r.slow_only {
                // Its requester was removed.
                r.state = RequestState::Cancelled(e.hlc);
                continue;
            }
            let votes = r
                .approvals
                .iter()
                .filter(|a| admins.contains(*a) && **a != r.requester && Some(**a) != r.target)
                .count();
            let fast = !r.slow_only && votes >= required;
            // Legal deadlines are too short for the slow track.
            let slow = r.kind != types::LEGAL_DELETION
                && (r.kind != types::QUORUM_MODE_CHANGED || self.quorum.is_some());
            let slow = slow && !members.is_empty() && members.is_subset(&r.past_deadline);
            if fast || slow {
                due.push(*id);
            } else if e.hlc.wall_ms >= r.expires_ms {
                r.state = RequestState::Expired;
            }
        }
        for id in due {
            let Some(r) = self.requests.get(&id).cloned() else {
                continue;
            };
            let inner = Entry {
                dr_id: e.dr_id,
                seq: e.seq,
                hlc: e.hlc,
                kind: r.kind.clone(),
                payload: r.payload.clone(),
                admin_sigs: Vec::new(),
            };
            self.executing = Some(r.requester);
            let outcome = self.apply_direct(&inner);
            self.executing = None;
            if let Some(req) = self.requests.get_mut(&id) {
                req.state = match outcome {
                    Ok(()) => RequestState::Executed(e.hlc),
                    Err(err) => RequestState::Failed(err.to_string()),
                };
            }
        }
    }

    /// The member DR an intermediate (signed by `root`, valid at `now_ms`)
    /// certifies.
    fn intermediate_node(&self, der: &[u8], root: &[u8], now_ms: u64) -> Result<[u8; 32], Refused> {
        let i = ca::check_intermediate(der, root, now_ms).map_err(bad_cert)?;
        let node = node_id_of(&i.public_key);
        match self.members.get(&node) {
            Some(m) if m.removed.is_none() && m.public_key == i.public_key => Ok(node),
            _ => Err(Refused::BadCertificate(
                "the intermediate is not for a current DR".into(),
            )),
        }
    }

    /// The lineage an agent's snapshots belong to (itself when unknown).
    pub fn lineage_of(&self, node: &[u8; 32]) -> [u8; 32] {
        self.agents.get(node).map_or(*node, |a| a.lineage)
    }

    /// Every agent of a lineage (the agent and its predecessors).
    pub fn lineage_members(&self, lineage: &[u8; 32]) -> Vec<[u8; 32]> {
        let mut v: Vec<[u8; 32]> = self
            .agents
            .values()
            .filter(|a| a.lineage == *lineage)
            .map(|a| a.node)
            .collect();
        if !v.contains(lineage) {
            v.push(*lineage);
        }
        v
    }

    /// Agents retired with their snapshots kept until an admin decides.
    pub fn kept_agents(&self) -> Vec<[u8; 32]> {
        self.agents
            .values()
            .filter(|a| a.retired.is_some_and(|(_, keep)| keep))
            .map(|a| a.node)
            .collect()
    }

    /// An approved, not revoked agent.
    pub fn approved_agent(&self, node: &[u8; 32]) -> Option<&AgentRecord> {
        self.agents.get(node).filter(|a| a.revoked.is_none())
    }

    /// Whether an agent presenting `leaf` and `intermediate` may connect at
    /// `now_ms`: the leaf chains to the cluster root through the current
    /// intermediate of the member DR whose key signed it (the one in the
    /// log, not the one presented), is not revoked, and certifies the key
    /// of an approved agent. Returns the agent's node ID.
    pub fn check_agent(
        &self,
        leaf: &[u8],
        intermediate: &[u8],
        now_ms: u64,
    ) -> Result<[u8; 32], String> {
        if self.root_ca.is_empty() {
            return Err("the cluster has no CA".into());
        }
        let presented = ca::info(intermediate).map_err(|e| e.to_string())?;
        let issuer = node_id_of(&presented.public_key);
        let inter = self
            .intermediates
            .get(&issuer)
            .filter(|_| self.is_member(&issuer))
            .ok_or("the certificate's issuer is not a current DR")?;
        let (l, _) =
            ca::check_chain(leaf, inter, &self.root_ca, now_ms).map_err(|e| e.to_string())?;
        let node = node_id_of(&l.public_key);
        if self.revoked.contains(&(node, l.serial.clone())) {
            return Err("the certificate was revoked".into());
        }
        match self.approved_agent(&node) {
            Some(a) if a.public_key == l.public_key => Ok(node),
            _ => Err("the agent is not approved, or was revoked".into()),
        }
    }

    /// Folds control entries (any order; sorted by HLC here).
    pub fn from_entries<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> Self {
        let mut v: Vec<&Entry> = entries.into_iter().filter(|e| e.is_control()).collect();
        v.sort_by_key(|e| (e.hlc, e.dr_id, e.seq));
        let mut c = Self::default();
        for e in v {
            let _ = c.apply(e);
        }
        c
    }
}

/// Decodes a membership entry's payload for display; `Error::Malformed`
/// when it does not parse.
pub fn describe(e: &Entry) -> Result<String, Error> {
    Ok(match e.kind.as_str() {
        types::DR_JOINED => {
            let j = pb::DrJoined::decode(e.payload.as_slice()).map_err(|_| Error::Malformed)?;
            format!("joined {}", j.address)
        }
        types::DR_REMOVED => {
            let r = pb::DrRemoved::decode(e.payload.as_slice()).map_err(|_| Error::Malformed)?;
            format!("removed: {}", r.reason)
        }
        other => other.to_owned(),
    })
}
