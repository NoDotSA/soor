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
use soor_auth::pb::{AdminAssertion, WebAuthnCredential};

use crate::entry::{Entry, Error, types};
use crate::hlc::Hlc;
use crate::pb;

/// Slack between a signature's expiry and the entry carrying it.
pub const SKEW_MS: u64 = 300_000;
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

/// The cluster as the control entries describe it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cluster {
    pub cluster_id: Option<[u8; 16]>,
    pub members: BTreeMap<[u8; 32], Member>,
    pub admins: BTreeMap<[u8; 32], Admin>,
    pub recovery_key: Option<[u8; 32]>,
    pub root_ca: Vec<u8>,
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
    /// Retention shrinks admins approved, by (agent, series).
    pub retention_approvals:
        BTreeMap<([u8; 32], [u8; 16]), soor_core::catalogue::pb::RetentionPolicy>,
    /// When an admin turned a DR's immutability off (effective after the
    /// slow-track period).
    pub immutable_off: BTreeMap<[u8; 32], Hlc>,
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
    #[error("malformed control entry")]
    Malformed,
}

fn node_of(n: Option<&soor_core::catalogue::pb::NodeId>) -> Result<[u8; 32], Refused> {
    n.and_then(|n| n.id.as_slice().try_into().ok())
        .ok_or(Refused::Malformed)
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
                .is_some_and(|h| now_ms >= h.wall_ms.saturating_add(SLOW_TRACK_MS))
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
    /// types are ignored.
    pub fn apply(&mut self, e: &Entry) -> Result<(), Refused> {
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
                if self.is_admin(&id) && self.current_admins().count() <= 1 {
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
            _ => Ok(()),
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
