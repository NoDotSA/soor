//! Joining a DR to the cluster.
//!
//! 1. On a member (DR1) the admin creates a join token: the cluster ID,
//!    DR1's node ID and address, a random secret and an expiry, in base32.
//!    DR1 keeps only the secret's hash. Tokens last 15 minutes.
//! 2. On the new DR (DR2) the admin enters the token. DR2 connects to DR1
//!    over TLS pinned to DR1's node ID and sends a join request; its own
//!    key is its TLS certificate. Both sides derive the same 8-digit code
//!    from the secret and both node IDs; DR2 prints it.
//! 3. The admin types the code on DR1. A match proves the request DR1 got
//!    is the one the admin sees on DR2; DR1 writes `DrJoined`. Three wrong
//!    codes burn the token.

use data_encoding::BASE32_NOPAD;

/// How long a join token is valid.
pub const TOKEN_LIFETIME_MS: u64 = 15 * 60 * 1000;
/// Wrong codes before a token is burned.
pub const MAX_FAILURES: u32 = 3;
const TOKEN_VERSION: u8 = 1;
const CODE_CTX: &str = "soor v1 join code";

/// What a join token carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub cluster_id: [u8; 16],
    pub dr1: [u8; 32],
    pub secret: [u8; 16],
    pub expires_ms: u64,
    pub address: String,
}

impl Token {
    /// `version 1 | cluster 16 | DR1 32 | secret 16 | expiry u64 LE | address`, base32.
    pub fn encode(&self) -> String {
        let mut b = Vec::with_capacity(73 + self.address.len());
        b.push(TOKEN_VERSION);
        b.extend_from_slice(&self.cluster_id);
        b.extend_from_slice(&self.dr1);
        b.extend_from_slice(&self.secret);
        b.extend_from_slice(&self.expires_ms.to_le_bytes());
        b.extend_from_slice(self.address.as_bytes());
        BASE32_NOPAD.encode(&b)
    }

    pub fn decode(s: &str) -> Option<Self> {
        let cleaned: String = s
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let b = BASE32_NOPAD.decode(cleaned.as_bytes()).ok()?;
        if b.first() != Some(&TOKEN_VERSION) || b.len() < 73 {
            return None;
        }
        Some(Self {
            cluster_id: b.get(1..17)?.try_into().ok()?,
            dr1: b.get(17..49)?.try_into().ok()?,
            secret: b.get(49..65)?.try_into().ok()?,
            expires_ms: u64::from_le_bytes(b.get(65..73)?.try_into().ok()?),
            address: String::from_utf8(b.get(73..)?.to_vec()).ok()?,
        })
    }
}

/// The code both sides show for a join: 8 digits derived from the token
/// secret and both node IDs.
pub fn code(secret: &[u8; 16], dr1: &[u8; 32], dr2: &[u8; 32]) -> String {
    let mut h = blake3::Hasher::new_derive_key(CODE_CTX);
    h.update(secret);
    h.update(dr1);
    h.update(dr2);
    let mut n = [0u8; 8];
    n.copy_from_slice(&h.finalize().as_bytes()[..8]);
    format!("{:08}", u64::from_le_bytes(n) % 100_000_000)
}

fn same_bytes(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Equal-time comparison of two codes.
fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

struct Issued {
    secret_hash: [u8; 32],
    expires_ms: u64,
    failures: u32,
    burned: bool,
}

/// A join request waiting for its code on DR1.
#[derive(Clone, Debug)]
pub struct Pending {
    pub node: [u8; 32],
    pub public_key: [u8; 32],
    pub address: String,
    pub placement_seed_hash: Vec<u8>,
    code: String,
    token: usize,
}

impl Pending {
    pub fn new(
        node: [u8; 32],
        public_key: [u8; 32],
        address: String,
        placement_seed_hash: Vec<u8>,
    ) -> Self {
        Self {
            node,
            public_key,
            address,
            placement_seed_hash,
            code: String::new(),
            token: 0,
        }
    }
}

/// Tokens issued by this DR and the requests made with them.
#[derive(Default)]
pub struct Joins {
    issued: Vec<Issued>,
    pending: Vec<Pending>,
    /// Admitted DRs (their `DrJoined` may still be being written).
    approved: Vec<[u8; 32]>,
    /// The one-time code for setting up the first admin: hash, expiry.
    setup: Option<([u8; 32], u64)>,
}

/// Why a join request or a code was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum JoinError {
    #[error("the join token is unknown, used or expired")]
    BadToken,
    #[error("the code does not match any join request")]
    WrongCode,
}

impl Joins {
    /// Records a new token's secret.
    pub fn issue(&mut self, secret: &[u8; 16], expires_ms: u64) {
        self.issued.push(Issued {
            secret_hash: *blake3::hash(secret).as_bytes(),
            expires_ms,
            failures: 0,
            burned: false,
        });
    }

    fn live(&self, i: usize, now_ms: u64) -> bool {
        self.issued
            .get(i)
            .is_some_and(|t| !t.burned && now_ms < t.expires_ms)
    }

    /// Accepts a join request made with `secret` by `node` (from its TLS
    /// certificate); a new request from the same DR replaces its old one.
    pub fn request(
        &mut self,
        secret: &[u8; 16],
        dr1: &[u8; 32],
        req: Pending,
        now_ms: u64,
    ) -> Result<(), JoinError> {
        let hash = blake3::hash(secret);
        let i = self
            .issued
            .iter()
            .position(|t| t.secret_hash == *hash.as_bytes())
            .filter(|i| self.live(*i, now_ms))
            .ok_or(JoinError::BadToken)?;
        self.pending.retain(|p| p.node != req.node);
        self.pending.push(Pending {
            code: code(secret, dr1, &req.node),
            token: i,
            ..req
        });
        Ok(())
    }

    /// The request whose code the admin typed; burns its token. A wrong
    /// code counts against every live token with a waiting request.
    pub fn approve(&mut self, typed: &str, now_ms: u64) -> Result<Pending, JoinError> {
        let typed: String = typed.chars().filter(char::is_ascii_digit).collect();
        let mut found = None;
        for (i, p) in self.pending.iter().enumerate() {
            if same(&p.code, &typed) && self.live(p.token, now_ms) && found.is_none() {
                found = Some(i);
            }
        }
        match found {
            Some(i) => {
                let p = self.pending.remove(i);
                self.approved.push(p.node);
                if let Some(t) = self.issued.get_mut(p.token) {
                    t.burned = true;
                }
                self.pending.retain(|q| q.token != p.token);
                Ok(p)
            }
            None => {
                let tokens: Vec<usize> = self.pending.iter().map(|p| p.token).collect();
                for i in tokens {
                    if let Some(t) = self.issued.get_mut(i) {
                        t.failures += 1;
                        if t.failures >= MAX_FAILURES {
                            t.burned = true;
                        }
                    }
                }
                let issued = &self.issued;
                self.pending
                    .retain(|p| issued.get(p.token).is_some_and(|t| !t.burned));
                Err(JoinError::WrongCode)
            }
        }
    }

    /// The request whose code is `typed`, without using it up.
    pub fn peek(&self, typed: &str, now_ms: u64) -> Option<Pending> {
        let typed: String = typed.chars().filter(char::is_ascii_digit).collect();
        self.pending
            .iter()
            .find(|p| same(&p.code, &typed) && self.live(p.token, now_ms))
            .cloned()
    }

    /// Issues a new setup code (replacing any earlier one).
    pub fn issue_setup(&mut self, code: &str, expires_ms: u64) {
        self.setup = Some((*blake3::hash(code.as_bytes()).as_bytes(), expires_ms));
    }

    /// Uses up the setup code if `code` is it and it is still valid.
    pub fn take_setup(&mut self, code: &str, now_ms: u64) -> bool {
        let given = *blake3::hash(code.trim().to_ascii_uppercase().as_bytes()).as_bytes();
        match self.setup {
            Some((h, exp)) if now_ms < exp && same_bytes(&h, &given) => {
                self.setup = None;
                true
            }
            _ => false,
        }
    }

    /// Whether `node` has a request still waiting on a live token, or was
    /// just admitted.
    pub fn waiting(&self, node: &[u8; 32], now_ms: u64) -> bool {
        self.approved.contains(node)
            || self
                .pending
                .iter()
                .any(|p| p.node == *node && self.live(p.token, now_ms))
    }

    /// Requests waiting on live tokens.
    pub fn pending_count(&self, now_ms: u64) -> usize {
        self.pending
            .iter()
            .filter(|p| self.live(p.token, now_ms))
            .count()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn pending(node: u8) -> Pending {
        Pending::new([node; 32], [node; 32], "dr2:7445".into(), vec![])
    }

    #[test]
    fn tokens_round_trip() {
        let t = Token {
            cluster_id: [1; 16],
            dr1: [2; 32],
            secret: [3; 16],
            expires_ms: 1_700_000_000_000,
            address: "dr1.example:7445".into(),
        };
        let s = t.encode();
        assert_eq!(Token::decode(&s), Some(t.clone()));
        assert_eq!(Token::decode(&s.to_lowercase()), Some(t));
        assert_eq!(Token::decode("NOTATOKEN"), None);
    }

    #[test]
    fn codes_bind_both_dr_keys() {
        let c = code(&[1; 16], &[2; 32], &[3; 32]);
        assert_eq!(c.len(), 8);
        assert_ne!(c, code(&[1; 16], &[2; 32], &[4; 32]));
        assert_ne!(c, code(&[9; 16], &[2; 32], &[3; 32]));
    }

    #[test]
    fn the_right_code_admits_once() {
        let mut j = Joins::default();
        j.issue(&[5; 16], 1000);
        j.request(&[5; 16], &[1; 32], pending(7), 0).unwrap();
        let c = code(&[5; 16], &[1; 32], &[7; 32]);
        assert!(j.waiting(&[7; 32], 0));
        let p = j.approve(&format!("{} {}", &c[..4], &c[4..]), 0).unwrap();
        assert_eq!(p.node, [7; 32]);
        // The token is used up.
        assert_eq!(
            j.request(&[5; 16], &[1; 32], pending(8), 0),
            Err(JoinError::BadToken)
        );
    }

    #[test]
    fn three_wrong_codes_or_expiry_burn_the_token() {
        let mut j = Joins::default();
        j.issue(&[5; 16], 1000);
        j.request(&[5; 16], &[1; 32], pending(7), 0).unwrap();
        for _ in 0..3 {
            assert_eq!(j.approve("00000000", 0).unwrap_err(), JoinError::WrongCode);
        }
        let c = code(&[5; 16], &[1; 32], &[7; 32]);
        assert!(j.approve(&c, 0).is_err(), "burned");
        assert!(!j.waiting(&[7; 32], 0));

        let mut j = Joins::default();
        j.issue(&[6; 16], 1000);
        assert_eq!(
            j.request(&[6; 16], &[1; 32], pending(7), 1000),
            Err(JoinError::BadToken),
            "expired"
        );
        assert_eq!(
            j.request(&[7; 16], &[1; 32], pending(7), 0),
            Err(JoinError::BadToken),
            "unknown"
        );
    }
}
