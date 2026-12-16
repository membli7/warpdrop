//! Versioned Ristretto SPAKE2 construction with role-separated confirmation.
//!
//! This custom protocol needs independent cryptographic review before deployment.
//! The requested public code hash is an offline dictionary oracle; it MUST NOT
//! be treated as hiding a short pairing code.
use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, Rng, RngCore};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// The labeled TLS exporter supplies the salt, and HKDF info scopes the
// expanded key to this protocol version. Both labels are part of wire v1.
pub(crate) const EXPORTER_LABEL: &[u8] = b"warpdrop-channel-bind";
const KEY_INFO: &[u8] = b"warpdrop-v1-key";

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid pairing code")]
    InvalidCode,
    #[error("invalid PAKE point")]
    InvalidPoint,
    #[error("authentication failed: code or TLS channel binding mismatch")]
    Confirmation,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Sender,
    Receiver,
}

impl Role {
    fn mask(self) -> RistrettoPoint {
        let label: &[u8] = match self {
            Self::Sender => b"warpdrop-v1-spake2-M",
            Self::Receiver => b"warpdrop-v1-spake2-N",
        };
        // Hash to a point, never to a scalar times the generator: nobody may
        // know the masks' discrete logarithms.
        RistrettoPoint::from_uniform_bytes(&Sha512::digest(label).into())
    }

    fn other(self) -> Self {
        match self {
            Self::Sender => Self::Receiver,
            Self::Receiver => Self::Sender,
        }
    }

    fn confirmation_label(self) -> &'static [u8] {
        match self {
            Self::Sender => b"confirm-sender",
            Self::Receiver => b"confirm-receiver",
        }
    }
}

pub fn wordlist() -> Vec<&'static str> {
    include_str!("words.txt").split_whitespace().collect()
}

pub fn generate_code() -> String {
    let words = wordlist();
    let mut rng = OsRng;
    format!(
        "{}-{}-{}",
        rng.gen_range(1..=9),
        words[rng.gen_range(0..words.len())],
        words[rng.gen_range(0..words.len())]
    )
}

pub fn validate_code(code: &str) -> Result<(), AuthError> {
    let parts: Vec<_> = code.split('-').collect();
    let words = wordlist();
    if parts.len() != 3
        || parts[0].len() != 1
        || !matches!(parts[0].as_bytes()[0], b'1'..=b'9')
        || !words.contains(&parts[1])
        || !words.contains(&parts[2])
    {
        return Err(AuthError::InvalidCode);
    }
    Ok(())
}

/// Compatibility with the requested discovery scheme. Leaks a dictionary oracle.
pub fn discovery_tag(code: &str) -> Result<[u8; 4], AuthError> {
    validate_code(code)?;
    let mut hash = Sha256::new();
    hash.update(b"warpdrop-tag:");
    hash.update(code.as_bytes());
    let digest = hash.finalize();
    Ok([digest[0], digest[1], digest[2], digest[3]])
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Pake {
    #[zeroize(skip)]
    role: Role,
    secret: Scalar,
    password: Scalar,
    message: [u8; 32],
}

impl Pake {
    pub fn start(role: Role, code: &str) -> Result<Self, AuthError> {
        validate_code(code)?;
        let mut hash = Sha512::new();
        hash.update(b"warpdrop-v1-password:");
        hash.update(code.as_bytes());
        let mut wide = Zeroizing::new(<[u8; 64]>::from(hash.finalize()));
        let mut state = Self {
            role,
            secret: Scalar::ZERO,
            password: Scalar::from_bytes_mod_order_wide(&wide),
            message: [0; 32],
        };
        wide.zeroize();
        loop {
            OsRng.fill_bytes(&mut *wide);
            state.secret = Scalar::from_bytes_mod_order_wide(&wide);
            wide.zeroize();
            if state.secret == Scalar::ZERO {
                continue;
            }
            let point = state.secret * RISTRETTO_BASEPOINT_POINT + state.password * role.mask();
            if point != RistrettoPoint::identity() {
                state.message = point.compress().to_bytes();
                return Ok(state);
            }
        }
    }

    pub fn message(&self) -> [u8; 32] {
        self.message
    }

    /// Consumes the ephemeral state so a PAKE exchange cannot be reused.
    pub fn finish(self, peer: [u8; 32], ekm: &[u8; 32]) -> Result<Session, AuthError> {
        if peer == self.message {
            return Err(AuthError::InvalidPoint);
        }
        let point = CompressedRistretto(peer)
            .decompress()
            .ok_or(AuthError::InvalidPoint)?;
        let unmasked = Zeroizing::new(point - self.password * self.role.other().mask());
        if point == RistrettoPoint::identity() || *unmasked == RistrettoPoint::identity() {
            return Err(AuthError::InvalidPoint);
        }
        let shared = Zeroizing::new((self.secret * *unmasked).compress().to_bytes());
        // Bind the ordered public transcript as well as the DH result.
        let (sender, receiver) = if self.role == Role::Sender {
            (self.message, peer)
        } else {
            (peer, self.message)
        };
        let mut transcript = Sha256::new();
        transcript.update(b"warpdrop-v1-spake2-transcript");
        transcript.update(sender);
        transcript.update(receiver);
        transcript.update(&shared[..]);
        transcript.update(self.password.as_bytes());
        let ikm = Zeroizing::new(<[u8; 32]>::from(transcript.finalize()));
        let mut session = Session {
            key: [0; 32],
            role: self.role,
        };
        Hkdf::<Sha256>::new(Some(ekm), &ikm[..])
            .expand(KEY_INFO, &mut session.key)
            .expect("32-byte HKDF output is valid");
        Ok(session)
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Session {
    key: [u8; 32],
    #[zeroize(skip)]
    role: Role,
}

impl Session {
    fn mac(&self, label: &[u8]) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC accepts 32-byte keys");
        mac.update(label);
        mac.finalize().into_bytes().into()
    }
    pub fn confirmation(&self) -> [u8; 32] {
        self.mac(self.role.confirmation_label())
    }
    pub fn verify(&self, confirmation: &[u8; 32]) -> Result<(), AuthError> {
        let expected = Zeroizing::new(self.mac(self.role.other().confirmation_label()));
        if bool::from(expected.ct_eq(confirmation)) {
            Ok(())
        } else {
            Err(AuthError::Confirmation)
        }
    }
    pub fn sas(&self) -> String {
        let bytes = Zeroizing::new(self.mac(b"warpdrop-v1-sas"));
        format!("{:02x}{:02x}{:02x}", bytes[0], bytes[1], bytes[2])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pair(a: &str, b: &str, ekm_a: [u8; 32], ekm_b: [u8; 32]) -> (Session, Session) {
        let a = Pake::start(Role::Sender, a).unwrap();
        let b = Pake::start(Role::Receiver, b).unwrap();
        let am = a.message();
        let bm = b.message();
        (a.finish(bm, &ekm_a).unwrap(), b.finish(am, &ekm_b).unwrap())
    }
    #[test]
    fn discovery_tag_matches_sha256_prefix() {
        assert_eq!(
            discovery_tag("4-cobalt-anvil").unwrap(),
            [0x32, 0x32, 0x27, 0x25]
        );
    }

    #[test]
    fn rejects_reflected_share() {
        let sender = Pake::start(Role::Sender, "4-cobalt-anvil").unwrap();
        let reflected = sender.message();
        assert!(sender.finish(reflected, &[7; 32]).is_err());
    }

    #[test]
    fn matching_codes() {
        let (a, b) = pair("4-cobalt-anvil", "4-cobalt-anvil", [7; 32], [7; 32]);
        assert_eq!(a.key, b.key);
        assert_eq!(a.sas(), b.sas());
        a.verify(&b.confirmation()).unwrap();
        b.verify(&a.confirmation()).unwrap();
        assert!(a.verify(&a.confirmation()).is_err());
    }
    #[test]
    fn wrong_code_fails() {
        let (a, b) = pair("4-cobalt-anvil", "5-cobalt-anvil", [7; 32], [7; 32]);
        assert!(a.verify(&b.confirmation()).is_err());
        assert!(b.verify(&a.confirmation()).is_err());
    }
    #[test]
    fn tampered_ekm_fails() {
        let (a, b) = pair("4-cobalt-anvil", "4-cobalt-anvil", [7; 32], [8; 32]);
        assert!(a.verify(&b.confirmation()).is_err());
    }
    #[test]
    fn rejects_invalid_and_identity_points() {
        for role in [Role::Sender, Role::Receiver] {
            let start = || Pake::start(role, "4-cobalt-anvil").unwrap();
            let mask_only = (start().password * role.other().mask())
                .compress()
                .to_bytes();
            for point in [[255; 32], [0; 32], mask_only] {
                assert!(matches!(
                    start().finish(point, &[7; 32]),
                    Err(AuthError::InvalidPoint)
                ));
            }
        }
    }
    #[test]
    fn words_and_codes() {
        let words = wordlist();
        let unique: std::collections::HashSet<_> = words.iter().collect();
        assert!(words.len() >= 256);
        assert_eq!(words.len(), unique.len());
        for _ in 0..100 {
            validate_code(&generate_code()).unwrap();
        }
        for code in [
            "",
            "0-cobalt-anvil",
            "4-cobalt",
            "4-COBALT-anvil",
            "4-cobalt-anvil-extra",
        ] {
            assert!(validate_code(code).is_err());
        }
    }
}
