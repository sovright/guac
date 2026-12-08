//! Post-quantum MOLE endorsement and credential flows backed by `vole_in_rust`
//! (unbound VOLE-IHAT for 1-round stateless Anchors, and VOLE-ACT for
//! privacy-preserving credit credentials).
//!
//! All storage traits ([`crate::storage::Store`], [`crate::storage::MemoryStore`])
//! and shared policy/outcome types ([`crate::UpdatePolicy`],
//! [`crate::PresentationOutcome`], [`crate::Acceptance`], [`crate::Issuance`])
//! are reused directly from the root crate.
//!
//! A VOLE-ACT presentation is bound to its [`crate::protocol::CredentialChallenge`]:
//! the client passes SHA-256 of the encoded challenge, with no type prefix, to
//! the spend proof as its VOLEitH message (MOLE protocols, EC-ACT Challenge
//! Binding, `ctx_spend`). [`PqModerator`] verifies against the challenge it
//! recomputes from `cost`, `allowance` and `binding`. The EC path still binds
//! `SHA-256(uint16 type || vector(challenge))`; a presentation made with that
//! digest does not verify here. A request-bound challenge (non-empty
//! `binding`) verifies in its 30-second window and the next one, as on the EC
//! path; an empty `binding` gives the window-free, policy-scoped challenge.
//! Presentations made before this binding (spend proofs without a message) do
//! not verify, and there is no fallback for them. A retained record is still
//! looked up before any of this, so a resend is `Recovered` as before.
//!
//! [`PqModerator::settle`] is a proposal outside the drafts. A request-bound
//! presentation whose challenge expired before a result was recorded is
//! rejected, and the Client can neither finish its pending presentation nor
//! spend the credential again (MOLE protocols, EC-ACT Client State). `settle`
//! verifies such a presentation against an earlier window and records a
//! refund of its cost under the nullifier without authorizing the operation,
//! so the existing pending presentation finishes into a credential with the
//! spent balance.

mod anchor;
mod client;
mod config;
mod moderator;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    Error,
    protocol::{
        CredentialChallenge, Reader, VECTOR_PREFIX, VOLE_ACT, VOLE_IHAT, digest, put_vector,
    },
};

pub use anchor::PqAnchor;
pub use client::{
    PqClient, PqCredential, PqCredentialOutcome, PqEndorsement, PqIssuanceInput, PqPendingGrant,
    PqPendingIssuance, PqPendingPresentation, PqPresentError, PqRequestError, PqUpdateError,
};
pub use config::{PqAnchorConfig, PqAnchorSet, PqEndorsementPolicy, PqModeratorConfig};
pub use moderator::{PqCredentialRequest, PqModerator, PqModeratorChallenge, PqSettlement};

/// The VOLEitH message a VOLE-ACT spend proof is bound to: SHA-256 over the
/// encoded challenge octets, with no type prefix (MOLE protocols, EC-ACT
/// Challenge Binding, `ctx_spend`, internet-drafts main 40f51cc). The client
/// and [`PqModerator`] both use this. The EC path keeps
/// `CredentialChallenge::digest`, which also covers the ACT type.
pub(crate) fn challenge_digest(challenge: &CredentialChallenge) -> [u8; 32] {
    digest(&challenge.to_bytes())
}

/// Endorsement protocol type for unbound VOLE-IHAT.
pub const VOLE_IHAT_TYPE: u16 = VOLE_IHAT;
/// Credential protocol type for VOLE-ACT.
pub const VOLE_ACT_TYPE: u16 = VOLE_ACT;

/// Largest endorsement batch whose `EndorsementRequest` fits `MAX_MESSAGE_BYTES`.
pub const MAX_PQ_GRANT_COUNT: std::num::NonZeroU16 = match std::num::NonZeroU16::new(
    ((crate::protocol::MAX_MESSAGE_BYTES - VECTOR_PREFIX)
        / vole_in_rust::ihat::UNBOUND_ISSUE_REQUEST_BYTES) as u16,
) {
    Some(count) => count,
    None => panic!("MAX_MESSAGE_BYTES fits an unbound VOLE-IHAT issue request"),
};

/// Derives the 16-byte VOLE-IHAT issuance context from an Anchor epoch.
pub(crate) fn derive_ctx_iss(epoch: &[u8]) -> vole_in_rust::ihat::Context {
    derive_ctx16(b"guac-pq-ihat-ctx-iss-v1", &[epoch])
}

/// Derives the 16-byte VOLE-IHAT redemption context for a Moderator.
pub(crate) fn derive_ctx_red(endpoint: &str, context: &[u8]) -> vole_in_rust::ihat::Context {
    derive_ctx16(b"guac-pq-ihat-ctx-red-v1", &[endpoint.as_bytes(), context])
}

/// Derives the 16-byte VOLE-ACT issuance/spend context for a Moderator.
pub(crate) fn derive_act_ctx(endpoint: &str, context: &[u8]) -> vole_in_rust::act::Context {
    derive_ctx16(b"guac-pq-act-ctx-v1", &[endpoint.as_bytes(), context])
}

fn derive_ctx16(domain: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(domain);
    for part in parts {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Domain-separated 32-byte `Store` key derived from a 24-byte VOLE nullifier.
pub(crate) fn nullifier_store_key(domain: &[u8], nf: &[u8; 24]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(nf);
    h.finalize().into()
}

pub(crate) fn pq_secret_envelope(
    kind: u8,
    protocol: u16,
    fingerprint: [u8; 32],
    secret: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        5 + 1 + 2 + 32 + VECTOR_PREFIX + secret.len(),
    ));
    bytes.extend_from_slice(b"GUAC\x02");
    bytes.push(kind);
    bytes.extend_from_slice(&protocol.to_be_bytes());
    bytes.extend_from_slice(&fingerprint);
    put_vector(&mut bytes, secret);
    bytes
}

pub(crate) fn read_pq_secret(
    bytes: &[u8],
    kind: u8,
    protocol: u16,
    fingerprint: [u8; 32],
) -> Result<&[u8], Error> {
    let mut reader = Reader::trusted(bytes);
    if reader.take(5)? != b"GUAC\x02" || reader.take(1)? != [kind] {
        return Err(Error::Malformed);
    }
    reader.protocol(&[protocol])?;
    if reader.array::<32>()? != fingerprint {
        return Err(Error::Mismatch);
    }
    let payload = reader.vector()?;
    reader.finish()?;
    Ok(payload)
}
