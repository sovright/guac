use std::sync::Arc;

use vole_in_rust::{ihat, uov};
use zeroize::Zeroizing;

use crate::{
    Error,
    pq::PqAnchorConfig,
    protocol::{EndorsementRequest, EndorsementResponse, Reader, batch, put_vector},
};

/// A stateless post-quantum Anchor holding a UOV `ov-Ip-pkc` secret key.
///
/// Unlike classical EC-IHAT (2 rounds + `GrantStore`), unbound VOLE-IHAT
/// issuance completes in a single round with no server-side session state.
pub struct PqAnchor {
    key: uov::SecretKey,
    config: PqAnchorConfig,
}

impl PqAnchor {
    /// Generates a fresh UOV keypair for the given issuance epoch.
    pub fn generate(epoch: Vec<u8>) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; uov::SECRET_KEY_BYTES]);
        getrandom::fill(&mut *seed).map_err(|_| Error::Entropy)?;
        Self::from_secret_bytes(&seed, epoch)
    }

    /// Restores a PQ Anchor from its 32-byte UOV secret seed.
    pub fn from_secret_bytes(
        secret_key: &[u8; uov::SECRET_KEY_BYTES],
        epoch: Vec<u8>,
    ) -> Result<Self, Error> {
        let key = uov::SecretKey::from_bytes(secret_key);
        let pk_bytes = Box::new(*key.public_key_bytes());
        let pk = Arc::new(key.expanded_public_key().clone());
        let config = PqAnchorConfig::from_parts(pk_bytes, pk, epoch)?;
        Ok(Self { key, config })
    }

    /// Exports the 32-byte UOV secret seed for host-managed secure storage.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; uov::SECRET_KEY_BYTES]> {
        Zeroizing::new(self.key.to_bytes())
    }

    pub fn configuration(&self) -> &PqAnchorConfig {
        &self.config
    }

    /// Verifies a batch of unbound VOLE-IHAT issuance requests and returns
    /// their UOV preimage responses in a single stateless round.
    pub fn issue(&self, request: &EndorsementRequest) -> Result<EndorsementResponse, Error> {
        let mut reader = Reader::new(&request.body)?;
        let items = batch(reader.vector()?, ihat::UNBOUND_ISSUE_REQUEST_BYTES)?;
        reader.finish()?;

        let ctx_iss = self.config.ctx_iss();
        let mut responses = Vec::with_capacity(items.len() * uov::N);
        for item in items {
            let issue_req: &ihat::UnboundIssueRequest =
                item.try_into().map_err(|_| Error::Malformed)?;
            let preimage = ihat::unbound_issue_response(&self.key, issue_req, &ctx_iss)
                .ok_or_else(|| {
                    Error::Endorsement("invalid VOLE-IHAT unbound issuance proof".into())
                })?;
            responses.extend_from_slice(&preimage);
        }

        let mut body = Vec::new();
        put_vector(&mut body, &responses);
        Ok(EndorsementResponse { body })
    }
}
