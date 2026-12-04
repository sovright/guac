use std::{fmt, num::NonZeroU16, sync::Arc};

use vole_in_rust::{act, ihat, uov};
use zeroize::Zeroizing;

use crate::{
    Error,
    pq::{
        MAX_PQ_GRANT_COUNT, PqAnchorConfig, PqCredentialRequest, PqEndorsementPolicy,
        PqModeratorChallenge, PqModeratorConfig, challenge_digest, moderator::ACT_NF_DOMAIN,
        nullifier_store_key, pq_secret_envelope, read_pq_secret,
    },
    protocol::{
        CredentialChallenge, CredentialPresentation, CredentialResponse, CredentialUpdate,
        EndorsementRequest, EndorsementResponse, Reader, RecoveryHandle, VECTOR_PREFIX, VOLE_ACT,
        VOLE_IHAT, batch, digest, put_vector,
    },
};

/// Stateless post-quantum client operations.
#[derive(Debug, Default)]
pub struct PqClient;

/// Pending 1-round VOLE-IHAT grant state awaiting the Anchor's response.
#[must_use]
pub struct PqPendingGrant {
    config: PqAnchorConfig,
    tokens: Vec<ihat::PendingUnboundToken>,
}

/// An unbound VOLE-IHAT endorsement redeemable at any Moderator trusting the Anchor.
#[must_use]
pub struct PqEndorsement {
    config: PqAnchorConfig,
    token: Box<ihat::UnboundToken>,
}

/// Input selected for the PQ Moderator's advertised endorsement policy.
#[derive(Debug)]
pub enum PqIssuanceInput {
    Endorsement(PqEndorsement),
    WithoutEndorsement,
}

/// Pending VOLE-ACT issuance state awaiting the Moderator's response.
#[must_use]
pub struct PqPendingIssuance {
    config: Arc<PqModeratorConfig>,
    state: act::PendingToken,
}

/// A usable post-quantum credit credential bound to its issuing Moderator.
#[must_use]
pub struct PqCredential {
    config: Arc<PqModeratorConfig>,
    token: Box<act::Token>,
}

/// A spent PQ credential's continuation and exact presentation bytes.
#[must_use]
pub struct PqPendingPresentation {
    config: Arc<PqModeratorConfig>,
    state: act::PendingSpend,
    presentation: CredentialPresentation,
    nullifier: [u8; 32],
}

#[derive(Debug)]
pub enum PqCredentialOutcome {
    Replaced(PqCredential),
    Consumed,
}

/// A failed update leaves its pending presentation available for recovery.
#[derive(Debug)]
pub struct PqUpdateError {
    pub error: Error,
    pub pending: Box<PqPendingPresentation>,
}

/// A failed presentation returns the credential unspent.
#[derive(Debug)]
pub struct PqPresentError {
    pub error: Error,
    pub credential: PqCredential,
}

/// A failed credential request returns its input unspent.
#[derive(Debug)]
pub struct PqRequestError {
    pub error: Error,
    pub input: Box<PqIssuanceInput>,
}

macro_rules! returned_error {
    ($($name:ident),+) => { $(
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.error.fmt(f)
            }
        }

        impl std::error::Error for $name {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.error)
            }
        }
    )+ };
}

returned_error!(PqUpdateError, PqPresentError, PqRequestError);

impl PqClient {
    /// Starts a 1-round stateless VOLE-IHAT grant for `count` unbound endorsements.
    pub fn start_grant(
        &self,
        configuration: &PqAnchorConfig,
        count: NonZeroU16,
    ) -> Result<(EndorsementRequest, PqPendingGrant), Error> {
        if count > MAX_PQ_GRANT_COUNT {
            return Err(Error::Amount);
        }
        let n = usize::from(count.get());
        let ctx_iss = configuration.ctx_iss();
        let mut tokens = Vec::with_capacity(n);
        let mut requests = Vec::with_capacity(n * ihat::UNBOUND_ISSUE_REQUEST_BYTES);
        for _ in 0..n {
            let mut seed = Zeroizing::new([0u8; ihat::SEED_BYTES]);
            getrandom::fill(&mut *seed).map_err(|_| Error::Entropy)?;
            let res = ihat::unbound_issue_request_with_seed(&ctx_iss, &seed);
            requests.extend_from_slice(res.request.as_slice());
            tokens.push(res.pending_token);
        }
        let mut body = Vec::new();
        put_vector(&mut body, &requests);
        Ok((
            EndorsementRequest { body },
            PqPendingGrant {
                config: configuration.clone(),
                tokens,
            },
        ))
    }

    /// Starts VOLE-ACT issuance under the Moderator's advertised endorsement policy.
    /// The endorsement is consumed only on success; errors return it unspent.
    pub fn request_credential(
        &self,
        input: PqIssuanceInput,
        initial_credits: u64,
        configuration: &PqModeratorConfig,
        challenge: &PqModeratorChallenge,
    ) -> Result<(PqCredentialRequest, PqPendingIssuance), PqRequestError> {
        request(&input, initial_credits, configuration, challenge).map_err(|error| PqRequestError {
            error,
            input: Box::new(input),
        })
    }

    /// Consumes the credential locally before transmission; errors return it unspent.
    pub fn present(
        &self,
        credential: PqCredential,
        challenge: &CredentialChallenge,
    ) -> Result<PqPendingPresentation, PqPresentError> {
        present(&credential, challenge).map_err(|error| PqPresentError { error, credential })
    }
}

fn request(
    input: &PqIssuanceInput,
    initial_credits: u64,
    configuration: &PqModeratorConfig,
    challenge: &PqModeratorChallenge,
) -> Result<(PqCredentialRequest, PqPendingIssuance), Error> {
    if initial_credits == 0 {
        return Err(Error::Amount);
    }
    if challenge.endorsement_type != configuration.endorsements.protocol_type() {
        return Err(Error::Mismatch);
    }
    let redemption = match (input, &configuration.endorsements) {
        (PqIssuanceInput::WithoutEndorsement, PqEndorsementPolicy::NotRequired) => Vec::new(),
        (PqIssuanceInput::Endorsement(endorsement), PqEndorsementPolicy::Required(set)) => {
            if endorsement.config.epoch != set.epoch {
                return Err(Error::Mismatch);
            }
            if !set
                .keys
                .iter()
                .any(|k| k.digest() == endorsement.config.public_key_digest())
            {
                return Err(Error::Mismatch);
            }
            let anchors = set.as_ihat_set()?;
            let mut seed = Zeroizing::new([0u8; ihat::SEED_BYTES]);
            getrandom::fill(&mut *seed).map_err(|_| Error::Entropy)?;
            let req = endorsement
                .token
                .redeem_request_with_seed(
                    &anchors,
                    &set.ctx_iss(),
                    &configuration.ihat_ctx_red(),
                    &challenge.digest(),
                    &seed,
                )
                .map_err(|msg| Error::Endorsement(msg.into()))?;
            req.to_vec()
        }
        _ => return Err(Error::Mismatch),
    };

    let mut seed = Zeroizing::new([0u8; act::SEED_BYTES]);
    getrandom::fill(&mut *seed).map_err(|_| Error::Entropy)?;
    let act_res =
        act::issue_request_with_seed(initial_credits, &configuration.act_ctx(), &seed)
            .map_err(|msg| Error::Credential(msg.into()))?;

    let mut issuance = vec![configuration.key_id[31]];
    put_vector(&mut issuance, &configuration.context);
    issuance.extend_from_slice(&initial_credits.to_be_bytes());
    issuance.extend_from_slice(act_res.request.as_slice());

    Ok((
        PqCredentialRequest {
            endorsement_type: challenge.endorsement_type,
            redemption,
            issuance,
        },
        PqPendingIssuance {
            config: Arc::new(configuration.clone()),
            state: act_res.pending_token,
        },
    ))
}

fn present(
    credential: &PqCredential,
    challenge: &CredentialChallenge,
) -> Result<PqPendingPresentation, Error> {
    let config = &credential.config;
    if challenge.context != config.context {
        return Err(Error::Mismatch);
    }
    if challenge.cost > credential.balance() {
        return Err(Error::Amount);
    }
    let token_bytes = Zeroizing::new(credential.token.to_bytes());
    let token = act::Token::from_bytes(&*token_bytes).ok_or(Error::Malformed)?;
    let mut seed = Zeroizing::new([0u8; act::SEED_BYTES]);
    getrandom::fill(&mut *seed).map_err(|_| Error::Entropy)?;
    let res = token
        .spend_request_with_seed(
            &config.key,
            challenge.cost,
            &config.act_ctx(),
            &challenge_digest(challenge),
            &seed,
        )
        .map_err(|msg| {
            if msg.contains("balance") || msg.contains("change") {
                Error::Amount
            } else {
                Error::Credential(msg.into())
            }
        })?;

    let nf = act::spend_request_nullifier(&res.request);
    let nullifier = nullifier_store_key(ACT_NF_DOMAIN, &nf);
    let mut body = Vec::with_capacity(32 + act::SPEND_REQUEST_BYTES);
    body.extend_from_slice(&config.key_id);
    body.extend_from_slice(res.request.as_slice());

    Ok(PqPendingPresentation {
        config: Arc::clone(config),
        state: res.pending_spend,
        presentation: CredentialPresentation { body },
        nullifier,
    })
}

impl PqPendingGrant {
    /// Finalizes the 1-round grant, producing `PqEndorsement`s verified against the Anchor key.
    pub fn finish(self, response: &EndorsementResponse) -> Result<Vec<PqEndorsement>, Error> {
        let mut reader = Reader::new(&response.body)?;
        let preimages = batch(reader.vector()?, uov::N)?;
        reader.finish()?;
        if preimages.len() != self.tokens.len() {
            return Err(Error::Malformed);
        }
        self.tokens
            .into_iter()
            .zip(preimages)
            .map(|(pending, raw)| {
                let preimage: &ihat::IssueResponse = raw.try_into().map_err(|_| Error::Malformed)?;
                let token = pending
                    .finalize_issue(&self.config.key, preimage)
                    .ok_or_else(|| {
                        Error::Endorsement("invalid Anchor UOV preimage response".into())
                    })?;
                Ok(PqEndorsement {
                    config: self.config.clone(),
                    token: Box::new(token),
                })
            })
            .collect()
    }

    pub fn to_storage_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut payload = Zeroizing::new(Vec::with_capacity(
            self.tokens.len() * (VECTOR_PREFIX + ihat::PendingUnboundToken::BYTES),
        ));
        for pending in &self.tokens {
            let bytes = Zeroizing::new(pending.to_bytes());
            put_vector(&mut payload, &*bytes);
        }
        pq_secret_envelope(5, VOLE_IHAT, self.config.fingerprint(), &payload)
    }

    pub fn from_storage_bytes(
        bytes: &[u8],
        configuration: &PqAnchorConfig,
    ) -> Result<Self, Error> {
        let mut reader = Reader::trusted(read_pq_secret(
            bytes,
            5,
            VOLE_IHAT,
            configuration.fingerprint(),
        )?);
        let mut tokens = Vec::new();
        while !reader.is_empty() {
            let token =
                ihat::PendingUnboundToken::from_bytes(reader.vector()?).ok_or(Error::Malformed)?;
            tokens.push(token);
        }
        if tokens.is_empty() {
            return Err(Error::Malformed);
        }
        reader.finish()?;
        Ok(Self {
            config: configuration.clone(),
            tokens,
        })
    }
}

impl PqEndorsement {
    pub fn configuration(&self) -> &PqAnchorConfig {
        &self.config
    }

    pub fn to_storage_bytes(&self) -> Zeroizing<Vec<u8>> {
        let bytes = Zeroizing::new(self.token.to_bytes());
        pq_secret_envelope(3, VOLE_IHAT, self.config.fingerprint(), &*bytes)
    }

    pub fn from_storage_bytes(
        bytes: &[u8],
        configuration: &PqAnchorConfig,
    ) -> Result<Self, Error> {
        let payload = read_pq_secret(bytes, 3, VOLE_IHAT, configuration.fingerprint())?;
        let token = ihat::UnboundToken::from_bytes(payload).ok_or(Error::Malformed)?;
        if !token.verify(&configuration.key, &configuration.ctx_iss()) {
            return Err(Error::Endorsement(
                "stored VOLE-IHAT endorsement failed verification".into(),
            ));
        }
        Ok(Self {
            config: configuration.clone(),
            token: Box::new(token),
        })
    }
}

impl PqPendingIssuance {
    pub fn finish(self, response: &CredentialResponse) -> Result<PqCredential, Error> {
        let preimage: &act::IssueResponse = response
            .body
            .as_slice()
            .try_into()
            .map_err(|_| Error::Malformed)?;
        let token = self
            .state
            .finalize_issue(&self.config.key, preimage)
            .ok_or_else(|| Error::Credential("invalid Moderator VOLE-ACT issuance response".into()))?;
        Ok(PqCredential {
            config: self.config,
            token: Box::new(token),
        })
    }

    pub fn to_storage_bytes(&self) -> Zeroizing<Vec<u8>> {
        let bytes = Zeroizing::new(self.state.to_bytes());
        pq_secret_envelope(4, VOLE_ACT, self.config.fingerprint(), &*bytes)
    }

    pub fn from_storage_bytes(
        bytes: &[u8],
        configuration: &PqModeratorConfig,
    ) -> Result<Self, Error> {
        let payload = read_pq_secret(bytes, 4, VOLE_ACT, configuration.fingerprint())?;
        let state = act::PendingToken::from_bytes(payload).ok_or(Error::Malformed)?;
        Ok(Self {
            config: Arc::new(configuration.clone()),
            state,
        })
    }
}

impl PqCredential {
    pub fn balance(&self) -> u64 {
        self.token.balance()
    }

    pub fn configuration(&self) -> &PqModeratorConfig {
        &self.config
    }

    pub fn to_storage_bytes(&self) -> Zeroizing<Vec<u8>> {
        let bytes = Zeroizing::new(self.token.to_bytes());
        pq_secret_envelope(1, VOLE_ACT, self.config.fingerprint(), &*bytes)
    }

    pub fn from_storage_bytes(
        bytes: &[u8],
        configuration: &PqModeratorConfig,
    ) -> Result<Self, Error> {
        let payload = read_pq_secret(bytes, 1, VOLE_ACT, configuration.fingerprint())?;
        let token = act::Token::from_bytes(payload).ok_or(Error::Malformed)?;
        Ok(Self {
            config: Arc::new(configuration.clone()),
            token: Box::new(token),
        })
    }
}

impl PqPendingPresentation {
    pub fn presentation(&self) -> &CredentialPresentation {
        &self.presentation
    }

    pub fn configuration(&self) -> &PqModeratorConfig {
        &self.config
    }

    pub fn recovery_handle(&self) -> RecoveryHandle {
        RecoveryHandle {
            key_id: self.config.key_id,
            nullifier: self.nullifier,
            digest: digest(&self.presentation.body),
        }
    }

    /// Finalizes the presentation update. On invalid response, returns
    /// `PqUpdateError` preserving `self` for subsequent recovery.
    pub fn finish(self, update: &CredentialUpdate) -> Result<PqCredentialOutcome, PqUpdateError> {
        let Some(response) = &update.response else {
            return Ok(PqCredentialOutcome::Consumed);
        };
        let result: Result<act::Token, Error> = (|| {
            let spend_resp: &act::SpendResponse = response
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed)?;
            let state_bytes = Zeroizing::new(self.state.to_bytes());
            let state = act::PendingSpend::from_bytes(&*state_bytes).ok_or(Error::Malformed)?;
            state
                .finalize_spend(&self.config.key, spend_resp)
                .ok_or_else(|| Error::Credential("invalid VOLE-ACT refund response".into()))
        })();
        match result {
            Ok(token) => Ok(PqCredentialOutcome::Replaced(PqCredential {
                config: self.config,
                token: Box::new(token),
            })),
            Err(error) => Err(PqUpdateError {
                error,
                pending: Box::new(self),
            }),
        }
    }

    pub fn to_storage_bytes(&self) -> Zeroizing<Vec<u8>> {
        let state = Zeroizing::new(self.state.to_bytes());
        let presentation = self.presentation.to_bytes();
        let mut payload = Zeroizing::new(Vec::with_capacity(
            2 * VECTOR_PREFIX + state.len() + presentation.len(),
        ));
        put_vector(&mut payload, &*state);
        put_vector(&mut payload, &presentation);
        pq_secret_envelope(2, VOLE_ACT, self.config.fingerprint(), &payload)
    }

    pub fn from_storage_bytes(
        bytes: &[u8],
        configuration: &PqModeratorConfig,
    ) -> Result<Self, Error> {
        let mut payload = Reader::trusted(read_pq_secret(
            bytes,
            2,
            VOLE_ACT,
            configuration.fingerprint(),
        )?);
        let state = act::PendingSpend::from_bytes(payload.vector()?).ok_or(Error::Malformed)?;
        let presentation = CredentialPresentation::from_bytes(payload.vector()?)?;
        payload.finish()?;
        let mut body = Reader::new(&presentation.body)?;
        if body.array::<32>()? != configuration.key_id {
            return Err(Error::Mismatch);
        }
        let spend: &act::SpendRequest = body.rest().try_into().map_err(|_| Error::Malformed)?;
        let nf = act::spend_request_nullifier(spend);
        Ok(Self {
            config: Arc::new(configuration.clone()),
            state,
            presentation,
            nullifier: nullifier_store_key(ACT_NF_DOMAIN, &nf),
        })
    }
}

macro_rules! redacted_debug {
    ($($name:ident),+) => { $(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )+ };
}

redacted_debug!(
    PqPendingGrant,
    PqEndorsement,
    PqCredential,
    PqPendingIssuance,
    PqPendingPresentation
);

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};
    use url::Url;

    use super::*;
    use crate::{UpdatePolicy, pq::PqModerator, storage::MemoryStore};

    const NOW: u64 = 1_700_000_000;

    fn moderator() -> PqModerator {
        PqModerator::generate(
            Url::parse("https://digest.example/pq").unwrap(),
            b"digest-service".to_vec(),
            PqEndorsementPolicy::NotRequired,
        )
        .unwrap()
    }

    fn credential(m: &PqModerator) -> PqCredential {
        let redemption = m.redemption_challenge(NOW).unwrap();
        let (req, pending) = PqClient
            .request_credential(
                PqIssuanceInput::WithoutEndorsement,
                10,
                m.configuration(),
                &redemption,
            )
            .unwrap();
        pending
            .finish(&m.issue(&MemoryStore::default(), &req, 10, NOW).unwrap())
            .unwrap()
    }

    /// `present`, with the spend proof's VOLEitH message chosen by the caller.
    fn present_with_message(
        credential: &PqCredential,
        challenge: &CredentialChallenge,
        msg: &[u8],
    ) -> CredentialPresentation {
        let config = &credential.config;
        let token = act::Token::from_bytes(&credential.token.to_bytes()).unwrap();
        let res = token
            .spend_request_with_seed(
                &config.key,
                challenge.cost,
                &config.act_ctx(),
                msg,
                &[7; act::SEED_BYTES],
            )
            .unwrap();
        let mut body = config.key_id.to_vec();
        body.extend_from_slice(res.request.as_slice());
        CredentialPresentation { body }
    }

    #[test]
    fn pq_digest_is_sha256_of_the_challenge_octets() {
        let challenge = CredentialChallenge {
            cost: 3,
            allowance: 0,
            context: b"guac-pq-kat".to_vec(),
            request_context: vec![0xaa; 32],
        };
        let expected: [u8; 32] = Sha256::digest(challenge.to_bytes()).into();
        assert_eq!(challenge_digest(&challenge), expected);
        // Independent vectors (Python hashlib over the encoding by hand).
        assert_eq!(
            hex::encode(challenge_digest(&challenge)),
            "08919b570da8740ad51cd42059e0a90520046c843198d05fef2fd437a846b4b8"
        );
        // The EC digest is unchanged: SHA-256(0x0001 || vector(challenge)).
        assert_eq!(
            hex::encode(challenge.digest()),
            "a584e965c5c8cc5687ab569f4396ec6f13beeb2d97c9b76098b538bcf7b9779a"
        );
    }

    #[test]
    fn ec_labelled_digest_is_rejected_by_pq_verification() {
        let m = moderator();
        for binding in [&b"GET /a"[..], b""] {
            let challenge = m.presentation_challenge(3, 0, binding, NOW).unwrap();
            let ec = present_with_message(&credential(&m), &challenge, &challenge.digest());
            assert!(matches!(
                m.verify(&ec, 3, 0, binding, UpdatePolicy::Consume, NOW),
                Err(Error::Credential(_))
            ));
            // The same construction with the PQ digest verifies, so the
            // rejection above is the digest and not the helper.
            let pq =
                present_with_message(&credential(&m), &challenge, &challenge_digest(&challenge));
            assert!(
                m.verify(&pq, 3, 0, binding, UpdatePolicy::Consume, NOW)
                    .is_ok()
            );
        }
    }

    #[test]
    fn client_presentations_use_the_pq_digest() {
        let m = moderator();
        let challenge = m.presentation_challenge(3, 0, b"GET /a", NOW).unwrap();
        let pending = PqClient.present(credential(&m), &challenge).unwrap();
        assert!(
            m.verify(
                pending.presentation(),
                3,
                0,
                b"GET /a",
                UpdatePolicy::Consume,
                NOW
            )
            .is_ok()
        );
    }
}
