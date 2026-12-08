use std::sync::{Arc, OnceLock};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use url::Url;
use vole_in_rust::{act, ihat, uov};
use zeroize::Zeroizing;

use crate::{
    Acceptance, Error, Issuance, PresentationOutcome, UpdatePolicy,
    moderator::CHALLENGE_WINDOW_SECONDS,
    pq::{
        PqAnchorSet, PqEndorsementPolicy, PqModeratorConfig, challenge_digest, nullifier_store_key,
    },
    protocol::{
        CredentialChallenge, CredentialPresentation, CredentialResponse, CredentialUpdate,
        NO_ENDORSEMENT, Reader, RecoveryHandle, VOLE_IHAT, bounded, canonical_digest, check_type,
        digest, put_vector,
    },
    storage::{PresentationRecord, Spent, Store},
};

const IHAT_NF_DOMAIN: &[u8] = b"guac-pq-ihat-nf-v1";
pub(crate) const ACT_NF_DOMAIN: &[u8] = b"guac-pq-act-nf-v1";

/// An unpredictable PQ Moderator-issued redemption challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqModeratorChallenge {
    pub(crate) endorsement_type: u16,
    pub(crate) redemption_context: [u8; 32],
}

impl PqModeratorChallenge {
    pub fn from_parts(endorsement_type: u16, payload: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            endorsement_type: check_type(endorsement_type, &[NO_ENDORSEMENT, VOLE_IHAT])?,
            redemption_context: payload.try_into().map_err(|_| Error::Malformed)?,
        })
    }

    pub fn endorsement_type(&self) -> u16 {
        self.endorsement_type
    }

    pub fn payload(&self) -> &[u8; 32] {
        &self.redemption_context
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        canonical_digest(self.endorsement_type, &self.redemption_context)
    }
}

/// What [`PqModerator::settle`] did. No variant authorizes the protected
/// operation.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub enum PqSettlement {
    /// This call recorded a refund of the credits the presentation spends.
    Settled(CredentialUpdate),
    /// A result was already recorded for this byte-identical presentation,
    /// by an acceptance or by an earlier settlement.
    Recovered(CredentialUpdate),
    /// Nothing was recorded: the presentation verifies under a challenge that
    /// [`PqModerator::process`] still accepts at `now`.
    Acceptable,
}

/// A VOLE-IHAT redemption (optional) and VOLE-ACT issuance request carried together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqCredentialRequest {
    pub(crate) endorsement_type: u16,
    pub(crate) redemption: Vec<u8>,
    pub(crate) issuance: Vec<u8>,
}

impl PqCredentialRequest {
    pub fn from_parts(
        endorsement_type: u16,
        redemption: &[u8],
        issuance: &[u8],
    ) -> Result<Self, Error> {
        let endorsement_type = check_type(endorsement_type, &[NO_ENDORSEMENT, VOLE_IHAT])?;
        if endorsement_type == NO_ENDORSEMENT && !redemption.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            endorsement_type,
            redemption: bounded(redemption)?,
            issuance: bounded(issuance)?,
        })
    }

    pub fn endorsement_type(&self) -> u16 {
        self.endorsement_type
    }

    pub fn redemption(&self) -> &[u8] {
        &self.redemption
    }

    pub fn issuance(&self) -> &[u8] {
        &self.issuance
    }
}

/// Post-quantum Moderator backed by UOV + VOLE-IHAT + VOLE-ACT.
///
/// Holds no mutable state: replay records and recovery entries live in a
/// [`Store`], and redemption/presentation challenges are HMAC-authenticated.
pub struct PqModerator {
    key: uov::SecretKey,
    config: PqModeratorConfig,
    challenge_key: Zeroizing<[u8; 32]>,
    previous: Option<PqAnchorSet>,
    policy_digest: OnceLock<[u8; 32]>,
}

impl PqModerator {
    pub fn generate(
        endpoint: Url,
        context: Vec<u8>,
        endorsements: PqEndorsementPolicy,
    ) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; uov::SECRET_KEY_BYTES]);
        getrandom::fill(&mut *seed).map_err(|_| Error::Entropy)?;
        Self::from_secret_bytes(&seed, endpoint, context, endorsements)
    }

    pub fn from_secret_bytes(
        secret_key: &[u8; uov::SECRET_KEY_BYTES],
        endpoint: Url,
        context: Vec<u8>,
        endorsements: PqEndorsementPolicy,
    ) -> Result<Self, Error> {
        let key = uov::SecretKey::from_bytes(secret_key);
        let pk_bytes = Box::new(*key.public_key_bytes());
        let pk = Arc::new(key.expanded_public_key().clone());
        let config = PqModeratorConfig::from_parts(pk_bytes, pk, endpoint, context, endorsements)?;
        let challenge_key = Zeroizing::new(mac(
            secret_key,
            &[
                b"guac pq challenge key v1",
                config.endpoint.as_str().as_bytes(),
                &config.context,
            ],
        ));
        Ok(Self {
            key,
            config,
            challenge_key,
            previous: None,
            policy_digest: OnceLock::new(),
        })
    }

    pub fn with_retention(mut self, retention: u64) -> Self {
        self.config.retention = retention;
        self
    }

    /// Also accepts endorsements from a previous Anchor epoch during rotation.
    pub fn accept_previous(mut self, previous: PqAnchorSet) -> Result<Self, Error> {
        match &self.config.endorsements {
            PqEndorsementPolicy::Required(current) if current.epoch != previous.epoch => {
                self.previous = Some(previous);
                self.policy_digest = OnceLock::new();
                Ok(self)
            }
            _ => Err(Error::Configuration(
                "previous Anchor set needs a required set with another epoch",
            )),
        }
    }

    pub fn configuration(&self) -> &PqModeratorConfig {
        &self.config
    }

    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; uov::SECRET_KEY_BYTES]> {
        Zeroizing::new(self.key.to_bytes())
    }

    pub fn redemption_challenge(&self, now: u64) -> Result<PqModeratorChallenge, Error> {
        Ok(self.redemption_challenge_for(now / CHALLENGE_WINDOW_SECONDS))
    }

    fn redemption_challenge_for(&self, window: u64) -> PqModeratorChallenge {
        let endorsement_type = self.config.endorsements.protocol_type();
        let policy_digest = self.policy_digest.get_or_init(|| {
            let mut policy = Vec::new();
            put_vector(&mut policy, &self.config.context);
            if let PqEndorsementPolicy::Required(set) = &self.config.endorsements {
                for set in std::iter::once(set).chain(&self.previous) {
                    put_vector(&mut policy, &set.epoch);
                    for key in &set.keys {
                        policy.extend_from_slice(key.digest());
                    }
                }
            }
            digest(&policy)
        });
        PqModeratorChallenge {
            endorsement_type,
            redemption_context: mac(
                &*self.challenge_key,
                &[
                    b"pq redeem v1",
                    self.config.endpoint.as_str().as_bytes(),
                    &endorsement_type.to_be_bytes(),
                    policy_digest,
                    &window.to_be_bytes(),
                ],
            ),
        }
    }

    /// Verifies the VOLE-ACT issuance proof and (if required) the unbound
    /// VOLE-IHAT redemption proof against the current or previous challenge window.
    pub fn prepare_issuance(
        &self,
        request: &PqCredentialRequest,
        initial_credits: u64,
        now: u64,
    ) -> Result<Issuance, Error> {
        if initial_credits == 0 {
            return Err(Error::Amount);
        }
        let window = now / CHALLENGE_WINDOW_SECONDS;
        let challenge = self.redemption_challenge_for(window);
        match self.prepare_issuance_with(request, &challenge, initial_credits) {
            Err(Error::Endorsement(_)) if window > 0 => {
                let challenge = self.redemption_challenge_for(window - 1);
                self.prepare_issuance_with(request, &challenge, initial_credits)
            }
            result => result,
        }
    }

    fn prepare_issuance_with(
        &self,
        request: &PqCredentialRequest,
        challenge: &PqModeratorChallenge,
        initial_credits: u64,
    ) -> Result<Issuance, Error> {
        if request.endorsement_type != challenge.endorsement_type {
            return Err(Error::Mismatch);
        }
        let mut reader = Reader::new(&request.issuance)?;
        if reader.take(1)?[0] != self.config.key_id[31] || reader.vector()? != self.config.context {
            return Err(Error::Mismatch);
        }
        let req_credits = u64::from_be_bytes(reader.array()?);
        if req_credits != initial_credits {
            return Err(Error::Amount);
        }
        let issue_req: &act::IssueRequest =
            reader.rest().try_into().map_err(|_| Error::Malformed)?;

        let ctx_red = self.config.ihat_ctx_red();
        let challenge_digest = challenge.digest();
        let replay = match &self.config.endorsements {
            PqEndorsementPolicy::NotRequired => {
                if !request.redemption.is_empty() {
                    return Err(Error::Malformed);
                }
                None
            }
            PqEndorsementPolicy::Required(set) => {
                let redeem_req: &ihat::UnboundRedeemRequest = request
                    .redemption
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Malformed)?;
                let verify = |set: &PqAnchorSet| -> Result<([u8; 32], Vec<u8>), Error> {
                    let anchors = set.as_ihat_set()?;
                    let nf = ihat::unbound_finalize_redeem(
                        &anchors,
                        redeem_req,
                        &set.ctx_iss(),
                        &ctx_red,
                        &challenge_digest,
                    )
                    .ok_or_else(|| {
                        Error::Endorsement("invalid VOLE-IHAT redemption proof".into())
                    })?;
                    Ok((nullifier_store_key(IHAT_NF_DOMAIN, &nf), set.epoch.clone()))
                };
                Some(verify(set).or_else(|error| match &self.previous {
                    Some(previous) => verify(previous).map_err(|_| error),
                    None => Err(error),
                })?)
            }
        };

        let response = act::issue_response(
            &self.key,
            issue_req,
            initial_credits,
            &self.config.act_ctx(),
        )
        .map_err(|msg| Error::Credential(msg.into()))?
        .ok_or_else(|| Error::Credential("invalid VOLE-ACT issuance proof".into()))?;

        Ok(Issuance {
            replay,
            response: CredentialResponse {
                body: response.to_vec(),
            },
        })
    }

    /// `prepare_issuance` followed by atomic replay insertion in `store`.
    pub fn issue(
        &self,
        store: &impl Store,
        request: &PqCredentialRequest,
        initial_credits: u64,
        now: u64,
    ) -> Result<CredentialResponse, Error> {
        let issuance = self.prepare_issuance(request, initial_credits, now)?;
        if let Some(id) = issuance.replay_id()
            && !store.insert_redemption(id)?
        {
            return Err(Error::Replay);
        }
        Ok(issuance.into_response())
    }

    pub fn presentation_challenge(
        &self,
        cost: u64,
        allowance: u64,
        binding: &[u8],
        now: u64,
    ) -> Result<CredentialChallenge, Error> {
        Ok(self.challenge_for(cost, allowance, binding, now / CHALLENGE_WINDOW_SECONDS))
    }

    fn challenge_for(
        &self,
        cost: u64,
        allowance: u64,
        binding: &[u8],
        window: u64,
    ) -> CredentialChallenge {
        let request_context = if binding.is_empty() {
            Vec::new()
        } else {
            mac(
                &*self.challenge_key,
                &[b"pq present", &window.to_be_bytes(), &digest(binding)],
            )
            .to_vec()
        };
        CredentialChallenge {
            cost,
            allowance,
            context: self.config.context.clone(),
            request_context,
        }
    }

    /// Extracts the domain-separated 32-byte store key for a presentation's nullifier.
    pub fn nullifier(&self, presentation: &CredentialPresentation) -> Result<[u8; 32], Error> {
        let spend = self.spend(presentation)?;
        let nf = act::spend_request_nullifier(spend);
        Ok(nullifier_store_key(ACT_NF_DOMAIN, &nf))
    }

    fn spend<'a>(
        &self,
        presentation: &'a CredentialPresentation,
    ) -> Result<&'a act::SpendRequest, Error> {
        let mut reader = Reader::new(&presentation.body)?;
        if reader.array::<32>()? != self.config.key_id {
            return Err(Error::Mismatch);
        }
        reader.rest().try_into().map_err(|_| Error::Malformed)
    }

    /// Verifies a VOLE-ACT presentation against the challenge recomputed from
    /// `cost`, `allowance` and `binding`, and prepares the update without
    /// recording it. The spend proof is bound to SHA-256 of that challenge's
    /// encoding (see the module documentation).
    ///
    /// Request-bound presentations are tried against the current window, then
    /// the previous one; a boundary-straddling presentation costs two verifies.
    pub fn verify(
        &self,
        presentation: &CredentialPresentation,
        cost: u64,
        allowance: u64,
        binding: &[u8],
        policy: UpdatePolicy,
        now: u64,
    ) -> Result<Acceptance, Error> {
        let spend = self.spend(presentation)?;
        self.accept(presentation, spend, cost, allowance, binding, policy, now)
    }

    #[allow(clippy::too_many_arguments)]
    fn accept(
        &self,
        presentation: &CredentialPresentation,
        spend: &act::SpendRequest,
        cost: u64,
        allowance: u64,
        binding: &[u8],
        policy: UpdatePolicy,
        now: u64,
    ) -> Result<Acceptance, Error> {
        if act::spend_request_amount(spend) != cost {
            return Err(Error::Mismatch);
        }
        if let UpdatePolicy::ReturnCredits(amount) = policy
            && amount > allowance
        {
            return Err(Error::Amount);
        }
        let window = now / CHALLENGE_WINDOW_SECONDS;
        let windows: &[u64] = if binding.is_empty() || window == 0 {
            &[window]
        } else {
            &[window, window - 1]
        };
        let ctx = self.config.act_ctx();
        let verified = windows
            .iter()
            .find_map(|window| {
                let challenge = self.challenge_for(cost, allowance, binding, *window);
                act::verify_spend(
                    self.key.expanded_public_key(),
                    spend,
                    &ctx,
                    &challenge_digest(&challenge),
                )
            })
            .ok_or_else(|| Error::Credential("invalid VOLE-ACT spend proof".into()))?;

        let nullifier = nullifier_store_key(ACT_NF_DOMAIN, &verified.nf());
        let response = match policy {
            UpdatePolicy::Consume => None,
            UpdatePolicy::ReturnCredits(amount) => Some(
                act::issue_refund(&self.key, verified, amount)
                    .response
                    .to_vec(),
            ),
        };
        let expires_at = now
            .checked_add(self.config.retention)
            .ok_or(Error::Configuration("retention overflow"))?;
        Ok(Acceptance {
            nullifier,
            record: PresentationRecord {
                digest: digest(&presentation.body),
                expires_at,
                update: CredentialUpdate { response },
            },
        })
    }

    /// Recovers a retained update or verifies and atomically records a fresh presentation.
    #[allow(clippy::too_many_arguments)]
    pub fn process(
        &self,
        store: &impl Store,
        presentation: &CredentialPresentation,
        cost: u64,
        allowance: u64,
        binding: &[u8],
        policy: UpdatePolicy,
        now: u64,
    ) -> Result<PresentationOutcome, Error> {
        let spend = self.spend(presentation)?;
        let nullifier = nullifier_store_key(ACT_NF_DOMAIN, &act::spend_request_nullifier(spend));
        let existing = match store.presentation(&nullifier)? {
            Some(existing) => existing,
            None => {
                let acceptance =
                    self.accept(presentation, spend, cost, allowance, binding, policy, now)?;
                match store.insert_presentation(acceptance.nullifier, &acceptance.record)? {
                    None => return Ok(PresentationOutcome::Accepted(acceptance.record.update)),
                    Some(existing) => existing,
                }
            }
        };
        match existing {
            Spent::Retained(record) => Ok(PresentationOutcome::Recovered(
                record.recover(presentation, now)?,
            )),
            Spent::Expired => Err(Error::Replay),
        }
    }

    /// Settles a presentation that [`Self::process`] no longer accepts because
    /// its request-bound challenge expired before a result was recorded: it
    /// records a refund of the credits the presentation spends and authorizes
    /// nothing. **Not in the MOLE drafts**, which reject such a presentation
    /// and record nothing for it (MOLE protocols, EC-ACT Spending and Refunds,
    /// step 2).
    ///
    /// The nullifier is looked up first, as in `process`: a result recorded for
    /// the byte-identical presentation, by an acceptance or a settlement, is
    /// returned as [`PqSettlement::Recovered`], so the Client resends the same
    /// pending presentation whether its challenge expired or its answer was
    /// lost. A presentation that `process` would accept at `now` is left
    /// unrecorded ([`PqSettlement::Acceptable`]). Otherwise it is verified
    /// against the challenge this Moderator issued for `cost`, `allowance` and
    /// `binding` in each earlier window back to the one holding
    /// `issued_since`. That is one spend verification per window, and the
    /// caller bounds the work through `issued_since`. The refund equals `cost`,
    /// which leaves the replacement credential with the balance of the spent
    /// one. It is recorded under the nullifier with the same atomic insert as
    /// an acceptance, so a racing acceptance or settlement leaves one record,
    /// and the loser recovers it.
    #[allow(clippy::too_many_arguments)]
    pub fn settle(
        &self,
        store: &impl Store,
        presentation: &CredentialPresentation,
        cost: u64,
        allowance: u64,
        binding: &[u8],
        issued_since: u64,
        now: u64,
    ) -> Result<PqSettlement, Error> {
        let spend = self.spend(presentation)?;
        let nullifier = nullifier_store_key(ACT_NF_DOMAIN, &act::spend_request_nullifier(spend));
        if let Some(existing) = store.presentation(&nullifier)? {
            return settled_before(existing, presentation, now);
        }
        if act::spend_request_amount(spend) != cost {
            return Err(Error::Mismatch);
        }
        if issued_since > now {
            return Err(Error::Challenge);
        }
        let window = now / CHALLENGE_WINDOW_SECONDS;
        let first = issued_since / CHALLENGE_WINDOW_SECONDS;
        let ctx = self.config.act_ctx();
        let verify = |window: u64| {
            let challenge = self.challenge_for(cost, allowance, binding, window);
            act::verify_spend(
                self.key.expanded_public_key(),
                spend,
                &ctx,
                &challenge_digest(&challenge),
            )
        };
        // The windows `accept` tries; an empty binding has one challenge.
        let oldest_acceptable = if binding.is_empty() {
            window
        } else {
            window.saturating_sub(1)
        };
        if (oldest_acceptable..=window)
            .rev()
            .any(|w| verify(w).is_some())
        {
            return Ok(PqSettlement::Acceptable);
        }
        let verified = if binding.is_empty() {
            None
        } else {
            (first..oldest_acceptable).rev().find_map(verify)
        }
        .ok_or_else(|| Error::Credential("invalid VOLE-ACT spend proof".into()))?;

        let response = act::issue_refund(&self.key, verified, cost)
            .response
            .to_vec();
        let expires_at = now
            .checked_add(self.config.retention)
            .ok_or(Error::Configuration("retention overflow"))?;
        let record = PresentationRecord {
            digest: digest(&presentation.body),
            expires_at,
            update: CredentialUpdate {
                response: Some(response),
            },
        };
        match store.insert_presentation(nullifier, &record)? {
            None => Ok(PqSettlement::Settled(record.update)),
            Some(existing) => settled_before(existing, presentation, now),
        }
    }

    /// Lookup-only recovery by [`RecoveryHandle`].
    pub fn recover(
        &self,
        store: &impl Store,
        handle: &RecoveryHandle,
        now: u64,
    ) -> Result<CredentialUpdate, Error> {
        match store.presentation(&handle.nullifier)? {
            Some(Spent::Retained(record)) => self.recover_from(handle, &record, now),
            _ => Err(Error::Replay),
        }
    }

    pub fn recover_from(
        &self,
        handle: &RecoveryHandle,
        record: &PresentationRecord,
        now: u64,
    ) -> Result<CredentialUpdate, Error> {
        if handle.key_id != self.config.key_id {
            return Err(Error::Replay);
        }
        record.recover_handle(handle, now)
    }
}

/// A settlement that found a result already recorded under its nullifier.
fn settled_before(
    existing: Spent,
    presentation: &CredentialPresentation,
    now: u64,
) -> Result<PqSettlement, Error> {
    match existing {
        Spent::Retained(record) => Ok(PqSettlement::Recovered(record.recover(presentation, now)?)),
        Spent::Expired => Err(Error::Replay),
    }
}

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else {
        unreachable!("HMAC accepts any key length")
    };
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}
