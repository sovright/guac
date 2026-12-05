//! PQ presentation binding: a presentation verifies only under the challenge it
//! was made for. Request-bound challenges carry the binding and time window
//! (MOLE protocols, EC-ACT Challenge Binding); empty bindings are the
//! policy-scoped, one-use bearer profile.

use guac::{
    Error, PresentationOutcome, UpdatePolicy,
    pq::{
        PqClient, PqCredentialOutcome, PqEndorsementPolicy, PqIssuanceInput, PqModerator,
        PqPendingPresentation,
    },
    protocol::{CredentialChallenge, CredentialPresentation},
    storage::{MemoryStore, Store},
};
use url::Url;

/// Window 56_666_666 covers 1_699_999_980..=1_700_000_009.
const NOW: u64 = 1_700_000_000;
const WINDOW_START: u64 = 1_699_999_980;
const OPERATION: &[u8] = b"GET /a";

fn moderator() -> PqModerator {
    PqModerator::generate(
        Url::parse("https://binding.example/pq").unwrap(),
        b"binding-service".to_vec(),
        PqEndorsementPolicy::NotRequired,
    )
    .unwrap()
}

/// A 10-credit credential presented under `challenge`.
fn present(m: &PqModerator, challenge: &CredentialChallenge) -> PqPendingPresentation {
    let issue_store = MemoryStore::default();
    let redemption = m.redemption_challenge(NOW).unwrap();
    let (req, pending) = PqClient
        .request_credential(
            PqIssuanceInput::WithoutEndorsement,
            10,
            m.configuration(),
            &redemption,
        )
        .unwrap();
    let cred = pending
        .finish(&m.issue(&issue_store, &req, 10, NOW).unwrap())
        .unwrap();
    PqClient.present(cred, challenge).unwrap()
}

fn bound(m: &PqModerator, binding: &[u8], at: u64) -> PqPendingPresentation {
    present(m, &m.presentation_challenge(3, 0, binding, at).unwrap())
}

fn verify(
    m: &PqModerator,
    p: &CredentialPresentation,
    binding: &[u8],
    now: u64,
) -> Result<(), Error> {
    m.verify(p, 3, 0, binding, UpdatePolicy::Consume, now)
        .map(|_| ())
}

fn process(
    m: &PqModerator,
    store: &MemoryStore,
    p: &CredentialPresentation,
    binding: &[u8],
    now: u64,
) -> Result<PresentationOutcome, Error> {
    m.process(store, p, 3, 0, binding, UpdatePolicy::Consume, now)
}

fn rejected(result: Result<(), Error>) -> bool {
    matches!(result, Err(Error::Credential(_)))
}

#[test]
fn bound_presentation_verifies_only_under_its_binding() {
    let m = moderator();
    let p = bound(&m, OPERATION, NOW);
    assert!(verify(&m, p.presentation(), OPERATION, NOW).is_ok());
    assert!(rejected(verify(&m, p.presentation(), b"POST /b", NOW)));
    assert!(rejected(verify(&m, p.presentation(), b"GET /a ", NOW)));
}

#[test]
fn bound_presentation_does_not_verify_with_an_empty_binding() {
    let m = moderator();
    let p = bound(&m, OPERATION, NOW);
    assert!(rejected(verify(&m, p.presentation(), b"", NOW)));
}

#[test]
fn unbound_presentation_does_not_verify_under_a_binding() {
    let m = moderator();
    let p = bound(&m, b"", NOW);
    assert!(rejected(verify(&m, p.presentation(), OPERATION, NOW)));
}

#[test]
fn changed_allowance_is_rejected() {
    // The challenge offered an allowance of 2; the Moderator checks against 0.
    // The spend proof carries no allowance, so only the challenge digest
    // catches this.
    let m = moderator();
    let p = present(&m, &m.presentation_challenge(3, 2, OPERATION, NOW).unwrap());
    assert!(
        m.verify(
            p.presentation(),
            3,
            2,
            OPERATION,
            UpdatePolicy::Consume,
            NOW
        )
        .is_ok()
    );
    assert!(matches!(
        m.verify(
            p.presentation(),
            3,
            0,
            OPERATION,
            UpdatePolicy::Consume,
            NOW
        ),
        Err(Error::Credential(_))
    ));
}

#[test]
fn cost_other_than_the_spend_amount_is_a_mismatch() {
    // The spend amount is public and compared with `cost` before the proof is
    // checked, with or without challenge binding.
    let m = moderator();
    let p = bound(&m, OPERATION, NOW);
    assert!(matches!(
        m.verify(
            p.presentation(),
            2,
            0,
            OPERATION,
            UpdatePolicy::Consume,
            NOW
        ),
        Err(Error::Mismatch)
    ));
    assert!(matches!(
        m.verify(
            p.presentation(),
            4,
            0,
            OPERATION,
            UpdatePolicy::Consume,
            NOW
        ),
        Err(Error::Mismatch)
    ));
}

#[test]
fn client_rewritten_request_context_is_rejected() {
    // The client presents under a challenge whose request_context it changed;
    // the Moderator recomputes the real one from the binding.
    let m = moderator();
    let challenge = m.presentation_challenge(3, 0, OPERATION, NOW).unwrap();
    let mut bytes = challenge.to_bytes();
    *bytes.last_mut().unwrap() ^= 1;
    let forged = CredentialChallenge::from_bytes(&bytes).unwrap();
    assert_ne!(forged, challenge);
    let p = present(&m, &forged);
    assert!(rejected(verify(&m, p.presentation(), OPERATION, NOW)));
}

#[test]
fn bound_challenges_cover_the_current_and_previous_window() {
    let m = moderator();
    let p = bound(&m, OPERATION, NOW);
    assert!(verify(&m, p.presentation(), OPERATION, WINDOW_START).is_ok());
    assert!(verify(&m, p.presentation(), OPERATION, WINDOW_START + 59).is_ok());
    assert!(rejected(verify(
        &m,
        p.presentation(),
        OPERATION,
        WINDOW_START + 60
    )));
    assert!(rejected(verify(
        &m,
        p.presentation(),
        OPERATION,
        WINDOW_START - 1
    )));
}

#[test]
fn bound_challenges_expire() {
    let m = moderator();
    let p = bound(&m, OPERATION, NOW);
    assert!(rejected(verify(
        &m,
        p.presentation(),
        OPERATION,
        NOW + 86_400
    )));
    assert!(matches!(
        process(
            &m,
            &MemoryStore::default(),
            p.presentation(),
            OPERATION,
            NOW + 86_400
        ),
        Err(Error::Credential(_))
    ));
}

#[test]
fn window_zero_has_no_previous_window() {
    let m = moderator();
    let p = bound(&m, OPERATION, 10);
    assert!(verify(&m, p.presentation(), OPERATION, 0).is_ok());
    assert!(verify(&m, p.presentation(), OPERATION, 59).is_ok());
    assert!(rejected(verify(&m, p.presentation(), OPERATION, 60)));
}

#[test]
fn unbound_presentations_are_a_bearer_authorization_without_expiry() {
    // Policy-scoped profile: the challenge does not depend on the window.
    let m = moderator();
    let p = bound(&m, b"", NOW);
    assert!(verify(&m, p.presentation(), b"", NOW + 86_400).is_ok());
    let store = MemoryStore::default();
    assert!(matches!(
        process(&m, &store, p.presentation(), b"", NOW + 86_400),
        Ok(PresentationOutcome::Accepted(_))
    ));
}

#[test]
fn failed_verification_does_not_consume_the_presentation() {
    let m = moderator();
    let p = bound(&m, OPERATION, NOW);
    let store = MemoryStore::default();
    let nullifier = m.nullifier(p.presentation()).unwrap();
    assert!(matches!(
        process(&m, &store, p.presentation(), b"POST /b", NOW),
        Err(Error::Credential(_))
    ));
    assert!(store.presentation(&nullifier).unwrap().is_none());
    assert!(matches!(
        process(&m, &store, p.presentation(), OPERATION, NOW),
        Ok(PresentationOutcome::Accepted(_))
    ));
}

#[test]
fn replay_on_the_same_store_is_recovered_never_accepted_twice() {
    let m = moderator();
    let p = bound(&m, OPERATION, NOW);
    let store = MemoryStore::default();
    assert!(matches!(
        process(&m, &store, p.presentation(), OPERATION, NOW),
        Ok(PresentationOutcome::Accepted(_))
    ));
    // The record is looked up before the challenge: a resend is Recovered under
    // any binding and after the challenge expired. It never authorizes.
    for (binding, now) in [
        (OPERATION, NOW + 1),
        (&b"POST /b"[..], NOW + 1),
        (&b""[..], NOW + 1),
        (OPERATION, NOW + 3_600),
    ] {
        assert!(matches!(
            process(&m, &store, p.presentation(), binding, now),
            Ok(PresentationOutcome::Recovered(_))
        ));
    }
}

#[test]
fn stored_records_recover_after_the_challenge_expired() {
    let m = moderator();
    let p = present(&m, &m.presentation_challenge(3, 2, OPERATION, NOW).unwrap());
    let store = MemoryStore::default();
    let accepted = match m
        .process(
            &store,
            p.presentation(),
            3,
            2,
            OPERATION,
            UpdatePolicy::ReturnCredits(2),
            NOW,
        )
        .unwrap()
    {
        PresentationOutcome::Accepted(update) => update,
        PresentationOutcome::Recovered(_) => panic!("first presentation recovered"),
    };
    // The client lost the answer and restarts from its stored pending state.
    let stored = p.to_storage_bytes();
    let p = PqPendingPresentation::from_storage_bytes(&stored, m.configuration()).unwrap();
    let later = NOW + 3_600;
    let by_handle = m.recover(&store, &p.recovery_handle(), later).unwrap();
    assert_eq!(by_handle, accepted);
    let resent = match m
        .process(
            &store,
            p.presentation(),
            3,
            2,
            OPERATION,
            UpdatePolicy::ReturnCredits(2),
            later,
        )
        .unwrap()
    {
        PresentationOutcome::Recovered(update) => update,
        PresentationOutcome::Accepted(_) => panic!("resend accepted twice"),
    };
    assert_eq!(resent, accepted);
    match p.finish(&resent).unwrap() {
        PqCredentialOutcome::Replaced(cred) => assert_eq!(cred.balance(), 9),
        PqCredentialOutcome::Consumed => panic!("refund expected"),
    }
}

#[test]
fn changed_proof_bytes_are_rejected_and_not_recovered() {
    let m = moderator();
    let p = bound(&m, OPERATION, NOW);
    let mut bytes = p.presentation().to_bytes();
    *bytes.last_mut().unwrap() ^= 1;
    let changed = CredentialPresentation::from_bytes(&bytes).unwrap();
    assert!(rejected(verify(&m, &changed, OPERATION, NOW)));
    let store = MemoryStore::default();
    assert!(matches!(
        process(&m, &store, p.presentation(), OPERATION, NOW),
        Ok(PresentationOutcome::Accepted(_))
    ));
    // Same nullifier, other octets: the record does not answer it.
    assert!(process(&m, &store, &changed, OPERATION, NOW).is_err());
}
