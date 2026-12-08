//! A request-bound PQ presentation whose challenge expires before the
//! Moderator records it, set against one whose acceptance was recorded but
//! whose answer was lost.
//!
//! In both cases the Client holds only its pending presentation: `present`
//! consumed the credential (MOLE protocols, EC-ACT Client State: Spent). A
//! byte-identical resend is the only retry the drafts allow. It recovers a
//! recorded result even after the challenge expired, but an unrecorded
//! presentation under an expired challenge is rejected, and nothing is
//! recorded for it.

use guac::{
    Error, PresentationOutcome, UpdatePolicy,
    pq::{
        PqClient, PqCredential, PqCredentialOutcome, PqEndorsementPolicy, PqIssuanceInput,
        PqModerator, PqPendingPresentation,
    },
    storage::{MemoryStore, Spent, Store},
};
use url::Url;

/// Window 56_666_666 covers 1_699_999_980..=1_700_000_009. A request-bound
/// challenge verifies in its window and the next, so one issued at `NOW` is
/// refused from 1_700_000_040.
const NOW: u64 = 1_700_000_000;
const EXPIRED: u64 = NOW + 60;
const LATER: u64 = NOW + 120;
const OPERATION: &[u8] = b"GET /a";
const COST: u64 = 3;

fn moderator() -> PqModerator {
    PqModerator::generate(
        Url::parse("https://late.example/pq").unwrap(),
        b"late-service".to_vec(),
        PqEndorsementPolicy::NotRequired,
    )
    .unwrap()
    .with_retention(3_600)
}

fn credential(m: &PqModerator, credits: u64) -> PqCredential {
    let redemption = m.redemption_challenge(NOW).unwrap();
    let (req, pending) = PqClient
        .request_credential(
            PqIssuanceInput::WithoutEndorsement,
            credits,
            m.configuration(),
            &redemption,
        )
        .unwrap();
    pending
        .finish(
            &m.issue(&MemoryStore::default(), &req, credits, NOW)
                .unwrap(),
        )
        .unwrap()
}

/// A 10-credit credential presented for `OPERATION` under a challenge issued at `at`.
fn present(m: &PqModerator, at: u64) -> PqPendingPresentation {
    let challenge = m.presentation_challenge(COST, 0, OPERATION, at).unwrap();
    PqClient.present(credential(m, 10), &challenge).unwrap()
}

fn process(
    m: &PqModerator,
    store: &MemoryStore,
    pending: &PqPendingPresentation,
    now: u64,
) -> Result<PresentationOutcome, Error> {
    m.process(
        store,
        pending.presentation(),
        COST,
        0,
        OPERATION,
        UpdatePolicy::ReturnCredits(0),
        now,
    )
}

/// The client process restarts: its pending presentation is reloaded from storage.
fn restart(m: &PqModerator, pending: PqPendingPresentation) -> PqPendingPresentation {
    let bytes = pending.to_storage_bytes();
    drop(pending);
    PqPendingPresentation::from_storage_bytes(&bytes, m.configuration()).unwrap()
}

fn recorded(m: &PqModerator, store: &MemoryStore, pending: &PqPendingPresentation) -> bool {
    let nullifier = m.nullifier(pending.presentation()).unwrap();
    store.presentation(&nullifier).unwrap().is_some()
}

fn replaced(outcome: PqCredentialOutcome) -> PqCredential {
    match outcome {
        PqCredentialOutcome::Replaced(credential) => credential,
        PqCredentialOutcome::Consumed => panic!("expected a replacement credential"),
    }
}

#[test]
fn an_expired_challenge_spends_nothing_but_strands_the_pending_presentation() {
    let m = moderator();
    let store = MemoryStore::default();
    let pending = present(&m, NOW);

    // First delivery after the challenge expired: rejected, nothing recorded.
    assert!(matches!(
        process(&m, &store, &pending, EXPIRED),
        Err(Error::Credential(_))
    ));
    assert!(!recorded(&m, &store, &pending));

    // Byte-identical resends, before and after a client restart, are rejected
    // the same way, and recovery by handle finds no result.
    let pending = restart(&m, pending);
    assert!(matches!(
        process(&m, &store, &pending, LATER),
        Err(Error::Credential(_))
    ));
    assert!(matches!(
        m.recover(&store, &pending.recovery_handle(), LATER),
        Err(Error::Replay)
    ));
    assert!(!recorded(&m, &store, &pending));

    // An update from another spend does not finish it; the pending state stays.
    let other = PqClient
        .present(
            credential(&m, 10),
            &m.presentation_challenge(COST, 0, OPERATION, LATER).unwrap(),
        )
        .unwrap();
    let Ok(PresentationOutcome::Accepted(update)) = process(&m, &store, &other, LATER) else {
        panic!("a fresh presentation of another credential is accepted");
    };
    let err = pending.finish(&update).unwrap_err();
    assert!(matches!(err.error, Error::Credential(_)));
    assert!(!recorded(&m, &store, &err.pending));
}

#[test]
fn a_lost_answer_after_acceptance_is_recovered_after_the_challenge_expires() {
    let m = moderator();
    let store = MemoryStore::default();
    let pending = present(&m, NOW);

    // Accepted in time; the answer is lost on the way back.
    let Ok(PresentationOutcome::Accepted(first)) = process(&m, &store, &pending, NOW) else {
        panic!("a presentation in its window is accepted");
    };
    assert!(recorded(&m, &store, &pending));

    // After a restart and the challenge's expiry, the byte-identical resend
    // and recovery by handle both return the recorded update, never another
    // acceptance.
    let pending = restart(&m, pending);
    let Ok(PresentationOutcome::Recovered(resent)) = process(&m, &store, &pending, LATER) else {
        panic!("a recorded presentation is recovered");
    };
    assert_eq!(resent, first);
    assert_eq!(
        m.recover(&store, &pending.recovery_handle(), LATER)
            .unwrap(),
        first
    );

    let next = replaced(pending.finish(&resent).unwrap());
    assert_eq!(next.balance(), 10 - COST);
}

#[test]
fn the_two_cases_differ_only_in_what_the_store_recorded() {
    let m = moderator();
    let store = MemoryStore::default();
    let expired = present(&m, NOW);
    let accepted = present(&m, NOW);
    assert!(process(&m, &store, &accepted, NOW).is_ok());

    // Same Moderator, same time, same request: one resend is recovered and
    // the other rejected, decided by the nullifier record alone.
    let nullifier = m.nullifier(accepted.presentation()).unwrap();
    assert!(matches!(
        store.presentation(&nullifier).unwrap(),
        Some(Spent::Retained(_))
    ));
    assert!(matches!(
        process(&m, &store, &accepted, LATER),
        Ok(PresentationOutcome::Recovered(_))
    ));
    assert!(matches!(
        process(&m, &store, &expired, LATER),
        Err(Error::Credential(_))
    ));
}
