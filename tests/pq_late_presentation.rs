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

use std::sync::Barrier;

use guac::{
    Error, PresentationOutcome, UpdatePolicy,
    pq::{
        PqClient, PqCredential, PqCredentialOutcome, PqEndorsementPolicy, PqIssuanceInput,
        PqModerator, PqPendingPresentation, PqSettlement,
    },
    protocol::{CredentialPresentation, CredentialUpdate},
    storage::{MemoryStore, PresentationRecord, Spent, Store},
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
    .with_retention(RETENTION)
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

// Settlement: a proposal outside the drafts (`PqModerator::settle`).

const RETENTION: u64 = 3_600;

fn settle(
    m: &PqModerator,
    store: &impl Store,
    pending: &PqPendingPresentation,
    issued_since: u64,
    now: u64,
) -> Result<PqSettlement, Error> {
    m.settle(
        store,
        pending.presentation(),
        COST,
        0,
        OPERATION,
        issued_since,
        now,
    )
}

fn settled(result: Result<PqSettlement, Error>) -> CredentialUpdate {
    match result {
        Ok(PqSettlement::Settled(update)) => update,
        other => panic!("expected a fresh settlement, got {other:?}"),
    }
}

/// A second Moderator process with the same key, configuration and store.
fn restarted(m: &PqModerator) -> PqModerator {
    PqModerator::from_secret_bytes(
        &m.to_secret_bytes(),
        Url::parse("https://late.example/pq").unwrap(),
        b"late-service".to_vec(),
        PqEndorsementPolicy::NotRequired,
    )
    .unwrap()
    .with_retention(RETENTION)
}

#[test]
fn settling_an_expired_presentation_restores_the_balance_and_authorizes_nothing() {
    let m = moderator();
    let store = MemoryStore::default();
    let pending = present(&m, NOW);
    assert!(process(&m, &store, &pending, EXPIRED).is_err());

    // Client and Moderator both restart before the Client asks to settle.
    let pending = restart(&m, pending);
    let m = restarted(&m);
    let update = settled(settle(&m, &store, &pending, NOW, LATER));

    // Every later answer for these bytes is that record, never an acceptance.
    assert_eq!(
        settle(&m, &store, &pending, NOW, LATER).unwrap(),
        PqSettlement::Recovered(update.clone())
    );
    assert_eq!(
        process(&m, &store, &pending, LATER).unwrap(),
        PresentationOutcome::Recovered(update.clone())
    );
    assert_eq!(
        m.recover(&store, &pending.recovery_handle(), LATER)
            .unwrap(),
        update
    );

    // The unchanged pending presentation finishes into the spent balance,
    // and the replacement spends under a fresh challenge: one acceptance.
    let restored = replaced(pending.finish(&update).unwrap());
    assert_eq!(restored.balance(), 10);
    let fresh = PqClient
        .present(
            restored,
            &m.presentation_challenge(COST, 0, OPERATION, LATER).unwrap(),
        )
        .unwrap();
    let Ok(PresentationOutcome::Accepted(spent)) = process(&m, &store, &fresh, LATER) else {
        panic!("the replacement credential is accepted under a fresh challenge");
    };
    assert_eq!(replaced(fresh.finish(&spent).unwrap()).balance(), 10 - COST);
}

#[test]
fn settling_an_accepted_presentation_recovers_its_update_instead() {
    let m = moderator();
    let store = MemoryStore::default();
    let pending = present(&m, NOW);
    let Ok(PresentationOutcome::Accepted(first)) = process(&m, &store, &pending, NOW) else {
        panic!("a presentation in its window is accepted");
    };

    // The answer was lost; the Client cannot tell, asks to settle, and gets
    // the accepted update: the spend stands and no refund is issued.
    let pending = restart(&m, pending);
    assert_eq!(
        settle(&m, &store, &pending, NOW, LATER).unwrap(),
        PqSettlement::Recovered(first.clone())
    );
    assert_eq!(
        replaced(pending.finish(&first).unwrap()).balance(),
        10 - COST
    );
}

#[test]
fn a_presentation_process_still_accepts_is_not_settled() {
    let m = moderator();
    let store = MemoryStore::default();
    let pending = present(&m, NOW);
    for now in [NOW, NOW + 30] {
        assert_eq!(
            settle(&m, &store, &pending, NOW, now).unwrap(),
            PqSettlement::Acceptable
        );
    }
    assert!(!recorded(&m, &store, &pending));
    assert!(matches!(
        process(&m, &store, &pending, NOW + 30),
        Ok(PresentationOutcome::Accepted(_))
    ));

    // An empty binding has no window, so its presentation never expires.
    let policy = PqClient
        .present(
            credential(&m, 10),
            &m.presentation_challenge(COST, 0, b"", NOW).unwrap(),
        )
        .unwrap();
    assert_eq!(
        m.settle(&store, policy.presentation(), COST, 0, b"", NOW, LATER)
            .unwrap(),
        PqSettlement::Acceptable
    );
}

#[test]
fn settlement_tries_only_windows_from_issued_since() {
    let m = moderator();
    let store = MemoryStore::default();
    let pending = present(&m, NOW);

    // The challenge's window starts at 1_699_999_980.
    assert!(matches!(
        settle(&m, &store, &pending, NOW + 30, LATER),
        Err(Error::Credential(_))
    ));
    assert!(matches!(
        settle(&m, &store, &pending, LATER + 1, LATER),
        Err(Error::Challenge)
    ));
    assert!(!recorded(&m, &store, &pending));
    settled(settle(&m, &store, &pending, NOW - 20, LATER));
}

#[test]
fn settlement_verifies_the_presentation_against_the_issued_challenge() {
    let m = moderator();
    let store = MemoryStore::default();
    let pending = present(&m, NOW);
    let p = pending.presentation();
    let at =
        |cost, allowance, binding: &[u8]| m.settle(&store, p, cost, allowance, binding, NOW, LATER);

    assert!(matches!(at(COST, 0, b"POST /b"), Err(Error::Credential(_))));
    assert!(matches!(at(COST, 1, OPERATION), Err(Error::Credential(_))));
    assert!(matches!(at(COST + 1, 0, OPERATION), Err(Error::Mismatch)));

    let mut bytes = p.to_bytes();
    *bytes.last_mut().unwrap() ^= 1;
    let tampered = CredentialPresentation::from_bytes(&bytes).unwrap();
    assert!(matches!(
        m.settle(&store, &tampered, COST, 0, OPERATION, NOW, LATER),
        Err(Error::Credential(_))
    ));

    let other = moderator();
    assert!(matches!(
        other.settle(&store, p, COST, 0, OPERATION, NOW, LATER),
        Err(Error::Mismatch)
    ));
    assert!(!recorded(&m, &store, &pending));
}

#[test]
fn a_settled_result_is_not_refunded_again_after_retention() {
    let m = moderator();
    let store = MemoryStore::default();
    let pending = present(&m, NOW);
    settled(settle(&m, &store, &pending, NOW, LATER));

    let after = LATER + RETENTION;
    assert!(matches!(
        settle(&m, &store, &pending, NOW, after),
        Err(Error::Replay)
    ));
    assert!(matches!(
        process(&m, &store, &pending, after),
        Err(Error::Replay)
    ));
}

/// A store that has deleted the result and keeps only the nullifier.
struct ExpiredStore;

impl Store for ExpiredStore {
    fn insert_redemption(&self, _: [u8; 32]) -> Result<bool, Error> {
        unreachable!("settlement redeems no endorsement")
    }

    fn insert_presentation(
        &self,
        _: [u8; 32],
        _: &PresentationRecord,
    ) -> Result<Option<Spent>, Error> {
        Ok(Some(Spent::Expired))
    }

    fn presentation(&self, _: &[u8; 32]) -> Result<Option<Spent>, Error> {
        Ok(Some(Spent::Expired))
    }
}

#[test]
fn a_spent_nullifier_without_a_result_is_not_settled() {
    let m = moderator();
    let pending = present(&m, NOW);
    assert!(matches!(
        settle(&m, &ExpiredStore, &pending, NOW, LATER),
        Err(Error::Replay)
    ));
}

/// Two servers sharing `store`: one still accepts the presentation in its
/// window (`NOW + 35`), the other has seen it expire and settles it.
#[test]
fn a_racing_acceptance_and_settlement_leave_one_record_and_one_outcome() {
    let m = moderator();
    for _ in 0..4 {
        let store = MemoryStore::default();
        let pending = present(&m, NOW);
        let barrier = Barrier::new(2);
        let (accepted, settlement) = std::thread::scope(|scope| {
            let accept = scope.spawn(|| {
                barrier.wait();
                process(&m, &store, &pending, NOW + 35).unwrap()
            });
            let settler = scope.spawn(|| {
                barrier.wait();
                settle(&m, &store, &pending, NOW, LATER).unwrap()
            });
            (accept.join().unwrap(), settler.join().unwrap())
        });

        let nullifier = m.nullifier(pending.presentation()).unwrap();
        let Some(Spent::Retained(record)) = store.presentation(&nullifier).unwrap() else {
            panic!("one result is recorded");
        };
        let update = record.update().clone();
        let balance = match (accepted, settlement) {
            (PresentationOutcome::Accepted(a), PqSettlement::Recovered(s)) => {
                assert_eq!((&a, &s), (&update, &update));
                10 - COST
            }
            (PresentationOutcome::Recovered(a), PqSettlement::Settled(s)) => {
                assert_eq!((&a, &s), (&update, &update));
                10
            }
            other => panic!("one acceptance or one settlement, not {other:?}"),
        };
        assert_eq!(
            replaced(pending.finish(&update).unwrap()).balance(),
            balance
        );
    }
}

#[test]
fn racing_settlements_record_one_refund() {
    let m = moderator();
    let store = MemoryStore::default();
    let pending = present(&m, NOW);
    let barrier = Barrier::new(2);
    let outcomes: Vec<_> = std::thread::scope(|scope| {
        let run = || {
            barrier.wait();
            settle(&m, &store, &pending, NOW, LATER).unwrap()
        };
        let a = scope.spawn(run);
        let b = scope.spawn(run);
        vec![a.join().unwrap(), b.join().unwrap()]
    });
    let fresh = outcomes
        .iter()
        .filter(|o| matches!(o, PqSettlement::Settled(_)))
        .count();
    assert_eq!(fresh, 1);
    let updates: Vec<_> = outcomes
        .into_iter()
        .map(|o| match o {
            PqSettlement::Settled(u) | PqSettlement::Recovered(u) => u,
            PqSettlement::Acceptable => panic!("expired presentations are not acceptable"),
        })
        .collect();
    assert_eq!(updates[0], updates[1]);
    assert_eq!(replaced(pending.finish(&updates[0]).unwrap()).balance(), 10);
}
