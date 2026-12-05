use std::num::NonZeroU16;

use guac::{
    Error, PresentationOutcome, UpdatePolicy,
    pq::{
        PqAnchor, PqAnchorSet, PqClient, PqCredential, PqCredentialOutcome, PqCredentialRequest,
        PqEndorsement, PqEndorsementPolicy, PqIssuanceInput, PqModerator, PqPendingGrant,
        PqPendingIssuance, PqPendingPresentation,
    },
    protocol::{CredentialPresentation, CredentialUpdate},
    storage::MemoryStore,
};
use url::Url;

fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}

#[test]
fn pq_full_lifecycle_with_two_anchors_and_recovery() {
    let now = 1_700_000_000;
    let epoch = b"2026-12".to_vec();

    let anchor1 = PqAnchor::generate(epoch.clone()).unwrap();
    let anchor2 = PqAnchor::generate(epoch).unwrap();
    let set =
        PqAnchorSet::from_configs(&[anchor1.configuration(), anchor2.configuration()]).unwrap();

    let moderator = PqModerator::generate(
        url("https://mod.example/pq"),
        b"service-a".to_vec(),
        PqEndorsementPolicy::Required(set),
    )
    .unwrap();
    let store = MemoryStore::default();
    let client = PqClient;

    // 1-round batch grant of 2 endorsements from anchor2
    let (grant_req, pending_grant) = client
        .start_grant(anchor2.configuration(), NonZeroU16::new(2).unwrap())
        .unwrap();
    let grant_resp = anchor2.issue(&grant_req).unwrap();
    let mut endorsements = pending_grant.finish(&grant_resp).unwrap();
    assert_eq!(endorsements.len(), 2);

    // Issue a 10-credit credential using the first endorsement
    let challenge = moderator.redemption_challenge(now).unwrap();
    let (cred_req, pending_issue) = client
        .request_credential(
            PqIssuanceInput::Endorsement(endorsements.pop().unwrap()),
            10,
            moderator.configuration(),
            &challenge,
        )
        .unwrap();
    let cred_resp = moderator.issue(&store, &cred_req, 10, now).unwrap();
    let cred = pending_issue.finish(&cred_resp).unwrap();
    assert_eq!(cred.balance(), 10);

    // Replaying the exact redemption request fails
    assert!(matches!(
        moderator.issue(&store, &cred_req, 10, now),
        Err(Error::Replay)
    ));

    // Spend 4 credits, receive 1 credit refund -> balance 7
    let pres_ch = moderator
        .presentation_challenge(4, 2, b"req-1", now)
        .unwrap();
    let pending = client.present(cred, &pres_ch).unwrap();
    let outcome = moderator
        .process(
            &store,
            pending.presentation(),
            4,
            2,
            b"req-1",
            UpdatePolicy::ReturnCredits(1),
            now,
        )
        .unwrap();
    let PresentationOutcome::Accepted(update) = outcome else {
        panic!("expected Accepted");
    };

    // Resubmitting same presentation recovers the cached update
    let retry = moderator
        .process(
            &store,
            pending.presentation(),
            4,
            2,
            b"req-1",
            UpdatePolicy::ReturnCredits(1),
            now + 5,
        )
        .unwrap();
    assert_eq!(retry, PresentationOutcome::Recovered(update.clone()));

    // Lookup-only recovery via RecoveryHandle also returns the same update
    let recovered = moderator
        .recover(&store, &pending.recovery_handle(), now + 5)
        .unwrap();
    assert_eq!(recovered, update);

    // Finalize replacement credential
    let PqCredentialOutcome::Replaced(cred) = pending.finish(&recovered).unwrap() else {
        panic!("expected Replaced");
    };
    assert_eq!(cred.balance(), 7);

    // Spend 7 credits with Consume
    let pres_ch2 = moderator
        .presentation_challenge(7, 0, b"req-2", now + 10)
        .unwrap();
    let pending2 = client.present(cred, &pres_ch2).unwrap();
    let outcome2 = moderator
        .process(
            &store,
            pending2.presentation(),
            7,
            0,
            b"req-2",
            UpdatePolicy::Consume,
            now + 10,
        )
        .unwrap();
    let PresentationOutcome::Accepted(update2) = outcome2 else {
        panic!("expected Accepted");
    };
    assert!(matches!(
        pending2.finish(&update2).unwrap(),
        PqCredentialOutcome::Consumed
    ));
}

#[test]
fn pq_without_endorsement() {
    let now = 1_700_000_000;
    let moderator = PqModerator::generate(
        url("https://open.example/pq"),
        b"open-service".to_vec(),
        PqEndorsementPolicy::NotRequired,
    )
    .unwrap();
    let store = MemoryStore::default();
    let client = PqClient;

    let challenge = moderator.redemption_challenge(now).unwrap();
    let (cred_req, pending_issue) = client
        .request_credential(
            PqIssuanceInput::WithoutEndorsement,
            5,
            moderator.configuration(),
            &challenge,
        )
        .unwrap();
    assert!(cred_req.redemption().is_empty());
    let cred_resp = moderator.issue(&store, &cred_req, 5, now).unwrap();
    let cred = pending_issue.finish(&cred_resp).unwrap();
    assert_eq!(cred.balance(), 5);

    let pres_ch = moderator.presentation_challenge(5, 0, b"", now).unwrap();
    let pending = client.present(cred, &pres_ch).unwrap();
    let outcome = moderator
        .process(
            &store,
            pending.presentation(),
            5,
            0,
            b"",
            UpdatePolicy::Consume,
            now,
        )
        .unwrap();
    assert!(matches!(outcome, PresentationOutcome::Accepted(_)));
}

#[test]
fn pq_anchor_epoch_rotation() {
    let now = 1_700_000_000;
    let old_anchor = PqAnchor::generate(b"epoch-1".to_vec()).unwrap();
    let new_anchor = PqAnchor::generate(b"epoch-2".to_vec()).unwrap();
    let old_set = PqAnchorSet::from_configs(&[old_anchor.configuration()]).unwrap();
    let new_set = PqAnchorSet::from_configs(&[new_anchor.configuration()]).unwrap();

    let moderator = PqModerator::generate(
        url("https://rotate.example/pq"),
        b"svc".to_vec(),
        PqEndorsementPolicy::Required(new_set),
    )
    .unwrap()
    .accept_previous(old_set.clone())
    .unwrap();
    let store = MemoryStore::default();
    let client = PqClient;

    // Client holds an endorsement from the previous epoch and redeems it against
    // a Moderator config referencing the previous set (as cached before rotation).
    let (grant_req, pending_grant) = client
        .start_grant(old_anchor.configuration(), NonZeroU16::new(1).unwrap())
        .unwrap();
    let old_endorsement = pending_grant
        .finish(&old_anchor.issue(&grant_req).unwrap())
        .unwrap()
        .pop()
        .unwrap();

    let old_mod_cfg = guac::pq::PqModeratorConfig::new(
        moderator.configuration().public_key(),
        moderator.configuration().endpoint().clone(),
        moderator.configuration().context().to_vec(),
        PqEndorsementPolicy::Required(old_set),
    )
    .unwrap();

    let challenge = moderator.redemption_challenge(now).unwrap();
    let (cred_req, pending_issue) = client
        .request_credential(
            PqIssuanceInput::Endorsement(old_endorsement),
            3,
            &old_mod_cfg,
            &challenge,
        )
        .unwrap();
    let resp = moderator.issue(&store, &cred_req, 3, now).unwrap();
    let cred = pending_issue.finish(&resp).unwrap();
    assert_eq!(cred.balance(), 3);
}

#[test]
fn pq_storage_round_trips_and_error_handling() {
    let now = 1_700_000_000;
    let anchor = PqAnchor::generate(b"2026-12".to_vec()).unwrap();
    let set = PqAnchorSet::from_configs(&[anchor.configuration()]).unwrap();
    let moderator = PqModerator::generate(
        url("https://storage.example/pq"),
        b"svc".to_vec(),
        PqEndorsementPolicy::Required(set),
    )
    .unwrap()
    .with_retention(60);
    let store = MemoryStore::default();
    let client = PqClient;

    // PendingGrant storage round-trip
    let (grant_req, pending_grant) = client
        .start_grant(anchor.configuration(), NonZeroU16::new(1).unwrap())
        .unwrap();
    let saved_grant = pending_grant.to_storage_bytes();
    let restored_grant =
        PqPendingGrant::from_storage_bytes(&saved_grant, anchor.configuration()).unwrap();
    let endorsement = restored_grant
        .finish(&anchor.issue(&grant_req).unwrap())
        .unwrap()
        .pop()
        .unwrap();

    // Endorsement storage round-trip (verifies signature on load)
    let saved_endorsement = endorsement.to_storage_bytes();
    let restored_endorsement =
        PqEndorsement::from_storage_bytes(&saved_endorsement, anchor.configuration()).unwrap();

    // PendingIssuance storage round-trip
    let challenge = moderator.redemption_challenge(now).unwrap();
    let (cred_req, pending_issue) = client
        .request_credential(
            PqIssuanceInput::Endorsement(restored_endorsement),
            6,
            moderator.configuration(),
            &challenge,
        )
        .unwrap();
    let saved_issue = pending_issue.to_storage_bytes();
    let restored_issue =
        PqPendingIssuance::from_storage_bytes(&saved_issue, moderator.configuration()).unwrap();

    // Tampered redemption proof must fail
    let mut bad_redemption = cred_req.redemption().to_vec();
    bad_redemption[30] ^= 0x01;
    let bad_req = PqCredentialRequest::from_parts(
        cred_req.endorsement_type(),
        &bad_redemption,
        cred_req.issuance(),
    )
    .unwrap();
    assert!(matches!(
        moderator.issue(&store, &bad_req, 6, now),
        Err(Error::Endorsement(_))
    ));

    // Genuine issuance succeeds
    let cred_resp = moderator.issue(&store, &cred_req, 6, now).unwrap();
    let cred = restored_issue.finish(&cred_resp).unwrap();

    // Credential storage round-trip
    let saved_cred = cred.to_storage_bytes();
    let restored_cred =
        PqCredential::from_storage_bytes(&saved_cred, moderator.configuration()).unwrap();
    assert_eq!(restored_cred.balance(), 6);

    // Overspend fails with Error::Amount and returns the credential unspent
    let too_expensive = moderator.presentation_challenge(7, 0, b"", now).unwrap();
    let err = client.present(restored_cred, &too_expensive).unwrap_err();
    assert!(matches!(err.error, Error::Amount));
    let restored_cred = err.credential;

    // PendingPresentation storage round-trip
    let pres_ch = moderator.presentation_challenge(2, 1, b"", now).unwrap();
    let pending = client.present(restored_cred, &pres_ch).unwrap();
    let saved_pres = pending.to_storage_bytes();
    let restored_pending =
        PqPendingPresentation::from_storage_bytes(&saved_pres, moderator.configuration()).unwrap();

    // Tampered presentation proof must fail
    let mut bad_pres_bytes = restored_pending.presentation().to_bytes();
    bad_pres_bytes[100] ^= 0x01;
    let bad_pres = CredentialPresentation::from_bytes(&bad_pres_bytes).unwrap();
    assert!(matches!(
        moderator.process(
            &store,
            &bad_pres,
            2,
            1,
            b"",
            UpdatePolicy::ReturnCredits(1),
            now,
        ),
        Err(Error::Credential(_))
    ));

    // Valid presentation succeeds
    let outcome = moderator
        .process(
            &store,
            restored_pending.presentation(),
            2,
            1,
            b"",
            UpdatePolicy::ReturnCredits(1),
            now,
        )
        .unwrap();
    let PresentationOutcome::Accepted(update) = outcome else {
        panic!("expected Accepted");
    };

    // Corrupted update fails without losing pending presentation
    let mut bad_update_bytes = update.to_bytes();
    bad_update_bytes[10] ^= 0x01;
    let bad_update = CredentialUpdate::from_bytes(&bad_update_bytes).unwrap();
    let update_err = restored_pending.finish(&bad_update).unwrap_err();
    assert!(matches!(update_err.error, Error::Credential(_)));

    // Retrying with the genuine update succeeds
    let PqCredentialOutcome::Replaced(cred2) = update_err.pending.finish(&update).unwrap() else {
        panic!("expected Replaced");
    };
    assert_eq!(cred2.balance(), 5);

    // After retention expires, recovery returns Error::Replay
    assert!(matches!(
        moderator.recover(
            &store,
            &PqPendingPresentation::from_storage_bytes(&saved_pres, moderator.configuration())
                .unwrap()
                .recovery_handle(),
            now + 120
        ),
        Err(Error::Replay)
    ));
}
