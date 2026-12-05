//! End-to-end post-quantum MOLE flow using VOLE-IHAT (unbound, 1-round
//! stateless Anchor) and VOLE-ACT credentials.
//!
//! Run with: `cargo run --release --example pq_flow`

use std::{num::NonZeroU16, time::Instant};

use guac::{
    Error, PresentationOutcome, UpdatePolicy,
    pq::{
        PqAnchor, PqAnchorSet, PqClient, PqCredentialOutcome, PqEndorsementPolicy, PqIssuanceInput,
        PqModerator,
    },
    storage::MemoryStore,
};
use url::Url;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let t0 = Instant::now();
    let now = 1_700_000_000;
    let epoch = b"2026-Q4".to_vec();

    // 1. Setup: two PQ Anchors (UOV ov-Ip-pkc) and one PQ Moderator.
    let anchor_a = PqAnchor::generate(epoch.clone())?;
    let anchor_b = PqAnchor::generate(epoch)?;
    let anchor_set =
        PqAnchorSet::from_configs(&[anchor_a.configuration(), anchor_b.configuration()])?;

    let endpoint = Url::parse("https://moderator.example/mole/pq")?;
    let moderator = PqModerator::generate(
        endpoint,
        b"pq-demo-service".to_vec(),
        PqEndorsementPolicy::Required(anchor_set),
    )?;
    let store = MemoryStore::default();
    let client = PqClient;
    println!("1. Keygen (2 Anchors + 1 Moderator): {:?}", t0.elapsed());

    // 2. Grant: 1-round stateless VOLE-IHAT issuance of 2 unbound endorsements.
    let t = Instant::now();
    let (grant_req, pending_grant) =
        client.start_grant(anchor_b.configuration(), NonZeroU16::new(2).unwrap())?;
    let grant_resp = anchor_b.issue(&grant_req)?;
    let mut endorsements = pending_grant.finish(&grant_resp)?;
    let endorsement = endorsements.pop().unwrap();
    println!(
        "2. 1-round PQ Grant (2 endorsements): req={} B, resp={} B in {:?}",
        grant_req.to_bytes().len(),
        grant_resp.to_bytes().len(),
        t.elapsed()
    );

    // 3. Issue: redeem unbound VOLE-IHAT endorsement (hiding which Anchor issued it)
    //    for a 10-credit VOLE-ACT credential.
    let t = Instant::now();
    let initial_credits = 10;
    let challenge = moderator.redemption_challenge(now)?;
    let (cred_req, pending_issue) = client.request_credential(
        PqIssuanceInput::Endorsement(endorsement),
        initial_credits,
        moderator.configuration(),
        &challenge,
    )?;
    let cred_resp = moderator.issue(&store, &cred_req, initial_credits, now)?;
    let credential = pending_issue.finish(&cred_resp)?;
    assert_eq!(credential.balance(), 10);
    println!(
        "3. PQ Redeem + Issue (10 credits): redemption={} B, issuance={} B, resp={} B in {:?}",
        cred_req.redemption().len(),
        cred_req.issuance().len(),
        cred_resp.to_bytes().len(),
        t.elapsed()
    );

    // 4. Present #1: spend 3 credits, Moderator refunds 1 credit -> balance 8.
    let t = Instant::now();
    let pres_challenge = moderator.presentation_challenge(3, 2, b"POST /api/action", now)?;
    let pending = client.present(credential, &pres_challenge)?;
    let outcome = moderator.process(
        &store,
        pending.presentation(),
        3,
        2,
        b"POST /api/action",
        UpdatePolicy::ReturnCredits(1),
        now,
    )?;
    let PresentationOutcome::Accepted(update) = outcome else {
        panic!("expected fresh acceptance");
    };
    println!(
        "4. PQ Spend (cost=3, refund=1): presentation={} B, update={} B in {:?}",
        pending.presentation().to_bytes().len(),
        update.to_bytes().len(),
        t.elapsed()
    );

    // 5. Recovery: simulate lost response and recover via RecoveryHandle without resending.
    let recovered = moderator.recover(&store, &pending.recovery_handle(), now + 5)?;
    assert_eq!(recovered, update);
    let PqCredentialOutcome::Replaced(credential) = pending.finish(&recovered)? else {
        panic!("expected replacement credential");
    };
    assert_eq!(credential.balance(), 8);
    println!(
        "5. Recovery verified; replacement balance = {}",
        credential.balance()
    );

    // 6. Present #2: spend 4 credits and consume the credential chain.
    let t = Instant::now();
    let pres_challenge = moderator.presentation_challenge(4, 0, b"POST /api/final", now + 10)?;
    let pending = client.present(credential, &pres_challenge)?;
    let outcome = moderator.process(
        &store,
        pending.presentation(),
        4,
        0,
        b"POST /api/final",
        UpdatePolicy::Consume,
        now + 10,
    )?;
    let PresentationOutcome::Accepted(update) = outcome else {
        panic!("expected fresh acceptance");
    };
    assert!(matches!(
        pending.finish(&update)?,
        PqCredentialOutcome::Consumed
    ));

    // Replaying the same redemption request fails with Error::Replay.
    assert!(matches!(
        moderator.issue(&store, &cred_req, initial_credits, now),
        Err(Error::Replay)
    ));
    println!(
        "6. PQ Consume + replay check passed in {:?} (total {:?})",
        t.elapsed(),
        t0.elapsed()
    );

    Ok(())
}
