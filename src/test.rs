#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::{Client as TokenClient, StellarAssetClient},
    Address, BytesN, Env,
};

fn create_token<'a>(env: &Env, admin: &Address) -> (Address, StellarAssetClient<'a>, TokenClient<'a>) {
    let sac = env.register_stellar_asset_contract_v2(admin.clone());
    let addr = sac.address();
    (
        addr.clone(),
        StellarAssetClient::new(env, &addr),
        TokenClient::new(env, &addr),
    )
}

#[test]
fn test_arm_and_disarm_seat() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(EjectorSeatContract, ());
    let client = EjectorSeatContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let watchtower = Address::generate(&env);
    let owner = Address::generate(&env);
    let watched = Address::generate(&env);
    let exit = Address::generate(&env);

    client.init(&admin, &watchtower);

    let seat = client.arm_seat(
        &owner,
        &watched,
        &exit,
        &1_000_000,
        &950_000,
        &(TRIGGER_FLAG_TOGGLE | TRIGGER_SIGNER_CHANGE),
        &75,
    );
    assert!(seat.active);
    assert_eq!(seat.max_amount, 1_000_000);

    client.disarm_seat(&owner, &watched);
    let stored = client.get_seat(&owner, &watched).unwrap();
    assert!(!stored.active);
}

#[test]
#[should_panic(expected = "Error(Contract, #3)")]
fn test_unauthorized_watchtower_rejected() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(EjectorSeatContract, ());
    let client = EjectorSeatContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let watchtower = Address::generate(&env);
    let rogue = Address::generate(&env);
    let asset = Address::generate(&env);

    client.init(&admin, &watchtower);

    let hash = BytesN::from_array(&env, &[1u8; 32]);
    client.publish_alert(&rogue, &asset, &TRIGGER_FLAG_TOGGLE, &90, &hash);
}

#[test]
#[should_panic(expected = "Error(Contract, #7)")]
fn test_trigger_eject_fails_without_alert() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(EjectorSeatContract, ());
    let client = EjectorSeatContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let watchtower = Address::generate(&env);
    let owner = Address::generate(&env);
    let filler = Address::generate(&env);
    let watched = Address::generate(&env);
    let exit = Address::generate(&env);

    client.init(&admin, &watchtower);
    client.arm_seat(&owner, &watched, &exit, &500, &450, &TRIGGER_FLAG_TOGGLE, &70);

    client.trigger_eject(&owner, &watched, &filler, &500, &480);
}

#[test]
fn test_full_non_custodial_eject_flow() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| {
        l.sequence_number = 12345;
        l.timestamp = 1_700_000_000;
    });

    let contract_id = env.register(EjectorSeatContract, ());
    let client = EjectorSeatContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let watchtower = Address::generate(&env);
    let owner = Address::generate(&env);
    let filler = Address::generate(&env);
    let token_admin = Address::generate(&env);

    let (watched_addr, watched_sac, watched_tok) = create_token(&env, &token_admin);
    let (exit_addr, exit_sac, exit_tok) = create_token(&env, &token_admin);

    watched_sac.mint(&owner, &1_000);
    exit_sac.mint(&filler, &2_000);

    // Owner grants non-custodial allowance to the EjectorSeat contract
    watched_tok.approve(&owner, &contract_id, &1_000, &20_000);

    client.init(&admin, &watchtower);
    client.arm_seat(
        &owner,
        &watched_addr,
        &exit_addr,
        &1_000,
        &900,
        &(TRIGGER_FLAG_TOGGLE | TRIGGER_TOML_TAMPER),
        &80,
    );

    // Watchtower detects CLAWBACK flag enabled and publishes on-chain alert
    let evidence = BytesN::from_array(&env, &[0xAB; 32]);
    client.publish_alert(&watchtower, &watched_addr, &TRIGGER_FLAG_TOGGLE, &95, &evidence);
    assert_eq!(client.get_alert_count(), 1);

    // Filler executes permissionless atomic exit
    client.trigger_eject(&owner, &watched_addr, &filler, &1_000, &940);

    assert_eq!(watched_tok.balance(&owner), 0);
    assert_eq!(watched_tok.balance(&filler), 1_000);
    assert_eq!(exit_tok.balance(&owner), 940);
    assert_eq!(exit_tok.balance(&filler), 1_060);

    let seat_after = client.get_seat(&owner, &watched_addr).unwrap();
    assert!(!seat_after.active);
    assert_eq!(seat_after.triggered_at, 1_700_000_000);
}

#[test]
#[should_panic(expected = "Error(Contract, #10)")]
fn test_slippage_protection_enforced() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(EjectorSeatContract, ());
    let client = EjectorSeatContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let watchtower = Address::generate(&env);
    let owner = Address::generate(&env);
    let filler = Address::generate(&env);
    let token_admin = Address::generate(&env);

    let (watched_addr, watched_sac, watched_tok) = create_token(&env, &token_admin);
    let (exit_addr, exit_sac, _) = create_token(&env, &token_admin);

    watched_sac.mint(&owner, &1_000);
    exit_sac.mint(&filler, &2_000);
    watched_tok.approve(&owner, &contract_id, &1_000, &20_000);

    client.init(&admin, &watchtower);
    client.arm_seat(&owner, &watched_addr, &exit_addr, &1_000, &900, &TRIGGER_FLAG_TOGGLE, &50);

    let evidence = BytesN::from_array(&env, &[0xCD; 32]);
    client.publish_alert(&watchtower, &watched_addr, &TRIGGER_FLAG_TOGGLE, &95, &evidence);

    // Filler tries to give less than min_exit_amount (850 < 900)
    client.trigger_eject(&owner, &watched_addr, &filler, &1_000, &850);
}

#[test]
#[should_panic(expected = "Error(Contract, #11)")]
fn test_stale_alert_before_arm_rejected() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| {
        l.timestamp = 1_000;
    });

    let contract_id = env.register(EjectorSeatContract, ());
    let client = EjectorSeatContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let watchtower = Address::generate(&env);
    let owner = Address::generate(&env);
    let filler = Address::generate(&env);
    let token_admin = Address::generate(&env);

    let (watched_addr, _, _) = create_token(&env, &token_admin);
    let (exit_addr, _, _) = create_token(&env, &token_admin);

    client.init(&admin, &watchtower);

    let evidence = BytesN::from_array(&env, &[0x11; 32]);
    client.publish_alert(&watchtower, &watched_addr, &TRIGGER_FLAG_TOGGLE, &95, &evidence);

    // Owner arms seat AFTER the old alert was published
    env.ledger().with_mut(|l| {
        l.timestamp = 1_500;
    });
    client.arm_seat(&owner, &watched_addr, &exit_addr, &1_000, &900, &TRIGGER_FLAG_TOGGLE, &50);

    client.trigger_eject(&owner, &watched_addr, &filler, &1_000, &950);
}

#[test]
#[should_panic(expected = "Error(Contract, #12)")]
fn test_expired_alert_rejected() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| {
        l.timestamp = 1_000;
    });

    let contract_id = env.register(EjectorSeatContract, ());
    let client = EjectorSeatContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let watchtower = Address::generate(&env);
    let owner = Address::generate(&env);
    let filler = Address::generate(&env);
    let token_admin = Address::generate(&env);

    let (watched_addr, _, _) = create_token(&env, &token_admin);
    let (exit_addr, _, _) = create_token(&env, &token_admin);

    client.init(&admin, &watchtower);
    client.arm_seat(&owner, &watched_addr, &exit_addr, &1_000, &900, &TRIGGER_FLAG_TOGGLE, &50);

    let evidence = BytesN::from_array(&env, &[0x22; 32]);
    client.publish_alert(&watchtower, &watched_addr, &TRIGGER_FLAG_TOGGLE, &95, &evidence);

    // Advance past DEFAULT_ALERT_TTL_SECS (3600)
    env.ledger().with_mut(|l| {
        l.timestamp = 1_000 + DEFAULT_ALERT_TTL_SECS + 1;
    });

    client.trigger_eject(&owner, &watched_addr, &filler, &1_000, &950);
}

#[test]
#[should_panic(expected = "Error(Contract, #7)")]
fn test_clear_alert_prevents_eject() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(EjectorSeatContract, ());
    let client = EjectorSeatContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let watchtower = Address::generate(&env);
    let owner = Address::generate(&env);
    let filler = Address::generate(&env);
    let token_admin = Address::generate(&env);

    let (watched_addr, _, _) = create_token(&env, &token_admin);
    let (exit_addr, _, _) = create_token(&env, &token_admin);

    client.init(&admin, &watchtower);
    client.arm_seat(&owner, &watched_addr, &exit_addr, &1_000, &900, &TRIGGER_FLAG_TOGGLE, &50);

    let evidence = BytesN::from_array(&env, &[0x33; 32]);
    client.publish_alert(&watchtower, &watched_addr, &TRIGGER_FLAG_TOGGLE, &95, &evidence);
    assert!(client.get_alert(&watched_addr).is_some());

    client.clear_alert(&admin, &watched_addr);
    assert!(client.get_alert(&watched_addr).is_none());

    client.trigger_eject(&owner, &watched_addr, &filler, &1_000, &950);
}

#[test]
fn test_partial_fill_proportional_slippage() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(EjectorSeatContract, ());
    let client = EjectorSeatContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let watchtower = Address::generate(&env);
    let owner = Address::generate(&env);
    let filler = Address::generate(&env);
    let token_admin = Address::generate(&env);

    let (watched_addr, watched_sac, watched_tok) = create_token(&env, &token_admin);
    let (exit_addr, exit_sac, exit_tok) = create_token(&env, &token_admin);

    watched_sac.mint(&owner, &500);
    exit_sac.mint(&filler, &1_000);
    watched_tok.approve(&owner, &contract_id, &500, &20_000);

    client.init(&admin, &watchtower);
    // Max 1000 -> Min 900 (0.9 ratio). Owner now only has 500, so proportional min is 450.
    client.arm_seat(&owner, &watched_addr, &exit_addr, &1_000, &900, &TRIGGER_FLAG_TOGGLE, &50);
    client.extend_seat_ttl(&owner, &watched_addr);

    let evidence = BytesN::from_array(&env, &[0x44; 32]);
    client.publish_alert(&watchtower, &watched_addr, &TRIGGER_FLAG_TOGGLE, &95, &evidence);

    client.trigger_eject(&owner, &watched_addr, &filler, &500, &450);
    assert_eq!(watched_tok.balance(&owner), 0);
    assert_eq!(exit_tok.balance(&owner), 450);
}

#[test]
#[should_panic(expected = "Error(Contract, #3)")]
fn test_set_admin_and_revoke_watchtower() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(EjectorSeatContract, ());
    let client = EjectorSeatContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let new_admin = Address::generate(&env);
    let watchtower = Address::generate(&env);
    let asset = Address::generate(&env);

    client.init(&admin, &watchtower);
    client.set_admin(&new_admin);
    client.set_watchtower(&watchtower, &false);

    let evidence = BytesN::from_array(&env, &[0x55; 32]);
    client.publish_alert(&watchtower, &asset, &TRIGGER_FLAG_TOGGLE, &95, &evidence);
}

#[test]
fn test_manual_eject_flow() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(EjectorSeatContract, ());
    let client = EjectorSeatContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let watchtower = Address::generate(&env);
    let owner = Address::generate(&env);
    let filler = Address::generate(&env);
    let token_admin = Address::generate(&env);

    let (watched_addr, watched_sac, watched_tok) = create_token(&env, &token_admin);
    let (exit_addr, exit_sac, exit_tok) = create_token(&env, &token_admin);

    watched_sac.mint(&owner, &1_000);
    exit_sac.mint(&filler, &1_000);
    watched_tok.approve(&owner, &contract_id, &1_000, &20_000);

    client.init(&admin, &watchtower);
    client.arm_seat(&owner, &watched_addr, &exit_addr, &1_000, &900, &TRIGGER_FLAG_TOGGLE, &80);

    // Owner manually ejects without waiting for an alert
    client.manual_eject(&owner, &watched_addr, &filler, &1_000, &910);
    assert_eq!(watched_tok.balance(&owner), 0);
    assert_eq!(exit_tok.balance(&owner), 910);
}

#[test]
fn test_multi_watchtower_quorum_alert() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(EjectorSeatContract, ());
    let client = EjectorSeatContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let wt1 = Address::generate(&env);
    let wt2 = Address::generate(&env);
    let owner = Address::generate(&env);
    let filler = Address::generate(&env);
    let token_admin = Address::generate(&env);

    let (watched_addr, watched_sac, watched_tok) = create_token(&env, &token_admin);
    let (exit_addr, exit_sac, exit_tok) = create_token(&env, &token_admin);

    watched_sac.mint(&owner, &1_000);
    exit_sac.mint(&filler, &1_000);
    watched_tok.approve(&owner, &contract_id, &1_000, &20_000);

    client.init(&admin, &wt1);
    client.set_watchtower(&wt2, &true);
    client.set_quorum(&2);
    assert_eq!(client.get_quorum(), 2);

    client.arm_seat(&owner, &watched_addr, &exit_addr, &1_000, &900, &TRIGGER_FLAG_TOGGLE, &80);

    let evidence = BytesN::from_array(&env, &[0x99; 32]);
    // First vote from wt1 -> not finalized yet
    client.publish_alert(&wt1, &watched_addr, &TRIGGER_FLAG_TOGGLE, &95, &evidence);
    assert!(client.get_alert(&watched_addr).is_none());

    // Duplicate vote from wt1 -> still not finalized
    client.publish_alert(&wt1, &watched_addr, &TRIGGER_FLAG_TOGGLE, &95, &evidence);
    assert!(client.get_alert(&watched_addr).is_none());

    // Second distinct vote from wt2 -> finalized!
    client.publish_alert(&wt2, &watched_addr, &TRIGGER_FLAG_TOGGLE, &95, &evidence);
    assert!(client.get_alert(&watched_addr).is_some());
    assert_eq!(client.get_alert_count(), 1);

    client.trigger_eject(&owner, &watched_addr, &filler, &1_000, &920);
    assert_eq!(watched_tok.balance(&owner), 0);
    assert_eq!(exit_tok.balance(&owner), 920);
}
