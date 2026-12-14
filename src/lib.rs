#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, symbol_short, token, Address, BytesN, Env,
};

/// Trigger bitmask flags matching Watchtower incident types.
pub const TRIGGER_SIGNER_CHANGE: u32 = 1 << 0; // 1
pub const TRIGGER_FLAG_TOGGLE: u32 = 1 << 1; // 2
pub const TRIGGER_TOML_TAMPER: u32 = 1 << 2; // 4
pub const TRIGGER_SUPPLY_SPIKE: u32 = 1 << 3; // 8
pub const TRIGGER_CRITICAL_SCORE: u32 = 1 << 4; // 16
/// Default alert validity window (1 hour).
pub const DEFAULT_ALERT_TTL_SECS: u64 = 3600;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum EjectorError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    UnauthorizedWatchtower = 3,
    InvalidPolicy = 4,
    SeatNotFound = 5,
    SeatInactive = 6,
    NoMatchingAlert = 7,
    SeverityTooLow = 8,
    AmountExceedsMax = 9,
    SlippageExceeded = 10,
    AlertStale = 11,
    AlertExpired = 12,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeatPolicy {
    pub owner: Address,
    pub watched_token: Address,
    pub exit_token: Address,
    pub max_amount: i128,
    pub min_exit_amount: i128,
    pub trigger_mask: u32,
    pub min_severity: u32,
    pub active: bool,
    pub armed_at: u64,
    pub triggered_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanaryAlert {
    pub asset: Address,
    pub trigger_flags: u32,
    pub severity: u32,
    pub ledger: u32,
    pub timestamp: u64,
    pub expires_at: u64,
    pub evidence_hash: BytesN<32>,
    pub reporter: Address,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Watchtower(Address),
    Seat(Address, Address), // (owner, watched_token)
    Alert(Address),         // asset
    AlertCount,
}

#[contract]
pub struct EjectorSeatContract;

#[contractimpl]
impl EjectorSeatContract {
    /// Initialize contract with an admin and an initial authorized Watchtower.
    pub fn init(env: Env, admin: Address, initial_watchtower: Address) -> Result<(), EjectorError> {
        if env.storage().instance().has(&DataKey::Admin) {
            return Err(EjectorError::AlreadyInitialized);
        }
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage()
            .persistent()
            .set(&DataKey::Watchtower(initial_watchtower), &true);
        env.storage().instance().set(&DataKey::AlertCount, &0u64);
        Ok(())
    }

    /// Admin-only: authorize or revoke a Watchtower reporter address.
    pub fn set_watchtower(
        env: Env,
        watchtower: Address,
        enabled: bool,
    ) -> Result<(), EjectorError> {
        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(EjectorError::NotInitialized)?;
        admin.require_auth();

        env.storage()
            .persistent()
            .set(&DataKey::Watchtower(watchtower), &enabled);
        Ok(())
    }

    /// Arm a non-custodial Ejector Seat.
    /// Tokens remain in `owner`'s wallet; `owner` grants SAC allowance to this contract separately.
    #[allow(clippy::too_many_arguments)]
    pub fn arm_seat(
        env: Env,
        owner: Address,
        watched_token: Address,
        exit_token: Address,
        max_amount: i128,
        min_exit_amount: i128,
        trigger_mask: u32,
        min_severity: u32,
    ) -> Result<SeatPolicy, EjectorError> {
        owner.require_auth();

        if max_amount <= 0
            || min_exit_amount <= 0
            || trigger_mask == 0
            || min_severity > 100
            || watched_token == exit_token
        {
            return Err(EjectorError::InvalidPolicy);
        }

        let policy = SeatPolicy {
            owner: owner.clone(),
            watched_token: watched_token.clone(),
            exit_token,
            max_amount,
            min_exit_amount,
            trigger_mask,
            min_severity,
            active: true,
            armed_at: env.ledger().timestamp(),
            triggered_at: 0,
        };

        env.storage()
            .persistent()
            .set(&DataKey::Seat(owner.clone(), watched_token.clone()), &policy);

        env.events()
            .publish((symbol_short!("seat"), symbol_short!("armed")), (owner, watched_token));

        Ok(policy)
    }

    /// Disarm an active Ejector Seat.
    pub fn disarm_seat(
        env: Env,
        owner: Address,
        watched_token: Address,
    ) -> Result<(), EjectorError> {
        owner.require_auth();

        let key = DataKey::Seat(owner.clone(), watched_token.clone());
        let mut seat: SeatPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(EjectorError::SeatNotFound)?;

        seat.active = false;
        env.storage().persistent().set(&key, &seat);

        env.events().publish(
            (symbol_short!("seat"), symbol_short!("disarmed")),
            (owner, watched_token),
        );
        Ok(())
    }

    /// Read an Ejector Seat policy.
    pub fn get_seat(env: Env, owner: Address, watched_token: Address) -> Option<SeatPolicy> {
        env.storage()
            .persistent()
            .get(&DataKey::Seat(owner, watched_token))
    }

    /// Authorized Watchtower publishes a verified red-flag CanaryAlert for an asset.
    pub fn publish_alert(
        env: Env,
        reporter: Address,
        asset: Address,
        trigger_flags: u32,
        severity: u32,
        evidence_hash: BytesN<32>,
    ) -> Result<CanaryAlert, EjectorError> {
        reporter.require_auth();

        let is_authorized: bool = env
            .storage()
            .persistent()
            .get(&DataKey::Watchtower(reporter.clone()))
            .unwrap_or(false);
        if !is_authorized {
            return Err(EjectorError::UnauthorizedWatchtower);
        }

        if trigger_flags == 0 || severity > 100 {
            return Err(EjectorError::InvalidPolicy);
        }

        let now = env.ledger().timestamp();
        let alert = CanaryAlert {
            asset: asset.clone(),
            trigger_flags,
            severity,
            ledger: env.ledger().sequence(),
            timestamp: now,
            expires_at: now.saturating_add(DEFAULT_ALERT_TTL_SECS),
            evidence_hash,
            reporter,
        };

        env.storage()
            .persistent()
            .set(&DataKey::Alert(asset.clone()), &alert);

        let count: u64 = env
            .storage()
            .instance()
            .get(&DataKey::AlertCount)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::AlertCount, &(count + 1));

        env.events().publish(
            (symbol_short!("canary"), symbol_short!("alert")),
            (asset, trigger_flags, severity),
        );

        Ok(alert)
    }

    /// Read the latest CanaryAlert for an asset.
    pub fn get_alert(env: Env, asset: Address) -> Option<CanaryAlert> {
        env.storage().persistent().get(&DataKey::Alert(asset))
    }

    /// Admin or authorized Watchtower clears a resolved alert for an asset.
    pub fn clear_alert(env: Env, caller: Address, asset: Address) -> Result<(), EjectorError> {
        caller.require_auth();

        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(EjectorError::NotInitialized)?;
        let is_watchtower: bool = env
            .storage()
            .persistent()
            .get(&DataKey::Watchtower(caller.clone()))
            .unwrap_or(false);

        if caller != admin && !is_watchtower {
            return Err(EjectorError::UnauthorizedWatchtower);
        }

        env.storage().persistent().remove(&DataKey::Alert(asset.clone()));
        env.events()
            .publish((symbol_short!("canary"), symbol_short!("cleared")), asset);
        Ok(())
    }

    /// Total number of alerts published on-chain.
    pub fn get_alert_count(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::AlertCount)
            .unwrap_or(0)
    }

    /// Permissionless atomic exit once a matching CanaryAlert is active on-chain.
    /// Pulls `amount_in` of `watched_token` from `owner` (via SAC allowance) to `filler`,
    /// and atomically transfers `exit_amount` of `exit_token` from `filler` to `owner`.
    pub fn trigger_eject(
        env: Env,
        owner: Address,
        watched_token: Address,
        filler: Address,
        amount_in: i128,
        exit_amount: i128,
    ) -> Result<(), EjectorError> {
        filler.require_auth();

        let key = DataKey::Seat(owner.clone(), watched_token.clone());
        let mut seat: SeatPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(EjectorError::SeatNotFound)?;

        if !seat.active {
            return Err(EjectorError::SeatInactive);
        }

        let alert: CanaryAlert = env
            .storage()
            .persistent()
            .get(&DataKey::Alert(watched_token.clone()))
            .ok_or(EjectorError::NoMatchingAlert)?;

        if (alert.trigger_flags & seat.trigger_mask) == 0 {
            return Err(EjectorError::NoMatchingAlert);
        }
        if alert.severity < seat.min_severity {
            return Err(EjectorError::SeverityTooLow);
        }
        if alert.timestamp < seat.armed_at {
            return Err(EjectorError::AlertStale);
        }
        if env.ledger().timestamp() > alert.expires_at {
            return Err(EjectorError::AlertExpired);
        }

        Self::execute_swap(&env, &mut seat, &filler, amount_in, exit_amount)?;
        env.storage().persistent().set(&key, &seat);

        env.events().publish(
            (symbol_short!("eject"), symbol_short!("executed")),
            (owner, watched_token, amount_in, exit_amount),
        );
        Ok(())
    }

    /// Owner-initiated immediate exit without waiting for a Watchtower alert.
    pub fn manual_eject(
        env: Env,
        owner: Address,
        watched_token: Address,
        filler: Address,
        amount_in: i128,
        exit_amount: i128,
    ) -> Result<(), EjectorError> {
        owner.require_auth();
        filler.require_auth();

        let key = DataKey::Seat(owner.clone(), watched_token.clone());
        let mut seat: SeatPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(EjectorError::SeatNotFound)?;

        if !seat.active {
            return Err(EjectorError::SeatInactive);
        }

        Self::execute_swap(&env, &mut seat, &filler, amount_in, exit_amount)?;
        env.storage().persistent().set(&key, &seat);

        env.events().publish(
            (symbol_short!("eject"), symbol_short!("manual")),
            (owner, watched_token, amount_in, exit_amount),
        );
        Ok(())
    }

    fn execute_swap(
        env: &Env,
        seat: &mut SeatPolicy,
        filler: &Address,
        amount_in: i128,
        exit_amount: i128,
    ) -> Result<(), EjectorError> {
        if amount_in <= 0 || amount_in > seat.max_amount {
            return Err(EjectorError::AmountExceedsMax);
        }
        if exit_amount < seat.min_exit_amount {
            return Err(EjectorError::SlippageExceeded);
        }

        let contract_addr = env.current_contract_address();
        let watched_client = token::Client::new(env, &seat.watched_token);
        let exit_client = token::Client::new(env, &seat.exit_token);

        watched_client.transfer_from(&contract_addr, &seat.owner, filler, &amount_in);
        exit_client.transfer(filler, &seat.owner, &exit_amount);

        seat.active = false;
        seat.triggered_at = env.ledger().timestamp();
        Ok(())
    }
}

#[cfg(test)]
mod test;
