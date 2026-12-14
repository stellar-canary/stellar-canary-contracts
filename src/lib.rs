#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, Address, BytesN,
    Env, Vec,
};

/// Trigger bitmask flags matching Watchtower incident types.
pub const TRIGGER_SIGNER_CHANGE: u32 = 1 << 0; // 1
pub const TRIGGER_FLAG_TOGGLE: u32 = 1 << 1; // 2
pub const TRIGGER_TOML_TAMPER: u32 = 1 << 2; // 4
pub const TRIGGER_SUPPLY_SPIKE: u32 = 1 << 3; // 8
pub const TRIGGER_CRITICAL_SCORE: u32 = 1 << 4; // 16
/// Default alert validity window (1 hour).
pub const DEFAULT_ALERT_TTL_SECS: u64 = 3600;

/// Ledger TTL thresholds & extension targets (~5s/ledger -> 17,280 ≈ 1 day, 518,400 ≈ 30 days).
const INSTANCE_TTL_THRESHOLD: u32 = 17_280;
const INSTANCE_TTL_EXTEND_TO: u32 = 518_400;
const PERSISTENT_TTL_THRESHOLD: u32 = 17_280;
const PERSISTENT_TTL_EXTEND_TO: u32 = 518_400;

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
    QuorumThreshold,
    AlertVotes(Address, u32, BytesN<32>), // (asset, trigger_flags, evidence_hash)
}

#[contractevent(topics = ["admin", "changed"])]
pub struct AdminChangedEvent {
    pub new_admin: Address,
}

#[contractevent(topics = ["seat", "armed"])]
pub struct SeatArmedEvent {
    pub owner: Address,
    pub watched_token: Address,
}

#[contractevent(topics = ["seat", "disarmed"])]
pub struct SeatDisarmedEvent {
    pub owner: Address,
    pub watched_token: Address,
}

#[contractevent(topics = ["canary", "vote"])]
pub struct CanaryVoteEvent {
    pub asset: Address,
    pub trigger_flags: u32,
    pub votes: u32,
}

#[contractevent(topics = ["canary", "alert"])]
pub struct CanaryAlertEvent {
    pub asset: Address,
    pub trigger_flags: u32,
    pub severity: u32,
}

#[contractevent(topics = ["canary", "cleared"])]
pub struct CanaryClearedEvent {
    pub asset: Address,
}

#[contractevent(topics = ["eject", "executed"])]
pub struct EjectExecutedEvent {
    pub owner: Address,
    pub watched_token: Address,
    pub amount_in: i128,
    pub exit_amount: i128,
}

#[contractevent(topics = ["eject", "manual"])]
pub struct EjectManualEvent {
    pub owner: Address,
    pub watched_token: Address,
    pub amount_in: i128,
    pub exit_amount: i128,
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
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
        let wt_key = DataKey::Watchtower(initial_watchtower);
        env.storage().persistent().set(&wt_key, &true);
        env.storage().instance().set(&DataKey::AlertCount, &0u64);
        env.storage().instance().set(&DataKey::QuorumThreshold, &1u32);
        Self::extend_instance_ttl(&env);
        Self::extend_persistent_ttl(&env, &wt_key);
        Ok(())
    }

    /// Admin-only: transfer admin role to a new address.
    pub fn set_admin(env: Env, new_admin: Address) -> Result<(), EjectorError> {
        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(EjectorError::NotInitialized)?;
        admin.require_auth();

        env.storage().instance().set(&DataKey::Admin, &new_admin);
        Self::extend_instance_ttl(&env);
        AdminChangedEvent { new_admin }.publish(&env);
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

        let wt_key = DataKey::Watchtower(watchtower);
        env.storage().persistent().set(&wt_key, &enabled);
        Self::extend_instance_ttl(&env);
        Self::extend_persistent_ttl(&env, &wt_key);
        Ok(())
    }

    /// Admin-only: set M-of-N watchtower quorum required to finalize an alert.
    pub fn set_quorum(env: Env, threshold: u32) -> Result<(), EjectorError> {
        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(EjectorError::NotInitialized)?;
        admin.require_auth();

        if threshold == 0 {
            return Err(EjectorError::InvalidPolicy);
        }

        env.storage()
            .instance()
            .set(&DataKey::QuorumThreshold, &threshold);
        Self::extend_instance_ttl(&env);
        Ok(())
    }

    /// Read the current Watchtower quorum threshold (defaults to 1).
    pub fn get_quorum(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::QuorumThreshold)
            .unwrap_or(1)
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

        let seat_key = DataKey::Seat(owner.clone(), watched_token.clone());
        env.storage().persistent().set(&seat_key, &policy);
        Self::extend_persistent_ttl(&env, &seat_key);
        Self::extend_instance_ttl(&env);

        SeatArmedEvent {
            owner,
            watched_token,
        }
        .publish(&env);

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
        Self::extend_persistent_ttl(&env, &key);

        SeatDisarmedEvent {
            owner,
            watched_token,
        }
        .publish(&env);
        Ok(())
    }

    /// Permissionless keeper helper to extend a SeatPolicy entry's storage TTL.
    pub fn extend_seat_ttl(
        env: Env,
        owner: Address,
        watched_token: Address,
    ) -> Result<(), EjectorError> {
        let key = DataKey::Seat(owner, watched_token);
        if !env.storage().persistent().has(&key) {
            return Err(EjectorError::SeatNotFound);
        }
        Self::extend_persistent_ttl(&env, &key);
        Self::extend_instance_ttl(&env);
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
        let quorum = Self::get_quorum(env.clone());

        if quorum > 1 {
            let vote_key =
                DataKey::AlertVotes(asset.clone(), trigger_flags, evidence_hash.clone());
            let mut votes: Vec<Address> = env
                .storage()
                .persistent()
                .get(&vote_key)
                .unwrap_or_else(|| Vec::new(&env));

            if !votes.contains(&reporter) {
                votes.push_back(reporter.clone());
            }

            if votes.len() < quorum {
                env.storage().persistent().set(&vote_key, &votes);
                Self::extend_persistent_ttl(&env, &vote_key);
                Self::extend_instance_ttl(&env);

                CanaryVoteEvent {
                    asset: asset.clone(),
                    trigger_flags,
                    votes: votes.len(),
                }
                .publish(&env);

                return Ok(CanaryAlert {
                    asset,
                    trigger_flags,
                    severity,
                    ledger: env.ledger().sequence(),
                    timestamp: now,
                    expires_at: now.saturating_add(DEFAULT_ALERT_TTL_SECS),
                    evidence_hash,
                    reporter,
                });
            }

            env.storage().persistent().remove(&vote_key);
        }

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

        let alert_key = DataKey::Alert(asset.clone());
        env.storage().persistent().set(&alert_key, &alert);
        Self::extend_persistent_ttl(&env, &alert_key);

        let count: u64 = env
            .storage()
            .instance()
            .get(&DataKey::AlertCount)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::AlertCount, &(count + 1));
        Self::extend_instance_ttl(&env);

        CanaryAlertEvent {
            asset,
            trigger_flags,
            severity,
        }
        .publish(&env);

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
        CanaryClearedEvent { asset }.publish(&env);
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
        Self::extend_persistent_ttl(&env, &key);
        Self::extend_instance_ttl(&env);

        EjectExecutedEvent {
            owner,
            watched_token,
            amount_in,
            exit_amount,
        }
        .publish(&env);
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
        Self::extend_persistent_ttl(&env, &key);
        Self::extend_instance_ttl(&env);

        EjectManualEvent {
            owner,
            watched_token,
            amount_in,
            exit_amount,
        }
        .publish(&env);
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
        // Proportional slippage floor (ceiling division) so partial/reduced-balance exits
        // still enforce the exact same minimum exit price per unit.
        let required_min_exit = seat
            .min_exit_amount
            .checked_mul(amount_in)
            .and_then(|v| v.checked_add(seat.max_amount - 1))
            .map(|v| v / seat.max_amount)
            .ok_or(EjectorError::InvalidPolicy)?;
        if exit_amount < required_min_exit {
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

    fn extend_instance_ttl(env: &Env) {
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
    }

    fn extend_persistent_ttl(env: &Env, key: &DataKey) {
        env.storage()
            .persistent()
            .extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND_TO);
    }
}

#[cfg(test)]
mod test;
