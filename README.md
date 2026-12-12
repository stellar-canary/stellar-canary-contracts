# stellar-canary-contracts

Non-custodial **Ejector Seat** Soroban smart contract (`ejector-seat`) for the [Stellar Canary](https://github.com/stellar-canary) security immune system.

---

## How It Works

1. **Zero Custody:** Token holders keep their assets in their own Stellar account and grant a Soroban Asset Contract (SAC) `approve` allowance to `EjectorSeatContract`.
2. **Policy Arming (`arm_seat`):** The holder defines `watched_token`, `exit_token` (e.g. USDC/XLM), `max_amount`, `min_exit_amount` (hard slippage floor), a `trigger_mask` bitmask, and `min_severity` (`0–100`).
3. **Watchtower Alerting (`publish_alert`):** Authorized Watchtowers publish `CanaryAlert` records with `trigger_flags`, `severity`, ledger sequence, and a SHA-256 `evidence_hash`.
4. **Permissionless Atomic Exit (`trigger_eject`):** Once a matching alert exists (`(alert.trigger_flags & seat.trigger_mask) != 0 && alert.severity >= seat.min_severity`), any liquidity filler can atomically pull `watched_token` via `transfer_from` and deliver `exit_token >= min_exit_amount` to the holder.

---

## Trigger Bitmask Constants

| Constant | Bit | Value | Meaning |
|---|---|---|---|
| `TRIGGER_SIGNER_CHANGE` | `1 << 0` | `1` | Issuer multisig signers or thresholds modified |
| `TRIGGER_FLAG_TOGGLE` | `1 << 1` | `2` | `AUTH_CLAWBACK_ENABLED`, `AUTH_REVOCABLE`, or `AUTH_IMMUTABLE` toggled |
| `TRIGGER_TOML_TAMPER` | `1 << 2` | `4` | `home_domain` or `stellar.toml` SHA-256 altered |
| `TRIGGER_SUPPLY_SPIKE` | `1 << 3` | `8` | Sudden supply mint spike |
| `TRIGGER_CRITICAL_SCORE` | `1 << 4` | `16` | Composite Trust Score dropped below critical threshold |

---

## Contract Interface

### Methods
- `init(env, admin: Address, initial_watchtower: Address)`
- `set_watchtower(env, watchtower: Address, enabled: bool)` *(admin only)*
- `arm_seat(env, owner, watched_token, exit_token, max_amount, min_exit_amount, trigger_mask, min_severity) -> SeatPolicy` *(owner auth)*
- `disarm_seat(env, owner, watched_token)` *(owner auth)*
- `get_seat(env, owner, watched_token) -> Option<SeatPolicy>`
- `publish_alert(env, reporter, asset, trigger_flags, severity, evidence_hash) -> CanaryAlert` *(authorized watchtower auth)*
- `get_alert(env, asset) -> Option<CanaryAlert>`
- `get_alert_count(env) -> u64`
- `trigger_eject(env, owner, watched_token, filler, amount_in, exit_amount)` *(filler auth, gated by matching `CanaryAlert`)*
- `manual_eject(env, owner, watched_token, filler, amount_in, exit_amount)` *(owner + filler auth)*

### Error Codes (`EjectorError`)
- `1`: `AlreadyInitialized`
- `2`: `NotInitialized`
- `3`: `UnauthorizedWatchtower`
- `4`: `InvalidPolicy`
- `5`: `SeatNotFound`
- `6`: `SeatInactive`
- `7`: `NoMatchingAlert`
- `8`: `SeverityTooLow`
- `9`: `AmountExceedsMax`
- `10`: `SlippageExceeded`

---

## Build, Test & Deploy

### Prerequisites
- Rust `1.84+` with `wasm32v1-none` target (`rustup target add wasm32v1-none`)
- Stellar CLI `30.0.0+` (`stellar --version`)

### Run Unit Tests
```bash
cargo test
```
Covers: `test_arm_and_disarm_seat`, `test_unauthorized_watchtower_rejected`, `test_trigger_eject_fails_without_alert`, `test_full_non_custodial_eject_flow`, and `test_slippage_protection_enforced`.

### Build Optimized WASM
```bash
stellar contract build
```
Outputs `target/wasm32v1-none/release/ejector_seat.wasm`.

### Deploy to Stellar Testnet
```bash
stellar contract deploy \
  --wasm target/wasm32v1-none/release/ejector_seat.wasm \
  --source <YOUR_IDENTITY> \
  --network testnet
```

---

## CLI Invocation Examples (`stellar contract invoke`)

Assuming `CONTRACT_ID` is your deployed contract address:

### 1. Initialize Contract
```bash
stellar contract invoke \
  --id $CONTRACT_ID \
  --source admin \
  --network testnet \
  -- init \
  --admin <ADMIN_G_ADDRESS> \
  --initial_watchtower <WATCHTOWER_G_ADDRESS>
```

### 2. Arm a Non-Custodial Ejector Seat
First grant SAC allowance from `owner` to `$CONTRACT_ID`, then arm the seat:
```bash
stellar contract invoke \
  --id $CONTRACT_ID \
  --source owner \
  --network testnet \
  -- arm_seat \
  --owner <OWNER_G_ADDRESS> \
  --watched_token <WATCHED_SAC_C_ADDRESS> \
  --exit_token <USDC_SAC_C_ADDRESS> \
  --max_amount 1000000000 \
  --min_exit_amount 900000000 \
  --trigger_mask 6 \
  --min_severity 75
```
*(Here `trigger_mask = 6` equals `TRIGGER_FLAG_TOGGLE (2) | TRIGGER_TOML_TAMPER (4)`.)*

### 3. Watchtower Publishes a Verified Alert
```bash
stellar contract invoke \
  --id $CONTRACT_ID \
  --source watchtower \
  --network testnet \
  -- publish_alert \
  --reporter <WATCHTOWER_G_ADDRESS> \
  --asset <WATCHED_SAC_C_ADDRESS> \
  --trigger_flags 2 \
  --severity 95 \
  --evidence_hash <64_HEX_CHAR_SHA256>
```

### 4. Permissionless Atomic Exit (`trigger_eject`)
```bash
stellar contract invoke \
  --id $CONTRACT_ID \
  --source filler \
  --network testnet \
  -- trigger_eject \
  --owner <OWNER_G_ADDRESS> \
  --watched_token <WATCHED_SAC_C_ADDRESS> \
  --filler <FILLER_G_ADDRESS> \
  --amount_in 1000000000 \
  --exit_amount 940000000
```

---

## Storage Layout & Soroban TTL Lifecycle

| `DataKey` Variant | Storage Tier | Purpose |
|---|---|---|
| `Admin` | `instance()` | Contract administrator address |
| `AlertCount` | `instance()` | Monotonic counter of published `CanaryAlert` records |
| `Watchtower(Address)` | `persistent()` | `bool` authorization flag per Watchtower reporter |
| `Seat(Address, Address)` | `persistent()` | `(owner, watched_token) -> SeatPolicy` |
| `Alert(Address)` | `persistent()` | `asset -> CanaryAlert` (latest verified alert) |

> **Soroban TTL Note:** In production, `SeatPolicy` and `Watchtower` persistent entries should have their ledger TTL periodically extended via `env.storage().persistent().extend_ttl(...)` or an off-chain TTL keeper so long-lived seats are never archived off-ledger.

---

## Contributing & License

Pull requests are welcome. Please run `cargo test` and `stellar contract build` before submitting changes.

Licensed under the [MIT License](./LICENSE).
