# stellar-canary-contracts

[![CI](https://github.com/stellar-canary/stellar-canary-contracts/actions/workflows/ci.yml/badge.svg)](https://github.com/stellar-canary/stellar-canary-contracts/actions/workflows/ci.yml)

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
- `init(env, admin: Address, initial_watchtower: Address)` *(requires `admin` auth)*
- `set_admin(env, new_admin: Address)` *(admin only)*
- `set_watchtower(env, watchtower: Address, enabled: bool)` *(admin only)*
- `set_quorum(env, threshold: u32)` *(admin only; enables M-of-N watchtower quorum)*
- `get_quorum(env) -> u32`
- `arm_seat(env, owner, watched_token, exit_token, max_amount, min_exit_amount, trigger_mask, min_severity) -> SeatPolicy` *(owner auth)*
- `disarm_seat(env, owner, watched_token)` *(owner auth)*
- `extend_seat_ttl(env, owner, watched_token)` *(permissionless TTL keeper)*
- `get_seat(env, owner, watched_token) -> Option<SeatPolicy>`
- `publish_alert(env, reporter, asset, trigger_flags, severity, evidence_hash) -> CanaryAlert` *(authorized watchtower auth; supports M-of-N quorum)*
- `clear_alert(env, caller, asset)` *(admin or authorized watchtower auth)*
- `get_alert(env, asset) -> Option<CanaryAlert>`
- `get_alert_count(env) -> u64`
- `trigger_eject(env, owner, watched_token, filler, amount_in, exit_amount)` *(filler auth, gated by fresh non-expired `CanaryAlert` & proportional slippage floor)*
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
- `11`: `AlertStale`
- `12`: `AlertExpired`

---

## Build, Test & Deploy

### Prerequisites
- Rust `1.84+` with `wasm32v1-none` target (`rustup target add wasm32v1-none`)
- Stellar CLI `30.0.0+` (`stellar --version`)

### Run Unit Tests & Clippy
```bash
cargo test
cargo clippy --all-targets -- -D warnings
```
Covers 12 unit tests including: `test_arm_and_disarm_seat`, `test_unauthorized_watchtower_rejected`, `test_trigger_eject_fails_without_alert`, `test_full_non_custodial_eject_flow`, `test_slippage_protection_enforced`, `test_stale_alert_before_arm_rejected`, `test_expired_alert_rejected`, `test_clear_alert_prevents_eject`, `test_partial_fill_proportional_slippage`, `test_set_admin_and_revoke_watchtower`, `test_manual_eject_flow`, and `test_multi_watchtower_quorum_alert`.

### Build Optimized WASM
```bash
stellar contract build
```
Outputs `target/wasm32v1-none/release/ejector_seat.wasm`.

### Deploy to Stellar Testnet
```bash
SOURCE_IDENTITY=deployer ADMIN_ADDR=G... WATCHTOWER_ADDR=G... ./scripts/deploy-testnet.sh
```
Or manually:
```bash
stellar contract deploy \
  --wasm target/wasm32v1-none/release/ejector_seat.wasm \
  --source <YOUR_IDENTITY> \
  --network testnet
```

### Live Testnet Deployment
- **Contract ID:** `CDCMLNLSOXRVT7M2TXELTPJESYZHLFC2FS3H6Q62USXORWMAHYVJSSJ4`
- **Admin & Initial Watchtower:** `GBNH2VUUT67MTHQHNWMQOYWUMJXUIIUVYIOCSWNF5Q5IYZHUXYPPRHAB`
- **WASM SHA-256:** `24edef3bc135b8b66ab716a3a7b80a4cd416f21051551c02aae5ec53f341bfdf`
- **Stellar Expert:** [View Contract on Testnet](https://stellar.expert/explorer/testnet/contract/CDCMLNLSOXRVT7M2TXELTPJESYZHLFC2FS3H6Q62USXORWMAHYVJSSJ4)
- **Stellar Lab:** [Inspect Contract on Stellar Lab](https://lab.stellar.org/r/testnet/contract/CDCMLNLSOXRVT7M2TXELTPJESYZHLFC2FS3H6Q62USXORWMAHYVJSSJ4)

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
| `QuorumThreshold` | `instance()` | M-of-N watchtower quorum threshold (defaults to `1`) |
| `Watchtower(Address)` | `persistent()` | `bool` authorization flag per Watchtower reporter |
| `Seat(Address, Address)` | `persistent()` | `(owner, watched_token) -> SeatPolicy` |
| `Alert(Address)` | `persistent()` | `asset -> CanaryAlert` (latest verified alert, 1h TTL) |
| `AlertVotes(Address, u32, BytesN<32>)` | `persistent()` | Pending watchtower votes for M-of-N quorum |

> **Soroban TTL Lifecycle:** Every state write automatically extends instance and persistent ledger TTLs (`17,280` threshold -> `518,400` ledgers), and `extend_seat_ttl` allows any keeper to renew long-lived `SeatPolicy` entries.

---

## Contributing & License

Contributions are welcome! See [CONTRIBUTING.md](./CONTRIBUTING.md) and [SECURITY.md](./SECURITY.md). Please run `cargo test`, `cargo clippy --all-targets -- -D warnings`, and `stellar contract build` before submitting changes.

Licensed under the [MIT License](./LICENSE).
