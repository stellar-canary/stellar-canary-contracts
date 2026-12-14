# Contributing to `stellar-canary-contracts`

Thank you for contributing to **Stellar Canary**!

## Ecosystem Repositories
- [`stellar-canary-contracts`](https://github.com/stellar-canary/stellar-canary-contracts) — Soroban `EjectorSeat` smart contract (this repo)
- [`stellar-canary-watchtower`](https://github.com/stellar-canary/stellar-canary-watchtower) — 5-second Horizon Watchtower & Soroban relayer
- [`stellar-canary-terminal`](https://github.com/stellar-canary/stellar-canary-terminal) — React Security Operations Terminal UI

## Prerequisites
- Rust `1.84+` with `wasm32v1-none` target (`rustup target add wasm32v1-none`)
- `clippy` (`rustup component add clippy`)
- Stellar CLI `30.0.0+`

## Verification Before Opening a PR
```bash
cargo test
cargo clippy --all-targets -- -D warnings
stellar contract build
```

## Conventions
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `refactor:`, `test:`, `docs:`).
- Preserve existing `EjectorError` discriminant values (`#1–#12`) when adding new error variants.
- Use `#[contractevent]` structs for all emitted contract events.
