# Security Policy

## Scope
`stellar-canary-contracts` is a non-custodial Soroban smart contract (`EjectorSeatContract`). Token holders retain custody of their assets in their own Stellar accounts and grant a bounded SAC `approve` allowance.

## Reporting a Vulnerability
Please **do not** open a public GitHub issue for security vulnerabilities.
Use GitHub Private Vulnerability Reporting or email maintainers with:
1. Affected contract function (`arm_seat`, `publish_alert`, `trigger_eject`, etc.) and reproduction test
2. Impact assessment (e.g., unauthorized fund movement, slippage bypass, replay, TTL griefing)
3. Suggested remediation if known

We aim to acknowledge reports within 48 hours.
