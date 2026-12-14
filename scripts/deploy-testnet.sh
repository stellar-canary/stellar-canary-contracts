#!/usr/bin/env bash
set -euo pipefail

# Build, deploy, and optionally initialize EjectorSeatContract on Stellar Testnet.
# Usage:
#   SOURCE_IDENTITY=deployer ADMIN_ADDR=G... WATCHTOWER_ADDR=G... ./scripts/deploy-testnet.sh

SOURCE_IDENTITY="${SOURCE_IDENTITY:-deployer}"
NETWORK="${NETWORK:-testnet}"

echo "Building ejector_seat.wasm..."
stellar contract build

WASM_PATH="target/wasm32v1-none/release/ejector_seat.wasm"

echo "Deploying to $NETWORK using identity '$SOURCE_IDENTITY'..."
CONTRACT_ID=$(stellar contract deploy \
  --wasm "$WASM_PATH" \
  --source "$SOURCE_IDENTITY" \
  --network "$NETWORK")

echo "Deployed Contract ID: $CONTRACT_ID"

if [[ -n "${ADMIN_ADDR:-}" && -n "${WATCHTOWER_ADDR:-}" ]]; then
  echo "Initializing contract (admin=$ADMIN_ADDR, initial_watchtower=$WATCHTOWER_ADDR)..."
  stellar contract invoke \
    --id "$CONTRACT_ID" \
    --source "$SOURCE_IDENTITY" \
    --network "$NETWORK" \
    -- init \
    --admin "$ADMIN_ADDR" \
    --initial_watchtower "$WATCHTOWER_ADDR"
  echo "Contract initialized."
else
  echo "Skipping init (set ADMIN_ADDR and WATCHTOWER_ADDR to auto-initialize)."
fi
