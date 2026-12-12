#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CONTRACTS_DIR="$ROOT_DIR/contracts"
FOUNDRY_IMAGE="${FOUNDRY_IMAGE:-ghcr.io/foundry-rs/foundry:latest}"
CHAIN_ID="${CHAIN_ID:-43114}"
ANVIL_PORT="${ANVIL_PORT:-18545}"
RPC_URL="http://127.0.0.1:${ANVIL_PORT}"
CONTAINER_NAME="deccp-anvil-e2e-$$"

DEPLOYER_ADDR="0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
DEPLOYER_PK="0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ALICE_ADDR="0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
ALICE_PK="0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
BOB_ADDR="0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
BOB_PK="0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
CAROL_ADDR="0x90F79bf6EB2c4f870365E785982E1f101E93b906"

cleanup() {
  docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[1/5] Starting real Anvil EVM node (chain_id=${CHAIN_ID}, port=${ANVIL_PORT})..."
docker run -d --name "$CONTAINER_NAME" --network host \
  --entrypoint anvil \
  "$FOUNDRY_IMAGE" \
  --host 127.0.0.1 --port "$ANVIL_PORT" --chain-id "$CHAIN_ID" --timestamp 1700000000 >/dev/null

for _ in $(seq 1 30); do
  if curl -s -X POST "$RPC_URL" -H 'Content-Type: application/json' \
       -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' | grep -q '"result"'; then
    break
  fi
  sleep 0.2
done

echo "[2/5] Deploying StablecoinNettingRouter and EIP-3009 USDC token via forge create..."
ROUTER_ADDR="$(docker run --rm --network host --entrypoint forge \
  -v "$CONTRACTS_DIR:/work" -w /work "$FOUNDRY_IMAGE" \
  create src/StablecoinNettingRouter.sol:StablecoinNettingRouter \
  --rpc-url "$RPC_URL" --private-key "$DEPLOYER_PK" --broadcast --json | \
  python3 -c 'import json,sys; print(json.load(sys.stdin)["deployedTo"])')"

TOKEN_ADDR="$(docker run --rm --network host --entrypoint forge \
  -v "$CONTRACTS_DIR:/work" -w /work "$FOUNDRY_IMAGE" \
  create test/StablecoinNettingRouter.t.sol:TestEip3009Stablecoin \
  --rpc-url "$RPC_URL" --private-key "$DEPLOYER_PK" --broadcast --json | \
  python3 -c 'import json,sys; print(json.load(sys.stdin)["deployedTo"])')"

echo "  Router deployed at: $ROUTER_ADDR"
echo "  USDC   deployed at: $TOKEN_ADDR"

echo "[3/5] Minting 1,000 USDC each to Alice and Bob..."
docker run --rm --network host --entrypoint cast "$FOUNDRY_IMAGE" \
  send "$TOKEN_ADDR" "mint(address,uint256)" "$ALICE_ADDR" 1000000000 \
  --rpc-url "$RPC_URL" --private-key "$DEPLOYER_PK" >/dev/null
docker run --rm --network host --entrypoint cast "$FOUNDRY_IMAGE" \
  send "$TOKEN_ADDR" "mint(address,uint256)" "$BOB_ADDR" 1000000000 \
  --rpc-url "$RPC_URL" --private-key "$DEPLOYER_PK" >/dev/null

echo "[4/5] Running DeCCP PQC Netting -> EIP-3009 Atomic Settlement -> EvmFinalityVerifier E2E..."
(
  cd "$ROOT_DIR"
  EVM_E2E_RPC_URL="$RPC_URL" \
  EVM_E2E_ROUTER_ADDR="$ROUTER_ADDR" \
  EVM_E2E_TOKEN_ADDR="$TOKEN_ADDR" \
  EVM_E2E_SENDER_ADDR="$DEPLOYER_ADDR" \
  EVM_E2E_ALICE_PK="$ALICE_PK" \
  EVM_E2E_BOB_PK="$BOB_PK" \
  EVM_E2E_ALICE_ADDR="$ALICE_ADDR" \
  EVM_E2E_BOB_ADDR="$BOB_ADDR" \
  EVM_E2E_CAROL_ADDR="$CAROL_ADDR" \
  cargo "${CARGO_TOOLCHAIN:-+1.97.1}" test --release -p deccp-evm-settlement \
    --test evm_settlement live_anvil_eip3009_pqc_netting_e2e -- --ignored --nocapture
)

echo "[5/5] Verifying post-settlement on-chain USDC balances and Zero-TVL router invariant..."
ALICE_BAL="$(docker run --rm --network host --entrypoint cast "$FOUNDRY_IMAGE" call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$ALICE_ADDR" --rpc-url "$RPC_URL")"
BOB_BAL="$(docker run --rm --network host --entrypoint cast "$FOUNDRY_IMAGE" call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$BOB_ADDR" --rpc-url "$RPC_URL")"
CAROL_BAL="$(docker run --rm --network host --entrypoint cast "$FOUNDRY_IMAGE" call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$CAROL_ADDR" --rpc-url "$RPC_URL")"
ROUTER_BAL="$(docker run --rm --network host --entrypoint cast "$FOUNDRY_IMAGE" call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$ROUTER_ADDR" --rpc-url "$RPC_URL")"

echo "  Alice  balance: $ALICE_BAL (expected 750000000)"
echo "  Bob    balance: $BOB_BAL (expected 850000000)"
echo "  Carol  balance: $CAROL_BAL (expected 400000000)"
echo "  Router balance: $ROUTER_BAL (expected 0 — Zero-TVL)"

test "${ALICE_BAL%% *}" = "750000000"
test "${BOB_BAL%% *}" = "850000000"
test "${CAROL_BAL%% *}" = "400000000"
test "${ROUTER_BAL%% *}" = "0"
echo "LIVE ANVIL E2E PASSED (Zero-TVL + PQC Netting + Finality Verified)"
