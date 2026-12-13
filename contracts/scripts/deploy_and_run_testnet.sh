#!/usr/bin/env bash
set -euo pipefail

# Deploy StablecoinNettingRouter.sol to a real public testnet (Avalanche Fuji
# or Ethereum Sepolia) and run a real end-to-end DeCCP PQC Netting -> Circle
# official testnet USDC EIP-3009 atomic settlement -> Multi-RPC finalized
# verification -> ClearingBook::record_cycle_settlement cycle.
#
# Required environment variables (NO hardcoded keys or fake fallbacks):
#   TESTNET_NETWORK   : "fuji" (default) or "sepolia"
#   DEPLOYER_PK       : 0x-prefixed hex private key funded with testnet AVAX/ETH for gas
#   ALICE_PK          : 0x-prefixed hex private key funded with >= 0.25 Circle testnet USDC
#   BOB_PK            : 0x-prefixed hex private key funded with >= 0.15 Circle testnet USDC
#   CAROL_ADDR        : 0x-prefixed 20-byte EVM address (net creditor, receives 0.40 USDC)
# Optional:
#   ROUTER_ADDR       : existing StablecoinNettingRouter address (deploys fresh if unset)
#   RPC_URL           : primary JSON-RPC endpoint override
#   RPC_URL_SECONDARY : secondary JSON-RPC endpoint for 2-of-2 quorum verification

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CONTRACTS_DIR="$ROOT_DIR/contracts"
FOUNDRY_IMAGE="${FOUNDRY_IMAGE:-ghcr.io/foundry-rs/foundry:latest}"
NETWORK="${TESTNET_NETWORK:-fuji}"

case "$NETWORK" in
  fuji)
    DEFAULT_RPC="https://api.avax-test.network/ext/bc/C/rpc"
    DEFAULT_RPC_2="https://avalanche-fuji-c-chain-rpc.publicnode.com"
    TOKEN_ADDR="0x5425890298aed601595a70AB815c96711a31Bc65"
    TOKEN_NAME="USD Coin"
    TOKEN_VERSION="2"
    EXPECTED_CHAIN_ID="43113"
    EXPLORER_TX="https://testnet.snowtrace.io/tx/"
    ;;
  sepolia)
    DEFAULT_RPC="https://ethereum-sepolia-rpc.publicnode.com"
    DEFAULT_RPC_2="https://1rpc.io/sepolia"
    TOKEN_ADDR="0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"
    TOKEN_NAME="USDC"
    TOKEN_VERSION="2"
    EXPECTED_CHAIN_ID="11155111"
    EXPLORER_TX="https://sepolia.etherscan.io/tx/"
    ;;
  *)
    echo "Unsupported TESTNET_NETWORK='$NETWORK' (use 'fuji' or 'sepolia')" >&2
    exit 1
    ;;
esac

RPC_URL="${RPC_URL:-$DEFAULT_RPC}"
RPC_URL_SECONDARY="${RPC_URL_SECONDARY:-$DEFAULT_RPC_2}"

for var in DEPLOYER_PK ALICE_PK BOB_PK CAROL_ADDR; do
  if [ -z "${!var:-}" ]; then
    echo "Missing required environment variable: $var" >&2
    exit 1
  fi
done

cast_cmd() {
  docker run --rm --entrypoint cast "$FOUNDRY_IMAGE" "$@"
}

ALICE_ADDR="$(cast_cmd wallet address --private-key "$ALICE_PK")"
BOB_ADDR="$(cast_cmd wallet address --private-key "$BOB_PK")"
DEPLOYER_ADDR="$(cast_cmd wallet address --private-key "$DEPLOYER_PK")"

echo "[1/6] Verifying live chain ID and Circle USDC contract on ${NETWORK}..."
CHAIN_ID="$(cast_cmd chain-id --rpc-url "$RPC_URL")"
test "$CHAIN_ID" = "$EXPECTED_CHAIN_ID"
echo "  Chain ID : $CHAIN_ID"
echo "  USDC     : $TOKEN_ADDR ($TOKEN_NAME v$TOKEN_VERSION)"
echo "  Deployer : $DEPLOYER_ADDR"
echo "  Alice    : $ALICE_ADDR"
echo "  Bob      : $BOB_ADDR"
echo "  Carol    : $CAROL_ADDR"

ALICE_BAL_BEFORE="$(cast_cmd call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$ALICE_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
BOB_BAL_BEFORE="$(cast_cmd call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$BOB_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
CAROL_BAL_BEFORE="$(cast_cmd call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$CAROL_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
echo "  Pre-balances (base units, 1e6=1 USDC): Alice=$ALICE_BAL_BEFORE Bob=$BOB_BAL_BEFORE Carol=$CAROL_BAL_BEFORE"

if [ "$ALICE_BAL_BEFORE" -lt 250000 ] || [ "$BOB_BAL_BEFORE" -lt 150000 ]; then
  echo "Insufficient testnet USDC (need Alice >= 250000 [0.25 USDC], Bob >= 150000 [0.15 USDC])." >&2
  echo "Fund via Circle Faucet: https://faucet.circle.com" >&2
  exit 1
fi

if [ -z "${ROUTER_ADDR:-}" ]; then
  echo "[2/6] Deploying StablecoinNettingRouter.sol to ${NETWORK}..."
  ROUTER_ADDR="$(docker run --rm --entrypoint forge \
    -v "$CONTRACTS_DIR:/work" -w /work "$FOUNDRY_IMAGE" \
    create src/StablecoinNettingRouter.sol:StablecoinNettingRouter \
    --rpc-url "$RPC_URL" --private-key "$DEPLOYER_PK" --broadcast --json | \
    python3 -c 'import json,sys; print(json.load(sys.stdin)["deployedTo"])')"
  echo "  Deployed StablecoinNettingRouter at: $ROUTER_ADDR"
else
  echo "[2/6] Using existing StablecoinNettingRouter at: $ROUTER_ADDR"
fi

PLAN_OUT="$(mktemp)"
trap 'rm -f "$PLAN_OUT"' EXIT

echo "[3/6] Computing DeCCP PQC Netting Plan + EIP-3009 calldata (0.80 gross -> 0.40 net)..."
(
  cd "$ROOT_DIR"
  EVM_TESTNET_MODE="prepare" \
  EVM_TESTNET_RPC_URL="$RPC_URL" \
  EVM_TESTNET_ROUTER_ADDR="$ROUTER_ADDR" \
  EVM_TESTNET_TOKEN_ADDR="$TOKEN_ADDR" \
  EVM_TESTNET_TOKEN_NAME="$TOKEN_NAME" \
  EVM_TESTNET_TOKEN_VERSION="$TOKEN_VERSION" \
  EVM_TESTNET_ALICE_PK="$ALICE_PK" \
  EVM_TESTNET_BOB_PK="$BOB_PK" \
  EVM_TESTNET_ALICE_ADDR="$ALICE_ADDR" \
  EVM_TESTNET_BOB_ADDR="$BOB_ADDR" \
  EVM_TESTNET_CAROL_ADDR="$CAROL_ADDR" \
  EVM_TESTNET_PLAN_FILE="$PLAN_OUT" \
  cargo "${CARGO_TOOLCHAIN:-+1.97.1}" test --release -p deccp-evm-settlement \
    --test evm_settlement live_public_testnet_eip3009_e2e -- --ignored --nocapture
)

CALLDATA="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["calldata"])' "$PLAN_OUT")"

echo "[4/6] Broadcasting real atomic executeNetCycleEip3009 tx to ${NETWORK}..."
TX_JSON="$(cast_cmd send "$ROUTER_ADDR" "$CALLDATA" --rpc-url "$RPC_URL" --private-key "$DEPLOYER_PK" --json)"
TX_HASH="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["transactionHash"])' "$TX_JSON")"
TX_BLOCK="$(python3 -c 'import json,sys; print(int(json.loads(sys.argv[1])["blockNumber"], 16))' "$TX_JSON")"
echo "  Tx Hash  : $TX_HASH"
echo "  Block    : $TX_BLOCK"
echo "  Explorer : ${EXPLORER_TX}${TX_HASH}"

echo "[5/6] Waiting for finalized block >= $TX_BLOCK on ${NETWORK}..."
for _ in $(seq 1 180); do
  FIN_HEX="$(curl -s -X POST "$RPC_URL" -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["finalized",false]}' | \
    python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["number"])')"
  FIN_NUM="$((FIN_HEX))"
  if [ "$FIN_NUM" -ge "$TX_BLOCK" ]; then
    echo "  Finalized block reached: $FIN_NUM"
    break
  fi
  sleep 5
done

echo "[6/6] Running multi-RPC EvmFinalityVerifier + ClearingBook::record_cycle_settlement..."
(
  cd "$ROOT_DIR"
  EVM_TESTNET_MODE="verify" \
  EVM_TESTNET_RPC_URL="$RPC_URL" \
  EVM_TESTNET_RPC_URL_SECONDARY="$RPC_URL_SECONDARY" \
  EVM_TESTNET_TX_HASH="$TX_HASH" \
  EVM_TESTNET_PLAN_FILE="$PLAN_OUT" \
  cargo "${CARGO_TOOLCHAIN:-+1.97.1}" test --release -p deccp-evm-settlement \
    --test evm_settlement live_public_testnet_eip3009_e2e -- --ignored --nocapture
)

ROUTER_BAL="$(cast_cmd call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$ROUTER_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
echo "  Post-settlement Router USDC balance: $ROUTER_BAL (expected 0)"
test "$ROUTER_BAL" = "0"
echo "PUBLIC TESTNET E2E VERIFIED ON ${NETWORK}: ${EXPLORER_TX}${TX_HASH}"
