#!/usr/bin/env bash
set -euo pipefail

# Deploy StablecoinNettingRouter.sol to a real public testnet (Avalanche Fuji
# or Ethereum Sepolia) and run a real end-to-end DeCCP PQC Netting -> Circle
# official testnet USDC EIP-3009 atomic settlement -> Multi-RPC finalized
# verification -> ClearingBook::record_cycle_settlement cycle.
#
# Modes (NO hardcoded keys, NO CAPTCHA bypass, NO fake fallbacks):
#   1. Fully automated via Circle Developer Faucet API:
#        CIRCLE_API_KEY="TEST_API_KEY:..." TESTNET_NETWORK=fuji bash contracts/scripts/deploy_and_run_testnet.sh
#      Generates ephemeral keys, calls official POST https://api.circle.com/v1/faucet/drips
#      (native gas + testnet USDC), distributes 0.25 USDC to Alice and 0.15 USDC to Bob,
#      deploys StablecoinNettingRouter, runs DeCCP PQC netting + EIP-3009 tx + finality check.
#   2. Single-wallet mode (fund ONE wallet manually via faucet.circle.com + gas faucet):
#        DEPLOYER_PK=0x... TESTNET_NETWORK=fuji bash contracts/scripts/deploy_and_run_testnet.sh
#      Auto-generates ephemeral Alice/Bob/Carol keys and distributes USDC from DEPLOYER_PK.
#   3. Explicit 4-wallet mode:
#        DEPLOYER_PK=0x... ALICE_PK=0x... BOB_PK=0x... CAROL_ADDR=0x... bash ...
#
# Optional:
#   TESTNET_NETWORK   : "fuji" (default) or "sepolia"
#   CIRCLE_API_KEY    : Circle Developer Console Testnet API key for /v1/faucet/drips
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
    CIRCLE_BLOCKCHAIN="AVAX-FUJI"
    TOKEN_ADDR="0x5425890298aed601595a70AB815c96711a31Bc65"
    TOKEN_NAME="USD Coin"
    TOKEN_VERSION="2"
    EXPECTED_CHAIN_ID="43113"
    EXPLORER_TX="https://testnet.snowtrace.io/tx/"
    ;;
  sepolia)
    DEFAULT_RPC="https://ethereum-sepolia-rpc.publicnode.com"
    DEFAULT_RPC_2="https://1rpc.io/sepolia"
    CIRCLE_BLOCKCHAIN="ETH-SEPOLIA"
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

cast_cmd() {
  docker run --rm --entrypoint cast "$FOUNDRY_IMAGE" "$@"
}

new_ephemeral_pk() {
  cast_cmd wallet new --json | python3 -c 'import json,sys; d=json.load(sys.stdin); items=d["data"] if isinstance(d,dict) and "data" in d else d; print(items[0]["private_key"])'
}

if [ -z "${DEPLOYER_PK:-}" ]; then
  if [ -n "${CIRCLE_API_KEY:-}" ]; then
    DEPLOYER_PK="$(new_ephemeral_pk)"
  else
    echo "Provide either CIRCLE_API_KEY (official programmatic Circle Faucet API) or DEPLOYER_PK (funded testnet key)." >&2
    exit 1
  fi
fi

# Auto-generate ephemeral participant keys if omitted (Alice/Bob sign gasless EIP-3009).
ALICE_PK="${ALICE_PK:-$(new_ephemeral_pk)}"
BOB_PK="${BOB_PK:-$(new_ephemeral_pk)}"
if [ -z "${CAROL_ADDR:-}" ]; then
  CAROL_PK_EPHEMERAL="$(new_ephemeral_pk)"
  CAROL_ADDR="$(cast_cmd wallet address --private-key "$CAROL_PK_EPHEMERAL")"
  unset CAROL_PK_EPHEMERAL
fi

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

DEPLOYER_GAS="$(cast_cmd balance "$DEPLOYER_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
DEPLOYER_USDC="$(cast_cmd call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$DEPLOYER_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
ALICE_BAL_BEFORE="$(cast_cmd call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$ALICE_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
BOB_BAL_BEFORE="$(cast_cmd call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$BOB_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
CAROL_BAL_BEFORE="$(cast_cmd call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$CAROL_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"

NEED_GAS="$(python3 -c 'import sys; print("1" if int(sys.argv[1]) == 0 else "0")' "$DEPLOYER_GAS")"
NEED_USDC="$(python3 -c 'import sys; alice,bob,dep = map(int, sys.argv[1:4]); missing = max(0, 250000 - alice) + max(0, 150000 - bob); print("1" if dep < missing else "0")' "$ALICE_BAL_BEFORE" "$BOB_BAL_BEFORE" "$DEPLOYER_USDC")"

if [ "$NEED_GAS" = "1" ] || [ "$NEED_USDC" = "1" ]; then
  if [ -n "${CIRCLE_API_KEY:-}" ]; then
    echo "  Requesting official Circle Faucet drip (${CIRCLE_BLOCKCHAIN}: native=${NEED_GAS}, usdc=${NEED_USDC})..."
    DRIP_BODY="$(python3 -c 'import json,sys; print(json.dumps({"address": sys.argv[1], "blockchain": sys.argv[2], "native": sys.argv[3] == "1", "usdc": sys.argv[4] == "1", "eurc": False}))' "$DEPLOYER_ADDR" "$CIRCLE_BLOCKCHAIN" "$NEED_GAS" "$NEED_USDC")"
    DRIP_RESP="$(mktemp)"
    HTTP_CODE="$(curl -sS -o "$DRIP_RESP" -w '%{http_code}' -X POST "https://api.circle.com/v1/faucet/drips" \
      -H "Authorization: Bearer ${CIRCLE_API_KEY}" \
      -H "Content-Type: application/json" \
      -d "$DRIP_BODY")"
    if [ "$HTTP_CODE" -lt 200 ] || [ "$HTTP_CODE" -ge 300 ]; then
      echo "Circle Faucet API failed (HTTP $HTTP_CODE): $(cat "$DRIP_RESP")" >&2
      rm -f "$DRIP_RESP"
      exit 1
    fi
    rm -f "$DRIP_RESP"
    echo "  Waiting for Circle Faucet funds to land on ${NETWORK}..."
    for _ in $(seq 1 40); do
      DEPLOYER_GAS="$(cast_cmd balance "$DEPLOYER_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
      DEPLOYER_USDC="$(cast_cmd call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$DEPLOYER_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
      READY="$(python3 -c 'import sys; gas,dep,alice,bob = map(int, sys.argv[1:5]); missing = max(0, 250000 - alice) + max(0, 150000 - bob); print("1" if gas > 0 and dep >= missing else "0")' "$DEPLOYER_GAS" "$DEPLOYER_USDC" "$ALICE_BAL_BEFORE" "$BOB_BAL_BEFORE")"
      if [ "$READY" = "1" ]; then
        break
      fi
      sleep 3
    done
  fi
fi

# Top up Alice (0.25 USDC) and Bob (0.15 USDC) from Deployer if needed.
if [ "$ALICE_BAL_BEFORE" -lt 250000 ] && [ "$DEPLOYER_USDC" -ge $((250000 - ALICE_BAL_BEFORE)) ]; then
  TOPUP_A=$((250000 - ALICE_BAL_BEFORE))
  echo "  Funding Alice with ${TOPUP_A} base units USDC from Deployer..."
  cast_cmd send "$TOKEN_ADDR" "transfer(address,uint256)" "$ALICE_ADDR" "$TOPUP_A" --rpc-url "$RPC_URL" --private-key "$DEPLOYER_PK" >/dev/null
  ALICE_BAL_BEFORE="$(cast_cmd call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$ALICE_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
  DEPLOYER_USDC="$(cast_cmd call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$DEPLOYER_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
fi
if [ "$BOB_BAL_BEFORE" -lt 150000 ] && [ "$DEPLOYER_USDC" -ge $((150000 - BOB_BAL_BEFORE)) ]; then
  TOPUP_B=$((150000 - BOB_BAL_BEFORE))
  echo "  Funding Bob with ${TOPUP_B} base units USDC from Deployer..."
  cast_cmd send "$TOKEN_ADDR" "transfer(address,uint256)" "$BOB_ADDR" "$TOPUP_B" --rpc-url "$RPC_URL" --private-key "$DEPLOYER_PK" >/dev/null
  BOB_BAL_BEFORE="$(cast_cmd call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$BOB_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
fi

echo "  Pre-balances (base units, 1e6=1 USDC): Alice=$ALICE_BAL_BEFORE Bob=$BOB_BAL_BEFORE Carol=$CAROL_BAL_BEFORE"

if [ "$ALICE_BAL_BEFORE" -lt 250000 ] || [ "$BOB_BAL_BEFORE" -lt 150000 ] || [ "$DEPLOYER_GAS" = "0" ]; then
  echo "Insufficient testnet balance (Deployer gas=$DEPLOYER_GAS, Alice=$ALICE_BAL_BEFORE [need >=250000], Bob=$BOB_BAL_BEFORE [need >=150000])." >&2
  echo "Provide CIRCLE_API_KEY (from https://console.circle.com) or fund DEPLOYER_ADDR=$DEPLOYER_ADDR via https://faucet.circle.com + gas faucet." >&2
  exit 1
fi

if [ -z "${ROUTER_ADDR:-}" ]; then
  echo "[2/6] Deploying StablecoinNettingRouter.sol to ${NETWORK}..."
  ROUTER_ADDR="$(docker run --rm --entrypoint forge \
    -v "$CONTRACTS_DIR:/work" -w /work "$FOUNDRY_IMAGE" \
    create src/StablecoinNettingRouter.sol:StablecoinNettingRouter \
    --rpc-url "$RPC_URL" --private-key "$DEPLOYER_PK" --broadcast --json | \
    python3 -c 'import json,sys; d=json.load(sys.stdin); d=d["data"] if isinstance(d,dict) and "data" in d else d; print(d["deployedTo"])')"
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
    --test live_evm_e2e live_public_testnet_eip3009_e2e -- --ignored --nocapture
)

CALLDATA="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["calldata"])' "$PLAN_OUT")"

echo "[4/6] Broadcasting real atomic executeNetCycleEip3009 tx to ${NETWORK}..."
TX_JSON="$(cast_cmd send "$ROUTER_ADDR" "$CALLDATA" --rpc-url "$RPC_URL" --private-key "$DEPLOYER_PK" --json)"
TX_HASH="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d=d["data"] if isinstance(d,dict) and "data" in d else d; print(d["transactionHash"])' "$TX_JSON")"
TX_BLOCK="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d=d["data"] if isinstance(d,dict) and "data" in d else d; print(int(d["blockNumber"], 16))' "$TX_JSON")"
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
    --test live_evm_e2e live_public_testnet_eip3009_e2e -- --ignored --nocapture
)

ROUTER_BAL="$(cast_cmd call "$TOKEN_ADDR" "balanceOf(address)(uint256)" "$ROUTER_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
echo "  Post-settlement Router USDC balance: $ROUTER_BAL (expected 0)"
test "$ROUTER_BAL" = "0"
echo "PUBLIC TESTNET E2E VERIFIED ON ${NETWORK}: ${EXPLORER_TX}${TX_HASH}"
