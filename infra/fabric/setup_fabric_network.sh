#!/usr/bin/env bash
# ==============================================================================
# Enterprise Trust Platform - Hyperledger Fabric 2.5 Network Provisioner
# Channel: etp-channel
# Chaincode: trustproof (Go)
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TEST_NET_DIR="${REPO_ROOT}/fabric-samples/test-network"
CHANNEL_NAME="${FABRIC_CHANNEL:-etp-channel}"
CC_NAME="trustproof"
CC_SRC_PATH="${REPO_ROOT}/infra/fabric/chaincode/go"

echo "========================================================================"
echo " Starting Enterprise Trust Platform Fabric 2.5 Local Network"
echo " Channel:   ${CHANNEL_NAME}"
echo " Chaincode: ${CC_NAME} (Go)"
echo " Network:   ${TEST_NET_DIR}"
echo "========================================================================"

if [ ! -d "${TEST_NET_DIR}" ]; then
    echo "ERROR: Fabric test network not found at ${TEST_NET_DIR}."
    exit 1
fi

cd "${TEST_NET_DIR}"

# 1. Bring down any existing network cleanly
echo "[1/3] Bringing down any existing network..."
./network.sh down || true

# 2. Launch Orderer, Peers, and create channel
echo "[2/3] Launching network and creating channel '${CHANNEL_NAME}'..."
./network.sh up createChannel -c "${CHANNEL_NAME}" -ca

# 3. Deploy Go chaincode
echo "[3/3] Deploying '${CC_NAME}' chaincode to channel '${CHANNEL_NAME}'..."
./network.sh deployCC \
    -ccn "${CC_NAME}" \
    -ccp "${CC_SRC_PATH}" \
    -ccl go \
    -c "${CHANNEL_NAME}"

echo "========================================================================"
echo " Hyperledger Fabric Network Ready!"
echo " Orderer:   localhost:7050"
echo " Peer0:     localhost:7051 (Org1MSP)"
echo " Channel:   ${CHANNEL_NAME}"
echo " Chaincode: ${CC_NAME}"
echo "========================================================================"

