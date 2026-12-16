// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {StablecoinNettingRouter} from "./StablecoinNettingRouter.sol";
import {PqHashVaultAccount} from "./PqHashVaultAccount.sol";

/// @title PqNettingExecutor
/// @notice Immutable, non-custodial, zero-TVL Post-Quantum atomic netting executor
///         wrapping `StablecoinNettingRouter` (Modes 3 & 6).
///
/// Two-phase anti-frontrun execution:
/// 1. Block B (`commitCycleBatch`): Relayer submits a relayer-bound cycle commitment
///    plus each PQ vault account's digest commitment(s) in a single transaction.
/// 2. Block >= B + minRelayerDelay (`executePqNetCycleEip3009Bytes` /
///    `executePqMultiTokenNetCycleEip3009Bytes`): The SAME relayer reveals the
///    WOTS+ Merkle proofs. Each `PqHashVaultAccount` verifies its commit-reveal &
///    WOTS+ proof, burns its one-time leaf, authorizes the exact EIP-3009 (and PvP)
///    digest, and `StablecoinNettingRouter` atomically settles all legs via ERC-1271.
///    Any failure reverts the entire transaction with zero burned leaves or partial state.
contract PqNettingExecutor {
    StablecoinNettingRouter public immutable router;
    uint64 public immutable minRelayerDelay;
    uint64 public immutable maxRelayerWindow;

    mapping(bytes32 => uint256) public relayerCommitBlocks;
    uint256 private _locked = 1;

    struct PqLegReveal {
        bytes32 digest;
        uint32 leafIndex;
        bytes wotsSig;
        bytes32[] merkleProof;
        bytes32 salt;
    }

    event RelayerCycleCommitted(bytes32 indexed relayerCommitment, uint256 blockNumber, uint256 vaultCommits);
    event PqCycleExecuted(bytes32 indexed cycleId, bytes32 indexed proposalDigest, address indexed relayer, uint8 mode);

    error InvalidConfig();
    error ReentrantCall();
    error LengthMismatch();
    error InvalidCommitment();
    error CommitmentAlreadyExists();
    error CommitmentNotFound();
    error CommitTooEarly();
    error CommitExpired();

    modifier nonReentrant() {
        if (_locked != 1) revert ReentrantCall();
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor(
        address _router,
        uint64 _minRelayerDelay,
        uint64 _maxRelayerWindow
    ) {
        if (
            _router == address(0) ||
            _minRelayerDelay == 0 ||
            _maxRelayerWindow < _minRelayerDelay
        ) {
            revert InvalidConfig();
        }
        router = StablecoinNettingRouter(_router);
        minRelayerDelay = _minRelayerDelay;
        maxRelayerWindow = _maxRelayerWindow;
    }

    function computeRelayerCommitment(
        address relayer,
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 relayerSalt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "DECCP:PQ-EXEC-COMMIT:v1",
                block.chainid,
                address(this),
                relayer,
                cycleId,
                proposalDigest,
                relayerSalt
            )
        );
    }

    /// @notice Phase 1: Atomically commits the relayer's cycle commitment and all
    ///         participant `PqHashVaultAccount` digest commitments in one transaction.
    function commitCycleBatch(
        bytes32 relayerCommitment,
        address[] calldata vaultAccounts,
        bytes32[] calldata vaultCommitments
    ) external nonReentrant {
        if (relayerCommitment == bytes32(0)) revert InvalidCommitment();
        if (vaultAccounts.length == 0 || vaultAccounts.length != vaultCommitments.length) {
            revert LengthMismatch();
        }
        bytes32 slot = keccak256(abi.encodePacked(msg.sender, relayerCommitment));
        if (relayerCommitBlocks[slot] != 0) revert CommitmentAlreadyExists();

        relayerCommitBlocks[slot] = block.number;
        bytes32 relayerScope = bytes32(uint256(uint160(msg.sender)));
        for (uint256 i = 0; i < vaultAccounts.length; ++i) {
            PqHashVaultAccount(payable(vaultAccounts[i])).commitAuthorizationScoped(
                relayerScope,
                vaultCommitments[i]
            );
        }

        emit RelayerCycleCommitted(relayerCommitment, block.number, vaultAccounts.length);
    }

    /// @notice Phase 2 (Single-token Mode 3): Verifies relayer commit, authorizes
    ///         each PQ payer's EIP-3009 digest via WOTS+ Merkle proof, and executes
    ///         zero-TVL atomic netting on `StablecoinNettingRouter`.
    function executePqNetCycleEip3009Bytes(
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        address token,
        uint64 deadline,
        bytes32 relayerSalt,
        StablecoinNettingRouter.NetLeg[] calldata legs,
        uint256[] calldata validAfters,
        uint256[] calldata validBefores,
        PqLegReveal[] calldata reveals
    ) external nonReentrant {
        if (
            legs.length == 0 ||
            legs.length != validAfters.length ||
            legs.length != validBefores.length ||
            legs.length != reveals.length
        ) {
            revert LengthMismatch();
        }
        _consumeRelayerCommit(cycleId, proposalDigest, relayerSalt);

        StablecoinNettingRouter.Eip3009BytesAuth[] memory auths =
            new StablecoinNettingRouter.Eip3009BytesAuth[](legs.length);

        bytes32 relayerScope = bytes32(uint256(uint160(msg.sender)));
        for (uint256 i = 0; i < legs.length; ++i) {
            PqLegReveal calldata rev = reveals[i];
            PqHashVaultAccount(payable(legs[i].payer)).authorizeDigestScoped(
                relayerScope,
                rev.digest,
                rev.leafIndex,
                rev.wotsSig,
                rev.merkleProof,
                rev.salt
            );
            auths[i] = StablecoinNettingRouter.Eip3009BytesAuth({
                validAfter: validAfters[i],
                validBefore: validBefores[i],
                signature: abi.encode(uint256(rev.leafIndex))
            });
        }

        router.executeNetCycleEip3009Bytes(
            cycleId,
            proposalDigest,
            obligationRoot,
            token,
            deadline,
            legs,
            auths
        );

        emit PqCycleExecuted(cycleId, proposalDigest, msg.sender, router.MODE_EIP3009_BYTES());
    }

    /// @notice Phase 2 (Multi-token PvP Mode 6): Verifies relayer commit, authorizes
    ///         both the EIP-3009 transfer digest AND the `MultiTokenLegAuth` PvP
    ///         binding digest on each PQ payer vault via WOTS+ Merkle proofs, and
    ///         executes zero-TVL atomic multi-currency PvP netting.
    function executePqMultiTokenNetCycleEip3009Bytes(
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        uint64 deadline,
        bytes32 relayerSalt,
        StablecoinNettingRouter.MultiTokenNetLeg[] calldata legs,
        uint256[] calldata validAfters,
        uint256[] calldata validBefores,
        PqLegReveal[] calldata eip3009Reveals,
        PqLegReveal[] calldata pvpBindingReveals
    ) external nonReentrant {
        if (
            legs.length == 0 ||
            legs.length != validAfters.length ||
            legs.length != validBefores.length ||
            legs.length != eip3009Reveals.length ||
            legs.length != pvpBindingReveals.length
        ) {
            revert LengthMismatch();
        }
        _consumeRelayerCommit(cycleId, proposalDigest, relayerSalt);

        StablecoinNettingRouter.Eip3009BytesAuth[] memory auths =
            new StablecoinNettingRouter.Eip3009BytesAuth[](legs.length);
        bytes[] memory pvpBindings = new bytes[](legs.length);

        bytes32 relayerScope = bytes32(uint256(uint160(msg.sender)));
        for (uint256 i = 0; i < legs.length; ++i) {
            PqLegReveal calldata rev3009 = eip3009Reveals[i];
            PqLegReveal calldata revPvp = pvpBindingReveals[i];
            PqHashVaultAccount vault = PqHashVaultAccount(payable(legs[i].payer));

            vault.authorizeDigestScoped(
                relayerScope,
                rev3009.digest,
                rev3009.leafIndex,
                rev3009.wotsSig,
                rev3009.merkleProof,
                rev3009.salt
            );
            vault.authorizeDigestScoped(
                relayerScope,
                revPvp.digest,
                revPvp.leafIndex,
                revPvp.wotsSig,
                revPvp.merkleProof,
                revPvp.salt
            );

            auths[i] = StablecoinNettingRouter.Eip3009BytesAuth({
                validAfter: validAfters[i],
                validBefore: validBefores[i],
                signature: abi.encode(uint256(rev3009.leafIndex))
            });
            pvpBindings[i] = abi.encode(uint256(revPvp.leafIndex));
        }

        router.executeMultiTokenNetCycleEip3009Bytes(
            cycleId,
            proposalDigest,
            obligationRoot,
            deadline,
            legs,
            auths,
            pvpBindings
        );

        emit PqCycleExecuted(cycleId, proposalDigest, msg.sender, router.MODE_MULTI_EIP3009_BYTES());
    }

    function _consumeRelayerCommit(
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 relayerSalt
    ) internal {
        bytes32 commitment = computeRelayerCommitment(msg.sender, cycleId, proposalDigest, relayerSalt);
        bytes32 slot = keccak256(abi.encodePacked(msg.sender, commitment));
        uint256 cBlock = relayerCommitBlocks[slot];
        if (cBlock == 0) revert CommitmentNotFound();
        if (block.number < cBlock + minRelayerDelay) revert CommitTooEarly();
        if (block.number > cBlock + maxRelayerWindow) revert CommitExpired();
        relayerCommitBlocks[slot] = 0;
    }
}
