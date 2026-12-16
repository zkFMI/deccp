// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {StablecoinNettingRouter} from "./StablecoinNettingRouter.sol";
import {PqHashVaultAccount} from "./PqHashVaultAccount.sol";

/// @title PqNettingExecutor
/// @notice Immutable, non-custodial, zero-TVL Post-Quantum atomic netting executor
///         wrapping `StablecoinNettingRouter` (Modes 3 & 6).
///
/// Hardening invariants:
/// 1. Full-cycle commitment & payer binding in BOTH Mode 3 and Mode 6:
///    - Relayer commitment binds `(chainid, executor, relayer, cycleId, proposalDigest,
///      obligationRoot, token, deadline, legsHash, relayerSalt)`.
///    - Mode 3 payers authorize BOTH the Circle EIP-3009 transfer digest AND the full-cycle
///      `computeMode3CycleLegDigest(...)` binding `cycleId/proposalDigest/obligationRoot/legsHash`.
///    - Mode 6 payers authorize BOTH the EIP-3009 transfer digest AND `router.multiTokenLegAuthDigest`.
/// 2. Bounded batch size (`MAX_LEGS = 16`) keeping gas & calldata within L1/C-Chain block budgets.
/// 3. Commit-window intersection verification inside `commitCycleBatch` so incompatible
///    executor/vault windows fail fast before writing any commit state.
/// 4. Permissionless cleanup of expired relayer commits + finite `validUntil = deadline` on
///    every ERC-1271 vault authorization.
contract PqNettingExecutor {
    uint256 public constant MAX_LEGS = 16;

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
    event ExpiredRelayerCommitCleaned(bytes32 indexed slot, address indexed cleaner);
    event PqCycleExecuted(bytes32 indexed cycleId, bytes32 indexed proposalDigest, address indexed relayer, uint8 mode);

    error InvalidConfig();
    error ReentrantCall();
    error LengthMismatch();
    error TooManyLegs();
    error IncompatibleCommitWindows();
    error InvalidCommitment();
    error CommitmentAlreadyExists();
    error CommitmentNotFound();
    error CommitTooEarly();
    error CommitExpired();
    error CommitNotExpired();
    error CycleBindingDigestMismatch();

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

    /// @notice Full-cycle relayer commitment binding all settlement parameters (`token = address(0)` for Mode 6).
    function computeRelayerCommitment(
        address relayer,
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        address token,
        uint64 deadline,
        bytes32 legsHash,
        bytes32 relayerSalt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "DECCP:PQ-EXEC-COMMIT:v2",
                block.chainid,
                address(this),
                relayer,
                cycleId,
                proposalDigest,
                obligationRoot,
                token,
                deadline,
                legsHash,
                relayerSalt
            )
        );
    }

    /// @notice Full-cycle Mode 3 payer binding digest matching `pq_evm::compute_mode3_cycle_leg_digest`.
    function computeMode3CycleLegDigest(
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        address token,
        uint64 deadline,
        bytes32 legsHash,
        StablecoinNettingRouter.NetLeg calldata leg
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "DECCP:PQ-MODE3-CYCLE:v1",
                block.chainid,
                address(this),
                address(router),
                cycleId,
                proposalDigest,
                obligationRoot,
                token,
                deadline,
                legsHash,
                leg.payer,
                leg.payee,
                leg.amount,
                leg.legContextDigest
            )
        );
    }

    /// @notice Phase 1: Atomically commits the relayer's full-cycle commitment and all
    ///         participant `PqHashVaultAccount` commitments after verifying a non-empty
    ///         commit-window intersection across the executor and every participating vault.
    function commitCycleBatch(
        bytes32 relayerCommitment,
        address[] calldata vaultAccounts,
        bytes32[] calldata vaultCommitments
    ) external nonReentrant {
        if (relayerCommitment == bytes32(0)) revert InvalidCommitment();
        if (vaultAccounts.length == 0 || vaultAccounts.length != vaultCommitments.length) {
            revert LengthMismatch();
        }
        if (vaultAccounts.length > MAX_LEGS * 2) revert TooManyLegs();

        bytes32 slot = keccak256(abi.encodePacked(msg.sender, relayerCommitment));
        if (relayerCommitBlocks[slot] != 0) revert CommitmentAlreadyExists();

        uint64 maxDelay = minRelayerDelay;
        uint64 minWindow = maxRelayerWindow;
        for (uint256 i = 0; i < vaultAccounts.length; ++i) {
            PqHashVaultAccount v = PqHashVaultAccount(payable(vaultAccounts[i]));
            uint64 vDelay = v.minCommitDelay();
            uint64 vWindow = v.maxCommitWindow();
            if (vDelay > maxDelay) maxDelay = vDelay;
            if (vWindow < minWindow) minWindow = vWindow;
        }
        if (maxDelay > minWindow) revert IncompatibleCommitWindows();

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

    /// @notice Permissionless cleanup for expired relayer commitments.
    function cleanupExpiredRelayerCommit(address relayer, bytes32 relayerCommitment) external {
        bytes32 slot = keccak256(abi.encodePacked(relayer, relayerCommitment));
        uint256 cBlock = relayerCommitBlocks[slot];
        if (cBlock == 0) revert CommitmentNotFound();
        if (block.number <= cBlock + maxRelayerWindow) revert CommitNotExpired();
        relayerCommitBlocks[slot] = 0;
        emit ExpiredRelayerCommitCleaned(slot, msg.sender);
    }

    /// @notice Phase 2 (Single-token Mode 3): Verifies relayer full-cycle commit,
    ///         authorizes BOTH each payer's EIP-3009 transfer digest AND full-cycle
    ///         Mode 3 binding digest (`validUntil = deadline`), and executes zero-TVL
    ///         atomic netting on `StablecoinNettingRouter`.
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
        PqLegReveal[] calldata eip3009Reveals,
        PqLegReveal[] calldata cycleBindingReveals
    ) external nonReentrant {
        if (
            legs.length == 0 ||
            legs.length != validAfters.length ||
            legs.length != validBefores.length ||
            legs.length != eip3009Reveals.length ||
            legs.length != cycleBindingReveals.length
        ) {
            revert LengthMismatch();
        }
        if (legs.length > MAX_LEGS) revert TooManyLegs();

        bytes32 legsHash = keccak256(abi.encode(legs));
        _consumeRelayerCommit(
            cycleId,
            proposalDigest,
            obligationRoot,
            token,
            deadline,
            legsHash,
            relayerSalt
        );

        StablecoinNettingRouter.Eip3009BytesAuth[] memory auths =
            new StablecoinNettingRouter.Eip3009BytesAuth[](legs.length);

        bytes32 relayerScope = bytes32(uint256(uint160(msg.sender)));
        for (uint256 i = 0; i < legs.length; ++i) {
            PqLegReveal calldata rev3009 = eip3009Reveals[i];
            PqLegReveal calldata revCycle = cycleBindingReveals[i];

            bytes32 expectedCycleDigest = computeMode3CycleLegDigest(
                cycleId,
                proposalDigest,
                obligationRoot,
                token,
                deadline,
                legsHash,
                legs[i]
            );
            if (revCycle.digest != expectedCycleDigest) revert CycleBindingDigestMismatch();

            PqHashVaultAccount vault = PqHashVaultAccount(payable(legs[i].payer));
            vault.authorizeDigestScoped(
                relayerScope,
                rev3009.digest,
                deadline,
                rev3009.leafIndex,
                rev3009.wotsSig,
                rev3009.merkleProof,
                rev3009.salt
            );
            vault.authorizeDigestScoped(
                relayerScope,
                revCycle.digest,
                deadline,
                revCycle.leafIndex,
                revCycle.wotsSig,
                revCycle.merkleProof,
                revCycle.salt
            );
            auths[i] = StablecoinNettingRouter.Eip3009BytesAuth({
                validAfter: validAfters[i],
                validBefore: validBefores[i],
                signature: abi.encode(uint256(rev3009.leafIndex))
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

    /// @notice Phase 2 (Multi-token PvP Mode 6): Verifies relayer full-cycle commit,
    ///         authorizes BOTH the EIP-3009 transfer digest AND the `MultiTokenLegAuth`
    ///         PvP binding digest (`validUntil = deadline`) on each PQ payer vault, and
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
        if (legs.length > MAX_LEGS) revert TooManyLegs();

        bytes32 legsHash = keccak256(abi.encode(legs));
        _consumeRelayerCommit(
            cycleId,
            proposalDigest,
            obligationRoot,
            address(0),
            deadline,
            legsHash,
            relayerSalt
        );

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
                deadline,
                rev3009.leafIndex,
                rev3009.wotsSig,
                rev3009.merkleProof,
                rev3009.salt
            );
            vault.authorizeDigestScoped(
                relayerScope,
                revPvp.digest,
                deadline,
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
        bytes32 obligationRoot,
        address token,
        uint64 deadline,
        bytes32 legsHash,
        bytes32 relayerSalt
    ) internal {
        bytes32 commitment = computeRelayerCommitment(
            msg.sender,
            cycleId,
            proposalDigest,
            obligationRoot,
            token,
            deadline,
            legsHash,
            relayerSalt
        );
        bytes32 slot = keccak256(abi.encodePacked(msg.sender, commitment));
        uint256 cBlock = relayerCommitBlocks[slot];
        if (cBlock == 0) revert CommitmentNotFound();
        if (block.number < cBlock + minRelayerDelay) revert CommitTooEarly();
        if (block.number > cBlock + maxRelayerWindow) revert CommitExpired();
        relayerCommitBlocks[slot] = 0;
    }
}
