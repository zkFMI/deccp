// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {StablecoinNettingRouter} from "../src/StablecoinNettingRouter.sol";
import {PqHashVaultAccount} from "../src/PqHashVaultAccount.sol";
import {PqNettingExecutor} from "../src/PqNettingExecutor.sol";
import {TestEip3009Stablecoin} from "./StablecoinNettingRouter.t.sol";

interface PqVm {
    function prank(address msgSender) external;
    function warp(uint256 newTimestamp) external;
    function roll(uint256 newHeight) external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
}

/// @notice Pure-Solidity WOTS+ (Keccak-256, w=16, 67 chains) Merkle key-tree helper
///         matching `PqHashVaultAccount` and Rust `deccp_evm_settlement::pq_evm` byte-for-byte.
library WotsTestHelper {
    uint256 internal constant CHAINS = 67;
    uint8 internal constant W_MINUS_1 = 15;

    struct KeyTree {
        bytes32 masterSeed;
        bytes32 keySalt;
        uint8 height;
        uint256 chainId;
        bytes32[] leaves;
        bytes32 root;
    }

    function chainSeed(
        bytes32 masterSeed,
        bytes32 keySalt,
        uint256 chainId,
        uint32 leafIndex,
        uint16 chainIdx
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "DECCP:WOTS-SK:v1",
                masterSeed,
                keySalt,
                chainId,
                leafIndex,
                chainIdx
            )
        );
    }

    function stepChain(
        bytes32 current,
        bytes32 keySalt,
        uint256 chainId,
        uint32 leafIndex,
        uint16 chainIdx,
        uint8 startPos,
        uint8 steps
    ) internal pure returns (bytes32) {
        for (uint8 i = 0; i < steps; ++i) {
            uint8 pos = startPos + i;
            current = keccak256(
                abi.encodePacked(
                    "DECCP:WOTS-CHAIN:v1",
                    keySalt,
                    chainId,
                    leafIndex,
                    chainIdx,
                    pos,
                    current
                )
            );
        }
        return current;
    }

    function buildTree(
        bytes32 masterSeed,
        bytes32 keySalt,
        uint8 height,
        uint256 chainId
    ) internal pure returns (KeyTree memory tree) {
        uint256 count = uint256(1) << height;
        bytes32[] memory leaves = new bytes32[](count);
        for (uint32 leafIdx = 0; leafIdx < count; ++leafIdx) {
            bytes32[] memory pkChains = new bytes32[](CHAINS);
            for (uint16 c = 0; c < CHAINS; ++c) {
                bytes32 sk = chainSeed(masterSeed, keySalt, chainId, leafIdx, c);
                pkChains[c] = stepChain(sk, keySalt, chainId, leafIdx, c, 0, W_MINUS_1);
            }
            bytes32 pkDigest;
            assembly {
                pkDigest := keccak256(add(pkChains, 32), mul(mload(pkChains), 32))
            }
            leaves[leafIdx] = keccak256(
                abi.encodePacked(
                    "DECCP:WOTS-LEAF:v1",
                    keySalt,
                    chainId,
                    leafIdx,
                    pkDigest
                )
            );
        }

        bytes32[] memory level = leaves;
        for (uint8 d = 0; d < height; ++d) {
            uint256 nextLen = level.length / 2;
            bytes32[] memory next = new bytes32[](nextLen);
            for (uint256 i = 0; i < nextLen; ++i) {
                next[i] = keccak256(
                    abi.encodePacked("DECCP:WOTS-NODE:v1", level[2 * i], level[2 * i + 1])
                );
            }
            level = next;
        }

        tree.masterSeed = masterSeed;
        tree.keySalt = keySalt;
        tree.height = height;
        tree.chainId = chainId;
        tree.leaves = leaves;
        tree.root = level[0];
    }

    function merkleProof(
        KeyTree memory tree,
        uint32 leafIndex
    ) internal pure returns (bytes32[] memory proof) {
        proof = new bytes32[](tree.height);
        bytes32[] memory level = tree.leaves;
        uint256 idx = leafIndex;
        for (uint8 d = 0; d < tree.height; ++d) {
            proof[d] = (idx & 1) == 0 ? level[idx + 1] : level[idx - 1];
            uint256 nextLen = level.length / 2;
            bytes32[] memory next = new bytes32[](nextLen);
            for (uint256 i = 0; i < nextLen; ++i) {
                next[i] = keccak256(
                    abi.encodePacked("DECCP:WOTS-NODE:v1", level[2 * i], level[2 * i + 1])
                );
            }
            level = next;
            idx >>= 1;
        }
    }

    function signDigest(
        KeyTree memory tree,
        uint32 leafIndex,
        bytes32 digest
    ) internal pure returns (bytes memory wotsSig, bytes32[] memory proof) {
        wotsSig = new bytes(CHAINS * 32);
        uint256 checksum = 0;
        for (uint256 byteIdx = 0; byteIdx < 32; ++byteIdx) {
            uint8 b = uint8(digest[byteIdx]);
            uint8 hi = b >> 4;
            uint8 lo = b & 0x0f;
            checksum += (uint256(W_MINUS_1) - hi) + (uint256(W_MINUS_1) - lo);

            uint16 c0 = uint16(byteIdx * 2);
            uint16 c1 = c0 + 1;
            bytes32 s0 = stepChain(
                chainSeed(tree.masterSeed, tree.keySalt, tree.chainId, leafIndex, c0),
                tree.keySalt,
                tree.chainId,
                leafIndex,
                c0,
                0,
                hi
            );
            bytes32 s1 = stepChain(
                chainSeed(tree.masterSeed, tree.keySalt, tree.chainId, leafIndex, c1),
                tree.keySalt,
                tree.chainId,
                leafIndex,
                c1,
                0,
                lo
            );
            _storeWord(wotsSig, c0, s0);
            _storeWord(wotsSig, c1, s1);
        }

        uint8 cs0 = uint8((checksum >> 8) & 0x0f);
        uint8 cs1 = uint8((checksum >> 4) & 0x0f);
        uint8 cs2 = uint8(checksum & 0x0f);
        _storeWord(
            wotsSig,
            64,
            stepChain(
                chainSeed(tree.masterSeed, tree.keySalt, tree.chainId, leafIndex, 64),
                tree.keySalt,
                tree.chainId,
                leafIndex,
                64,
                0,
                cs0
            )
        );
        _storeWord(
            wotsSig,
            65,
            stepChain(
                chainSeed(tree.masterSeed, tree.keySalt, tree.chainId, leafIndex, 65),
                tree.keySalt,
                tree.chainId,
                leafIndex,
                65,
                0,
                cs1
            )
        );
        _storeWord(
            wotsSig,
            66,
            stepChain(
                chainSeed(tree.masterSeed, tree.keySalt, tree.chainId, leafIndex, 66),
                tree.keySalt,
                tree.chainId,
                leafIndex,
                66,
                0,
                cs2
            )
        );

        proof = merkleProof(tree, leafIndex);
    }

    function _storeWord(bytes memory buf, uint256 wordIndex, bytes32 value) internal pure {
        assembly {
            mstore(add(add(buf, 32), mul(wordIndex, 32)), value)
        }
    }
}

contract PqHashVaultAccountTest {
    PqVm internal constant vm = PqVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    StablecoinNettingRouter internal router;
    PqNettingExecutor internal executor;
    TestEip3009Stablecoin internal usdc;
    TestEip3009Stablecoin internal eurc;

    WotsTestHelper.KeyTree internal aliceTree;
    WotsTestHelper.KeyTree internal bobTree;
    WotsTestHelper.KeyTree internal carolTree;

    PqHashVaultAccount internal aliceVault;
    PqHashVaultAccount internal bobVault;
    PqHashVaultAccount internal carolVault;

    address internal constant RELAYER = address(0x1111111111111111111111111111111111111111);
    address internal constant ATTACKER = address(0x2222222222222222222222222222222222222222);

    event CrossLanguageVector(bytes32 merkleRoot, bytes32 wotsSigHash, bytes32 proof0);

    function setUp() public {
        vm.warp(1_760_000_000);
        vm.roll(100);

        router = new StablecoinNettingRouter();
        executor = new PqNettingExecutor(address(router), 2, 100);
        usdc = new TestEip3009Stablecoin();
        eurc = new TestEip3009Stablecoin();

        aliceTree = WotsTestHelper.buildTree(
            keccak256("alice-wots-seed"),
            keccak256("alice-wots-salt"),
            3,
            block.chainid
        );
        bobTree = WotsTestHelper.buildTree(
            keccak256("bob-wots-seed"),
            keccak256("bob-wots-salt"),
            3,
            block.chainid
        );
        carolTree = WotsTestHelper.buildTree(
            keccak256("carol-wots-seed"),
            keccak256("carol-wots-salt"),
            3,
            block.chainid
        );

        aliceVault = new PqHashVaultAccount(aliceTree.root, 3, aliceTree.keySalt, 2, 100);
        bobVault = new PqHashVaultAccount(bobTree.root, 3, bobTree.keySalt, 2, 100);
        carolVault = new PqHashVaultAccount(carolTree.root, 3, carolTree.keySalt, 2, 100);

        usdc.mint(address(aliceVault), 1_000_000_000);
        usdc.mint(address(bobVault), 1_000_000_000);
        usdc.mint(address(carolVault), 1_000_000_000);

        eurc.mint(address(aliceVault), 1_000_000_000);
        eurc.mint(address(bobVault), 1_000_000_000);
    }

    function test_directCommitRevealAndErc1271Authorization() public {
        bytes32 digest = keccak256("direct-pq-auth-digest");
        bytes32 salt = keccak256("direct-salt");
        (bytes memory sig, bytes32[] memory proof) = WotsTestHelper.signDigest(aliceTree, 0, digest);

        require(aliceVault.verifyWotsMerkle(digest, 0, sig, proof), "view verify failed");

        bytes32 commitment = aliceVault.computeCommitment(RELAYER, digest, salt);
        vm.prank(RELAYER);
        aliceVault.commitAuthorization(commitment);

        // Premature reveal reverts
        vm.roll(101);
        vm.prank(RELAYER);
        vm.expectRevert(PqHashVaultAccount.CommitTooEarly.selector);
        aliceVault.authorizeDigest(digest, 0, sig, proof, salt);

        // At block 100 + 2 = 102 reveal succeeds
        vm.roll(102);
        vm.prank(RELAYER);
        aliceVault.authorizeDigest(digest, 0, sig, proof, salt);

        require(aliceVault.isLeafUsed(0), "leaf 0 should be burned");
        require(
            aliceVault.isValidSignature(digest, abi.encode(uint256(0))) == aliceVault.ERC1271_MAGIC(),
            "ERC-1271 magic expected"
        );
        require(
            aliceVault.isValidSignature(digest, abi.encode(uint256(1))) == bytes4(0xffffffff),
            "wrong leaf must fail ERC-1271"
        );

        // Leaf reuse must revert
        bytes32 digest2 = keccak256("second-digest-same-leaf");
        bytes32 salt2 = keccak256("salt-2");
        (bytes memory sig2, bytes32[] memory proof2) = WotsTestHelper.signDigest(aliceTree, 0, digest2);
        bytes32 comm2 = aliceVault.computeCommitment(RELAYER, digest2, salt2);
        vm.prank(RELAYER);
        aliceVault.commitAuthorization(comm2);
        vm.roll(104);
        vm.prank(RELAYER);
        vm.expectRevert(PqHashVaultAccount.LeafAlreadyUsed.selector);
        aliceVault.authorizeDigest(digest2, 0, sig2, proof2, salt2);
    }

    function test_e2eMode3ZeroTvlMultilateralNettingThroughPqExecutor() public {
        uint64 deadline = uint64(block.timestamp + 600);
        bytes32 cycleId = keccak256("pq-mode3-cycle-1");
        bytes32 proposalDigest = keccak256("pq-mode3-proposal-1");
        bytes32 obligationRoot = keccak256("pq-mode3-obligations-1");

        StablecoinNettingRouter.NetLeg[] memory legs = new StablecoinNettingRouter.NetLeg[](2);
        legs[0] = StablecoinNettingRouter.NetLeg({
            payer: address(aliceVault),
            payee: address(bobVault),
            amount: 125_000_000,
            legContextDigest: keccak256("pq-leg-0")
        });
        legs[1] = StablecoinNettingRouter.NetLeg({
            payer: address(carolVault),
            payee: address(bobVault),
            amount: 75_000_000,
            legContextDigest: keccak256("pq-leg-1")
        });

        bytes32 d0 = usdc.transferWithAuthorizationDigest(
            legs[0].payer, legs[0].payee, legs[0].amount, 0, deadline, legs[0].legContextDigest
        );
        bytes32 d1 = usdc.transferWithAuthorizationDigest(
            legs[1].payer, legs[1].payee, legs[1].amount, 0, deadline, legs[1].legContextDigest
        );

        (bytes memory sig0, bytes32[] memory proof0) = WotsTestHelper.signDigest(aliceTree, 1, d0);
        (bytes memory sig1, bytes32[] memory proof1) = WotsTestHelper.signDigest(carolTree, 0, d1);

        bytes32 salt0 = keccak256("leg0-salt");
        bytes32 salt1 = keccak256("leg1-salt");
        bytes32 relayerSalt = keccak256("relayer-salt-1");
        bytes32 relayerScope = bytes32(uint256(uint160(RELAYER)));

        address[] memory vaults = new address[](2);
        vaults[0] = address(aliceVault);
        vaults[1] = address(carolVault);

        bytes32[] memory vaultCommits = new bytes32[](2);
        vaultCommits[0] = aliceVault.computeScopedCommitment(address(executor), relayerScope, d0, salt0);
        vaultCommits[1] = carolVault.computeScopedCommitment(address(executor), relayerScope, d1, salt1);

        bytes32 relayerComm = executor.computeRelayerCommitment(
            RELAYER, cycleId, proposalDigest, relayerSalt
        );

        // Anti-griefing check: attacker frontruns with the EXACT copied vaultCommitments
        // and a fake relayerCommitment; honest relayer must STILL succeed!
        vm.prank(ATTACKER);
        executor.commitCycleBatch(keccak256("attacker-fake-relayer-comm"), vaults, vaultCommits);

        // Honest relayer commits in the same block without conflict
        vm.prank(RELAYER);
        executor.commitCycleBatch(relayerComm, vaults, vaultCommits);

        vm.roll(102);

        uint256[] memory validAfters = new uint256[](2);
        uint256[] memory validBefores = new uint256[](2);
        validBefores[0] = deadline;
        validBefores[1] = deadline;

        PqNettingExecutor.PqLegReveal[] memory reveals = new PqNettingExecutor.PqLegReveal[](2);
        reveals[0] = PqNettingExecutor.PqLegReveal({
            digest: d0,
            leafIndex: 1,
            wotsSig: sig0,
            merkleProof: proof0,
            salt: salt0
        });
        reveals[1] = PqNettingExecutor.PqLegReveal({
            digest: d1,
            leafIndex: 0,
            wotsSig: sig1,
            merkleProof: proof1,
            salt: salt1
        });

        // Mempool frontrun attempt by ATTACKER using revealed proofs must revert
        vm.prank(ATTACKER);
        vm.expectRevert(PqNettingExecutor.CommitmentNotFound.selector);
        executor.executePqNetCycleEip3009Bytes(
            cycleId, proposalDigest, obligationRoot, address(usdc), deadline, relayerSalt,
            legs, validAfters, validBefores, reveals
        );

        // Honest relayer settles atomically with ZERO TVL on both router and executor
        vm.prank(RELAYER);
        executor.executePqNetCycleEip3009Bytes(
            cycleId, proposalDigest, obligationRoot, address(usdc), deadline, relayerSalt,
            legs, validAfters, validBefores, reveals
        );

        require(usdc.balanceOf(address(aliceVault)) == 875_000_000, "alice paid 125 USDC");
        require(usdc.balanceOf(address(carolVault)) == 925_000_000, "carol paid 75 USDC");
        require(usdc.balanceOf(address(bobVault)) == 1_200_000_000, "bob received 200 USDC");
        require(usdc.balanceOf(address(router)) == 0, "router zero TVL");
        require(usdc.balanceOf(address(executor)) == 0, "executor zero TVL");
        require(aliceVault.isLeafUsed(1), "alice leaf 1 burned");
        require(carolVault.isLeafUsed(0), "carol leaf 0 burned");
    }

    function test_e2eMode6MultiTokenPvpAtomicNetting() public {
        uint64 deadline = uint64(block.timestamp + 600);
        bytes32 cycleId = keccak256("pq-pvp-cycle-1");
        bytes32 proposalDigest = keccak256("pq-pvp-proposal-1");
        bytes32 obligationRoot = keccak256("pq-pvp-obligations-1");

        StablecoinNettingRouter.MultiTokenNetLeg[] memory legs =
            new StablecoinNettingRouter.MultiTokenNetLeg[](2);
        legs[0] = StablecoinNettingRouter.MultiTokenNetLeg({
            token: address(usdc),
            payer: address(aliceVault),
            payee: address(bobVault),
            amount: 100_000_000,
            legContextDigest: keccak256("pq-pvp-leg-0")
        });
        legs[1] = StablecoinNettingRouter.MultiTokenNetLeg({
            token: address(eurc),
            payer: address(bobVault),
            payee: address(aliceVault),
            amount: 92_000_000,
            legContextDigest: keccak256("pq-pvp-leg-1")
        });

        bytes32 legsHash = keccak256(abi.encode(legs));
        bytes32 relayerScope = bytes32(uint256(uint160(RELAYER)));
        bytes32 relayerSalt = keccak256("pvp-relayer-salt");

        bytes32 d0 = usdc.transferWithAuthorizationDigest(
            legs[0].payer, legs[0].payee, legs[0].amount, 0, deadline, legs[0].legContextDigest
        );
        bytes32 p0 = router.multiTokenLegAuthDigest(
            cycleId, proposalDigest, obligationRoot, legsHash, legs[0], deadline
        );
        bytes32 d1 = eurc.transferWithAuthorizationDigest(
            legs[1].payer, legs[1].payee, legs[1].amount, 0, deadline, legs[1].legContextDigest
        );
        bytes32 p1 = router.multiTokenLegAuthDigest(
            cycleId, proposalDigest, obligationRoot, legsHash, legs[1], deadline
        );

        PqNettingExecutor.PqLegReveal[] memory rev3009 = new PqNettingExecutor.PqLegReveal[](2);
        PqNettingExecutor.PqLegReveal[] memory revPvp = new PqNettingExecutor.PqLegReveal[](2);
        address[] memory vaults = new address[](4);
        bytes32[] memory vCommits = new bytes32[](4);

        {
            (bytes memory s0, bytes32[] memory pr0) = WotsTestHelper.signDigest(aliceTree, 2, d0);
            (bytes memory sp0, bytes32[] memory prp0) = WotsTestHelper.signDigest(aliceTree, 3, p0);
            (bytes memory s1, bytes32[] memory pr1) = WotsTestHelper.signDigest(bobTree, 0, d1);
            (bytes memory sp1, bytes32[] memory prp1) = WotsTestHelper.signDigest(bobTree, 1, p1);

            bytes32 saltA0 = keccak256("pvp-salt-a0");
            bytes32 saltAp0 = keccak256("pvp-salt-ap0");
            bytes32 saltB1 = keccak256("pvp-salt-b1");
            bytes32 saltBp1 = keccak256("pvp-salt-bp1");

            rev3009[0] = PqNettingExecutor.PqLegReveal(d0, 2, s0, pr0, saltA0);
            revPvp[0] = PqNettingExecutor.PqLegReveal(p0, 3, sp0, prp0, saltAp0);
            rev3009[1] = PqNettingExecutor.PqLegReveal(d1, 0, s1, pr1, saltB1);
            revPvp[1] = PqNettingExecutor.PqLegReveal(p1, 1, sp1, prp1, saltBp1);

            vaults[0] = address(aliceVault);
            vaults[1] = address(aliceVault);
            vaults[2] = address(bobVault);
            vaults[3] = address(bobVault);

            vCommits[0] = aliceVault.computeScopedCommitment(address(executor), relayerScope, d0, saltA0);
            vCommits[1] = aliceVault.computeScopedCommitment(address(executor), relayerScope, p0, saltAp0);
            vCommits[2] = bobVault.computeScopedCommitment(address(executor), relayerScope, d1, saltB1);
            vCommits[3] = bobVault.computeScopedCommitment(address(executor), relayerScope, p1, saltBp1);
        }

        bytes32 relayerComm = executor.computeRelayerCommitment(
            RELAYER, cycleId, proposalDigest, relayerSalt
        );
        vm.prank(RELAYER);
        executor.commitCycleBatch(relayerComm, vaults, vCommits);

        vm.roll(102);
        uint256[] memory validAfters = new uint256[](2);
        uint256[] memory validBefores = new uint256[](2);
        validBefores[0] = deadline;
        validBefores[1] = deadline;

        vm.prank(RELAYER);
        executor.executePqMultiTokenNetCycleEip3009Bytes(
            cycleId, proposalDigest, obligationRoot, deadline, relayerSalt,
            legs, validAfters, validBefores, rev3009, revPvp
        );

        require(usdc.balanceOf(address(aliceVault)) == 900_000_000, "alice paid 100 USDC");
        require(usdc.balanceOf(address(bobVault)) == 1_100_000_000, "bob got 100 USDC");
        require(eurc.balanceOf(address(bobVault)) == 908_000_000, "bob paid 92 EURC");
        require(eurc.balanceOf(address(aliceVault)) == 1_092_000_000, "alice got 92 EURC");
        require(usdc.balanceOf(address(router)) == 0 && eurc.balanceOf(address(router)) == 0, "router 0 TVL");
        require(usdc.balanceOf(address(executor)) == 0 && eurc.balanceOf(address(executor)) == 0, "exec 0 TVL");
    }

    function test_executePqCallApproveAndKeyRotationZeroEcdsa() public {
        bytes memory callData = abi.encodeWithSelector(usdc.approve.selector, address(bobVault), 50_000_000);
        bytes32 digest = aliceVault.computeActionDigest(address(usdc), 0, callData, 0);
        bytes32 salt = keccak256("exec-call-salt");
        (bytes memory sig, bytes32[] memory proof) = WotsTestHelper.signDigest(aliceTree, 4, digest);

        bytes32 comm = aliceVault.computeCommitment(RELAYER, digest, salt);
        vm.prank(RELAYER);
        aliceVault.commitAuthorization(comm);

        vm.roll(102);
        vm.prank(RELAYER);
        aliceVault.executePqCall(address(usdc), 0, callData, 4, sig, proof, salt);

        require(usdc.allowance(address(aliceVault), address(bobVault)) == 50_000_000, "allowance updated");
        require(aliceVault.actionNonce() == 1, "actionNonce incremented");
        require(aliceVault.isLeafUsed(4), "leaf 4 burned");
    }

    function test_tamperedSignatureAndProofAndExpiredCommitRevertCleanly() public {
        bytes32 digest = keccak256("tamper-digest");
        bytes32 salt = keccak256("tamper-salt");
        (bytes memory sig, bytes32[] memory proof) = WotsTestHelper.signDigest(aliceTree, 5, digest);

        // 1. 1-bit flip in WOTS+ signature chain
        bytes memory badSig = new bytes(sig.length);
        for (uint256 i = 0; i < sig.length; ++i) badSig[i] = sig[i];
        badSig[0] = bytes1(uint8(badSig[0]) ^ 0x01);

        bytes32 comm = aliceVault.computeCommitment(RELAYER, digest, salt);
        vm.prank(RELAYER);
        aliceVault.commitAuthorization(comm);
        vm.roll(102);

        vm.prank(RELAYER);
        vm.expectRevert(PqHashVaultAccount.InvalidPqSignature.selector);
        aliceVault.authorizeDigest(digest, 5, badSig, proof, salt);
        require(!aliceVault.isLeafUsed(5), "leaf must not burn on failed sig");

        // 2. 1-bit flip in Merkle proof sibling
        bytes32[] memory badProof = new bytes32[](proof.length);
        for (uint256 i = 0; i < proof.length; ++i) badProof[i] = proof[i];
        badProof[0] = bytes32(uint256(badProof[0]) ^ 1);

        vm.prank(RELAYER);
        vm.expectRevert(PqHashVaultAccount.InvalidPqSignature.selector);
        aliceVault.authorizeDigest(digest, 5, sig, badProof, salt);
        require(!aliceVault.isLeafUsed(5), "leaf must not burn on failed proof");

        // 3. Commit expiry (> block 100 + 100)
        vm.roll(201);
        vm.prank(RELAYER);
        vm.expectRevert(PqHashVaultAccount.CommitExpired.selector);
        aliceVault.authorizeDigest(digest, 5, sig, proof, salt);
    }

    function test_mismatchedEip3009DigestRollsBackAtomicallyWithZeroBurnedLeaves() public {
        uint64 deadline = uint64(block.timestamp + 600);
        bytes32 cycleId = keccak256("mismatch-cycle");
        bytes32 proposalDigest = keccak256("mismatch-prop");
        bytes32 obligationRoot = keccak256("mismatch-obl");

        StablecoinNettingRouter.NetLeg[] memory legs = new StablecoinNettingRouter.NetLeg[](1);
        legs[0] = StablecoinNettingRouter.NetLeg({
            payer: address(aliceVault),
            payee: address(bobVault),
            amount: 50_000_000,
            legContextDigest: keccak256("mismatch-leg")
        });

        // Authorize a WRONG digest (not the actual EIP-3009 digest of legs[0])
        bytes32 wrongDigest = keccak256("wrong-eip3009-digest");
        (bytes memory sig, bytes32[] memory proof) = WotsTestHelper.signDigest(aliceTree, 6, wrongDigest);
        bytes32 salt = keccak256("mismatch-salt");
        bytes32 relayerSalt = keccak256("mismatch-relayer-salt");
        bytes32 relayerScope = bytes32(uint256(uint160(RELAYER)));

        address[] memory vaults = new address[](1);
        vaults[0] = address(aliceVault);
        bytes32[] memory vCommits = new bytes32[](1);
        vCommits[0] = aliceVault.computeScopedCommitment(address(executor), relayerScope, wrongDigest, salt);
        bytes32 relayerComm = executor.computeRelayerCommitment(
            RELAYER, cycleId, proposalDigest, relayerSalt
        );

        vm.prank(RELAYER);
        executor.commitCycleBatch(relayerComm, vaults, vCommits);
        vm.roll(102);

        uint256[] memory validAfters = new uint256[](1);
        uint256[] memory validBefores = new uint256[](1);
        validBefores[0] = deadline;

        PqNettingExecutor.PqLegReveal[] memory reveals = new PqNettingExecutor.PqLegReveal[](1);
        reveals[0] = PqNettingExecutor.PqLegReveal(wrongDigest, 6, sig, proof, salt);

        vm.prank(RELAYER);
        vm.expectRevert(bytes("invalid 1271 sig"));
        executor.executePqNetCycleEip3009Bytes(
            cycleId, proposalDigest, obligationRoot, address(usdc), deadline, relayerSalt,
            legs, validAfters, validBefores, reveals
        );

        require(!aliceVault.isLeafUsed(6), "atomic rollback must leave leaf 6 unburned");
        require(usdc.balanceOf(address(aliceVault)) == 1_000_000_000, "alice balance unchanged");
    }

    function test_deterministicCrossLanguageVector() public {
        require(block.chainid == 31337, "expected foundry default chainId 31337");
        bytes32 masterSeed = keccak256("DECCP:PQ-VECTOR-SEED:v1");
        bytes32 keySalt = keccak256("DECCP:PQ-VECTOR-SALT:v1");
        bytes32 msgDigest = keccak256("DECCP:PQ-VECTOR-MSG:v1");

        WotsTestHelper.KeyTree memory tree = WotsTestHelper.buildTree(masterSeed, keySalt, 3, 31337);
        (bytes memory sig, bytes32[] memory proof) = WotsTestHelper.signDigest(tree, 2, msgDigest);

        require(
            tree.root == 0x637ee7bff42adeeab5f62abe620899c3166b1e0b366ed3e90ab2703b655832f8,
            "merkleRoot vector mismatch"
        );
        require(
            keccak256(sig) == 0xd6a11c2736699783afc76ba6543af2e16cd3dd583b7a24f793a7f903bc85c046,
            "wotsSig hash vector mismatch"
        );
        require(proof.length == 3, "proof length mismatch");
        require(
            proof[0] == 0x2e8e9db6e53e2fc22cbee9e9f44e9d5eaebbf185b0f5e87af66c47636b56798b,
            "proof[0] vector mismatch"
        );
        require(
            proof[1] == 0xd61fb16633186c1b1831914f0e92f30aca7f328fea343bbca78635b92b8ecb8a,
            "proof[1] vector mismatch"
        );
        require(
            proof[2] == 0xe6b827864f65d070af521a85ef00090007b848ee000694216bbaced98f61757d,
            "proof[2] vector mismatch"
        );

        PqHashVaultAccount vecVault = new PqHashVaultAccount(tree.root, 3, keySalt, 2, 100);
        require(vecVault.verifyWotsMerkle(msgDigest, 2, sig, proof), "vector verify failed");

        // Also assert exact upper commit window boundary (block == commitBlock + maxCommitWindow)
        bytes32 salt = keccak256("boundary-salt");
        bytes32 comm = vecVault.computeCommitment(RELAYER, msgDigest, salt);
        vm.roll(100);
        vm.prank(RELAYER);
        vecVault.commitAuthorization(comm);
        vm.roll(200);
        vm.prank(RELAYER);
        vecVault.authorizeDigest(msgDigest, 2, sig, proof, salt);
        require(vecVault.isLeafUsed(2), "upper window boundary reveal must succeed");

        emit CrossLanguageVector(tree.root, keccak256(sig), proof[0]);
    }
}
