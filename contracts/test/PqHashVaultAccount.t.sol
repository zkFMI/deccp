// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {StablecoinNettingRouter} from "../src/StablecoinNettingRouter.sol";
import {PqHashVaultAccount} from "../src/PqHashVaultAccount.sol";
import {PqHashVaultFactory} from "../src/PqHashVaultFactory.sol";
import {PqNettingExecutor} from "../src/PqNettingExecutor.sol";
import {TestEip3009Stablecoin} from "./StablecoinNettingRouter.t.sol";

interface PqVm {
    function prank(address msgSender) external;
    function warp(uint256 newTimestamp) external;
    function roll(uint256 newHeight) external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
}

/// @notice ERC-20 fixture that returns `false` instead of reverting (USDT/old-token edge case).
contract FalseReturnErc20 {
    function approve(address, uint256) external pure returns (bool) {
        return false;
    }
}

/// @notice Pure-Solidity DeCCP Domain-Separated Winternitz-Keccak256 v2 key-tree helper
///         matching `PqHashVaultAccount` and Rust `deccp_evm_settlement::pq_evm` byte-for-byte.
library WotsTestHelper {
    uint256 internal constant CHAINS = 67;
    uint8 internal constant W_MINUS_1 = 15;

    struct KeyTree {
        bytes32 masterSeed;
        bytes32 keySalt;
        uint8 height;
        uint256 chainId;
        address vaultAddress;
        uint64 keyEpoch;
        bytes32[] leaves;
        bytes32 root;
    }

    function chainSeed(
        bytes32 masterSeed,
        bytes32 keySalt,
        uint256 chainId,
        address vaultAddress,
        uint64 keyEpoch,
        uint32 leafIndex,
        uint16 chainIdx
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "DECCP:WOTS-SK:v2",
                masterSeed,
                keySalt,
                chainId,
                vaultAddress,
                keyEpoch,
                leafIndex,
                chainIdx
            )
        );
    }

    function stepChain(
        bytes32 current,
        bytes32 keySalt,
        uint256 chainId,
        address vaultAddress,
        uint64 keyEpoch,
        uint32 leafIndex,
        uint16 chainIdx,
        uint8 startPos,
        uint8 steps
    ) internal pure returns (bytes32) {
        for (uint8 i = 0; i < steps; ++i) {
            uint8 pos = startPos + i;
            current = keccak256(
                abi.encodePacked(
                    "DECCP:WOTS-CHAIN:v2",
                    keySalt,
                    chainId,
                    vaultAddress,
                    keyEpoch,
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
        uint256 chainId,
        address vaultAddress,
        uint64 keyEpoch
    ) internal pure returns (KeyTree memory tree) {
        uint256 count = uint256(1) << height;
        bytes32[] memory leaves = new bytes32[](count);
        for (uint32 leafIdx = 0; leafIdx < count; ++leafIdx) {
            bytes32[] memory pkChains = new bytes32[](CHAINS);
            for (uint16 c = 0; c < CHAINS; ++c) {
                bytes32 sk = chainSeed(
                    masterSeed, keySalt, chainId, vaultAddress, keyEpoch, leafIdx, c
                );
                pkChains[c] = stepChain(
                    sk, keySalt, chainId, vaultAddress, keyEpoch, leafIdx, c, 0, W_MINUS_1
                );
            }
            bytes32 pkDigest;
            assembly {
                pkDigest := keccak256(add(pkChains, 32), mul(mload(pkChains), 32))
            }
            leaves[leafIdx] = keccak256(
                abi.encodePacked(
                    "DECCP:WOTS-LEAF:v2",
                    keySalt,
                    chainId,
                    vaultAddress,
                    keyEpoch,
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
                    abi.encodePacked("DECCP:WOTS-NODE:v2", level[2 * i], level[2 * i + 1])
                );
            }
            level = next;
        }

        tree.masterSeed = masterSeed;
        tree.keySalt = keySalt;
        tree.height = height;
        tree.chainId = chainId;
        tree.vaultAddress = vaultAddress;
        tree.keyEpoch = keyEpoch;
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
                    abi.encodePacked("DECCP:WOTS-NODE:v2", level[2 * i], level[2 * i + 1])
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
                chainSeed(tree.masterSeed, tree.keySalt, tree.chainId, tree.vaultAddress, tree.keyEpoch, leafIndex, c0),
                tree.keySalt, tree.chainId, tree.vaultAddress, tree.keyEpoch, leafIndex, c0, 0, hi
            );
            bytes32 s1 = stepChain(
                chainSeed(tree.masterSeed, tree.keySalt, tree.chainId, tree.vaultAddress, tree.keyEpoch, leafIndex, c1),
                tree.keySalt, tree.chainId, tree.vaultAddress, tree.keyEpoch, leafIndex, c1, 0, lo
            );
            _storeWord(wotsSig, c0, s0);
            _storeWord(wotsSig, c1, s1);
        }

        uint8 cs0 = uint8((checksum >> 8) & 0x0f);
        uint8 cs1 = uint8((checksum >> 4) & 0x0f);
        uint8 cs2 = uint8(checksum & 0x0f);
        _storeWord(wotsSig, 64, stepChain(
            chainSeed(tree.masterSeed, tree.keySalt, tree.chainId, tree.vaultAddress, tree.keyEpoch, leafIndex, 64),
            tree.keySalt, tree.chainId, tree.vaultAddress, tree.keyEpoch, leafIndex, 64, 0, cs0
        ));
        _storeWord(wotsSig, 65, stepChain(
            chainSeed(tree.masterSeed, tree.keySalt, tree.chainId, tree.vaultAddress, tree.keyEpoch, leafIndex, 65),
            tree.keySalt, tree.chainId, tree.vaultAddress, tree.keyEpoch, leafIndex, 65, 0, cs1
        ));
        _storeWord(wotsSig, 66, stepChain(
            chainSeed(tree.masterSeed, tree.keySalt, tree.chainId, tree.vaultAddress, tree.keyEpoch, leafIndex, 66),
            tree.keySalt, tree.chainId, tree.vaultAddress, tree.keyEpoch, leafIndex, 66, 0, cs2
        ));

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
    PqHashVaultFactory internal factory;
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

    event CrossLanguageVectorV2(
        address vaultAddress,
        bytes32 merkleRoot,
        bytes32 wotsSigHash,
        bytes32 proof0,
        bytes32 proof1,
        bytes32 proof2
    );

    function setUp() public {
        vm.warp(1_760_000_000);
        vm.roll(100);

        router = new StablecoinNettingRouter();
        factory = new PqHashVaultFactory();
        executor = new PqNettingExecutor(address(router), 2, 100);
        usdc = new TestEip3009Stablecoin();
        eurc = new TestEip3009Stablecoin();

        (aliceVault, aliceTree) = _deployVault(
            keccak256("deploy-alice"),
            keccak256("alice-wots-seed"),
            keccak256("alice-wots-salt"),
            3, 2, 100
        );
        (bobVault, bobTree) = _deployVault(
            keccak256("deploy-bob"),
            keccak256("bob-wots-seed"),
            keccak256("bob-wots-salt"),
            3, 2, 100
        );
        (carolVault, carolTree) = _deployVault(
            keccak256("deploy-carol"),
            keccak256("carol-wots-seed"),
            keccak256("carol-wots-salt"),
            3, 2, 100
        );

        usdc.mint(address(aliceVault), 1_000_000_000);
        usdc.mint(address(bobVault), 1_000_000_000);
        usdc.mint(address(carolVault), 1_000_000_000);

        eurc.mint(address(aliceVault), 1_000_000_000);
        eurc.mint(address(bobVault), 1_000_000_000);
    }

    function _deployVault(
        bytes32 deploySalt,
        bytes32 seed,
        bytes32 keySalt,
        uint8 height,
        uint64 minDelay,
        uint64 maxWindow
    ) internal returns (PqHashVaultAccount vault, WotsTestHelper.KeyTree memory tree) {
        address predicted = factory.predictVaultAddress(address(this), deploySalt);
        tree = WotsTestHelper.buildTree(seed, keySalt, height, block.chainid, predicted, 0);
        vault = factory.deployVault(deploySalt, tree.root, height, keySalt, minDelay, maxWindow);
        require(address(vault) == predicted, "CREATE2 prediction mismatch");
    }

    function test_directCommitRevealExpiryAndRevocation() public {
        uint64 expiry = uint64(block.timestamp + 300);
        bytes32 digest = keccak256("direct-pq-auth-digest");
        bytes32 salt = keccak256("direct-salt");
        (bytes memory sig, bytes32[] memory proof) = WotsTestHelper.signDigest(aliceTree, 0, digest);

        require(aliceVault.verifyWotsMerkle(digest, 0, sig, proof), "view verify failed");

        bytes32 commitment = aliceVault.computeCommitment(RELAYER, digest, expiry, salt);
        vm.prank(RELAYER);
        aliceVault.commitAuthorization(commitment);

        vm.roll(101);
        vm.prank(RELAYER);
        vm.expectRevert(PqHashVaultAccount.CommitTooEarly.selector);
        aliceVault.authorizeDigest(digest, expiry, 0, sig, proof, salt);

        vm.roll(102);
        vm.prank(RELAYER);
        aliceVault.authorizeDigest(digest, expiry, 0, sig, proof, salt);

        require(aliceVault.isLeafUsed(0), "leaf 0 burned");
        require(
            aliceVault.isValidSignature(digest, abi.encode(uint256(0))) == aliceVault.ERC1271_MAGIC(),
            "ERC-1271 valid before expiry"
        );

        // Revoke authorized digest via PQ leaf 1
        bytes32 revDigest = aliceVault.computeRevokeDigest(digest);
        bytes32 revSalt = keccak256("revoke-salt");
        (bytes memory revSig, bytes32[] memory revProof) = WotsTestHelper.signDigest(aliceTree, 1, revDigest);
        bytes32 revComm = aliceVault.computeCommitment(RELAYER, revDigest, 0, revSalt);
        vm.prank(RELAYER);
        aliceVault.commitAuthorization(revComm);
        vm.roll(104);
        vm.prank(RELAYER);
        aliceVault.revokeAuthorizedDigest(digest, 1, revSig, revProof, revSalt);

        require(
            aliceVault.isValidSignature(digest, abi.encode(uint256(0))) == bytes4(0xffffffff),
            "revoked digest must fail ERC-1271"
        );

        // Separate digest expires automatically past validUntil
        bytes32 digestExp = keccak256("expiring-digest");
        bytes32 saltExp = keccak256("exp-salt");
        (bytes memory sigExp, bytes32[] memory proofExp) = WotsTestHelper.signDigest(aliceTree, 2, digestExp);
        bytes32 commExp = aliceVault.computeCommitment(RELAYER, digestExp, expiry, saltExp);
        vm.prank(RELAYER);
        aliceVault.commitAuthorization(commExp);
        vm.roll(106);
        vm.prank(RELAYER);
        aliceVault.authorizeDigest(digestExp, expiry, 2, sigExp, proofExp, saltExp);
        require(
            aliceVault.isValidSignature(digestExp, abi.encode(uint256(2))) == aliceVault.ERC1271_MAGIC(),
            "valid before expiry"
        );
        vm.warp(expiry + 1);
        require(
            aliceVault.isValidSignature(digestExp, abi.encode(uint256(2))) == bytes4(0xffffffff),
            "expired digest must fail ERC-1271"
        );
    }

    function test_reservedRotationLeafAndInfiniteKeyRotation() public {
        uint64 expiry = uint64(block.timestamp + 300);
        uint32 reservedLeaf = aliceVault.maxLeaves() - 1; // leaf 7
        bytes32 digest = keccak256("regular-attempt-on-reserved");
        bytes32 salt = keccak256("res-salt");
        (bytes memory sig, bytes32[] memory proof) = WotsTestHelper.signDigest(aliceTree, reservedLeaf, digest);
        bytes32 comm = aliceVault.computeCommitment(RELAYER, digest, expiry, salt);

        vm.prank(RELAYER);
        aliceVault.commitAuthorization(comm);
        vm.roll(102);
        vm.prank(RELAYER);
        vm.expectRevert(PqHashVaultAccount.ReservedRotationLeaf.selector);
        aliceVault.authorizeDigest(digest, expiry, reservedLeaf, sig, proof, salt);
        require(!aliceVault.isLeafUsed(reservedLeaf), "reserved leaf untouched");

        // Now rotate Merkle root from epoch 0 -> epoch 1 using the reserved final leaf!
        WotsTestHelper.KeyTree memory epoch1Tree = WotsTestHelper.buildTree(
            keccak256("alice-epoch1-seed"),
            keccak256("alice-epoch1-salt"),
            3,
            block.chainid,
            address(aliceVault),
            1
        );
        bytes32 rotDigest = aliceVault.computeRotationDigest(
            0, epoch1Tree.root, 3, epoch1Tree.keySalt
        );
        bytes32 rotSalt = keccak256("rot-salt");
        (bytes memory rotSig, bytes32[] memory rotProof) =
            WotsTestHelper.signDigest(aliceTree, reservedLeaf, rotDigest);
        bytes32 rotComm = aliceVault.computeCommitment(RELAYER, rotDigest, 0, rotSalt);

        vm.prank(RELAYER);
        aliceVault.commitAuthorization(rotComm);
        vm.roll(104);
        vm.prank(RELAYER);
        aliceVault.rotateMerkleRoot(
            epoch1Tree.root, 3, epoch1Tree.keySalt, reservedLeaf, rotSig, rotProof, rotSalt
        );

        require(aliceVault.keyEpoch() == 1, "keyEpoch incremented to 1");
        require(aliceVault.isEpochLeafUsed(0, reservedLeaf), "epoch 0 reserved leaf burned");
        require(!aliceVault.isLeafUsed(0), "epoch 1 leaf 0 fresh");

        // Old epoch-0 signature is now invalid; new epoch-1 signature verifies
        require(!aliceVault.verifyWotsMerkle(digest, 0, sig, proof), "old epoch proof rejected");
        bytes32 newMsg = keccak256("epoch1-msg");
        (bytes memory newSig, bytes32[] memory newProof) = WotsTestHelper.signDigest(epoch1Tree, 0, newMsg);
        require(aliceVault.verifyWotsMerkle(newMsg, 0, newSig, newProof), "epoch 1 proof verifies");
    }

    function test_crossVaultDomainSeparationAndSaltHijackPrevention() public {
        // 1. Deploy second vault with identical masterSeed/keySalt — address(this) differs!
        bytes32 salt2 = keccak256("deploy-alice-clone");
        address predicted2 = factory.predictVaultAddress(address(this), salt2);
        require(predicted2 != address(aliceVault), "distinct CREATE2 addresses");

        // 2. Mempool salt-hijack attempt: attacker calls deployVault with the EXACT SAME deploySalt!
        //    Because msg.sender is mixed into effectiveSalt, attacker lands on a DIFFERENT address
        //    and CANNOT squat or hijack `predicted2`!
        vm.prank(ATTACKER);
        PqHashVaultAccount attackerVault = factory.deployVault(
            salt2, keccak256("attacker-root"), 3, keccak256("attacker-salt"), 2, 100
        );
        require(address(attackerVault) != predicted2, "attacker cannot squat deployer predicted address");

        // Honest deployer still deploys cleanly to `predicted2`!
        PqHashVaultAccount vault2 = factory.deployVault(
            salt2, aliceTree.root, 3, aliceTree.keySalt, 2, 100
        );
        require(address(vault2) == predicted2, "honest deployer gets exact predicted address");

        bytes32 msgDigest = keccak256("cross-vault-msg");
        (bytes memory sig, bytes32[] memory proof) = WotsTestHelper.signDigest(aliceTree, 0, msgDigest);
        require(aliceVault.verifyWotsMerkle(msgDigest, 0, sig, proof), "valid on vault1");
        require(!vault2.verifyWotsMerkle(msgDigest, 0, sig, proof), "rejected on vault2");
    }

    function test_e2eMode3FullCycleBindingAndZeroTvl() public {
        uint64 deadline = uint64(block.timestamp + 600);
        bytes32 cycleId = keccak256("pq-mode3-cycle-v2");
        bytes32 proposalDigest = keccak256("pq-mode3-proposal-v2");
        bytes32 obligationRoot = keccak256("pq-mode3-obligations-v2");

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
        bytes32 legsHash = keccak256(abi.encode(legs));
        bytes32 relayerSalt = keccak256("relayer-salt-v2");
        bytes32 relayerScope = bytes32(uint256(uint160(RELAYER)));

        PqNettingExecutor.PqLegReveal[] memory rev3009 = new PqNettingExecutor.PqLegReveal[](2);
        PqNettingExecutor.PqLegReveal[] memory revCycle = new PqNettingExecutor.PqLegReveal[](2);
        address[] memory vaults = new address[](4);
        bytes32[] memory vCommits = new bytes32[](4);

        {
            bytes32 d0 = usdc.transferWithAuthorizationDigest(
                legs[0].payer, legs[0].payee, legs[0].amount, 0, deadline, legs[0].legContextDigest
            );
            bytes32 c0 = executor.computeMode3CycleLegDigest(
                cycleId, proposalDigest, obligationRoot, address(usdc), deadline, legsHash, legs[0]
            );
            bytes32 d1 = usdc.transferWithAuthorizationDigest(
                legs[1].payer, legs[1].payee, legs[1].amount, 0, deadline, legs[1].legContextDigest
            );
            bytes32 c1 = executor.computeMode3CycleLegDigest(
                cycleId, proposalDigest, obligationRoot, address(usdc), deadline, legsHash, legs[1]
            );

            (bytes memory s0, bytes32[] memory p0) = WotsTestHelper.signDigest(aliceTree, 0, d0);
            (bytes memory sc0, bytes32[] memory pc0) = WotsTestHelper.signDigest(aliceTree, 1, c0);
            (bytes memory s1, bytes32[] memory p1) = WotsTestHelper.signDigest(carolTree, 0, d1);
            (bytes memory sc1, bytes32[] memory pc1) = WotsTestHelper.signDigest(carolTree, 1, c1);

            bytes32 salt0 = keccak256("m3-s0");
            bytes32 saltC0 = keccak256("m3-sc0");
            bytes32 salt1 = keccak256("m3-s1");
            bytes32 saltC1 = keccak256("m3-sc1");

            rev3009[0] = PqNettingExecutor.PqLegReveal(d0, 0, s0, p0, salt0);
            revCycle[0] = PqNettingExecutor.PqLegReveal(c0, 1, sc0, pc0, saltC0);
            rev3009[1] = PqNettingExecutor.PqLegReveal(d1, 0, s1, p1, salt1);
            revCycle[1] = PqNettingExecutor.PqLegReveal(c1, 1, sc1, pc1, saltC1);

            vaults[0] = address(aliceVault);
            vaults[1] = address(aliceVault);
            vaults[2] = address(carolVault);
            vaults[3] = address(carolVault);

            vCommits[0] = aliceVault.computeScopedCommitment(address(executor), relayerScope, d0, deadline, salt0);
            vCommits[1] = aliceVault.computeScopedCommitment(address(executor), relayerScope, c0, deadline, saltC0);
            vCommits[2] = carolVault.computeScopedCommitment(address(executor), relayerScope, d1, deadline, salt1);
            vCommits[3] = carolVault.computeScopedCommitment(address(executor), relayerScope, c1, deadline, saltC1);
        }

        bytes32 relayerComm = executor.computeRelayerCommitment(
            RELAYER, cycleId, proposalDigest, obligationRoot, address(usdc), deadline, legsHash, relayerSalt
        );

        // Attacker frontrun griefing on commitCycleBatch does not block honest relayer
        vm.prank(ATTACKER);
        executor.commitCycleBatch(keccak256("attacker-fake"), vaults, vCommits);

        vm.prank(RELAYER);
        executor.commitCycleBatch(relayerComm, vaults, vCommits);
        vm.roll(102);

        uint256[] memory validAfters = new uint256[](2);
        uint256[] memory validBefores = new uint256[](2);
        validBefores[0] = deadline;
        validBefores[1] = deadline;

        // Tampering obligationRoot must revert with CommitmentNotFound (relayer commit binds full cycle)
        vm.prank(RELAYER);
        vm.expectRevert(PqNettingExecutor.CommitmentNotFound.selector);
        executor.executePqNetCycleEip3009Bytes(
            cycleId, proposalDigest, keccak256("tampered-obl"), address(usdc), deadline, relayerSalt,
            legs, validAfters, validBefores, rev3009, revCycle
        );

        // Honest settlement succeeds with zero TVL
        vm.prank(RELAYER);
        executor.executePqNetCycleEip3009Bytes(
            cycleId, proposalDigest, obligationRoot, address(usdc), deadline, relayerSalt,
            legs, validAfters, validBefores, rev3009, revCycle
        );

        require(usdc.balanceOf(address(aliceVault)) == 875_000_000, "alice paid 125 USDC");
        require(usdc.balanceOf(address(carolVault)) == 925_000_000, "carol paid 75 USDC");
        require(usdc.balanceOf(address(bobVault)) == 1_200_000_000, "bob received 200 USDC");
        require(usdc.balanceOf(address(router)) == 0 && usdc.balanceOf(address(executor)) == 0, "zero TVL");
    }

    function test_e2eMode6MultiTokenPvpAtomicNetting() public {
        uint64 deadline = uint64(block.timestamp + 600);
        bytes32 cycleId = keccak256("pq-pvp-cycle-v2");
        bytes32 proposalDigest = keccak256("pq-pvp-proposal-v2");
        bytes32 obligationRoot = keccak256("pq-pvp-obligations-v2");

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
        bytes32 relayerSalt = keccak256("pvp-relayer-salt-v2");

        PqNettingExecutor.PqLegReveal[] memory rev3009 = new PqNettingExecutor.PqLegReveal[](2);
        PqNettingExecutor.PqLegReveal[] memory revPvp = new PqNettingExecutor.PqLegReveal[](2);
        address[] memory vaults = new address[](4);
        bytes32[] memory vCommits = new bytes32[](4);

        {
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

            vCommits[0] = aliceVault.computeScopedCommitment(address(executor), relayerScope, d0, deadline, saltA0);
            vCommits[1] = aliceVault.computeScopedCommitment(address(executor), relayerScope, p0, deadline, saltAp0);
            vCommits[2] = bobVault.computeScopedCommitment(address(executor), relayerScope, d1, deadline, saltB1);
            vCommits[3] = bobVault.computeScopedCommitment(address(executor), relayerScope, p1, deadline, saltBp1);
        }

        bytes32 relayerComm = executor.computeRelayerCommitment(
            RELAYER, cycleId, proposalDigest, obligationRoot, address(0), deadline, legsHash, relayerSalt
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
        require(eurc.balanceOf(address(aliceVault)) == 1_092_000_000, "alice got 92 EURC");
        require(usdc.balanceOf(address(router)) == 0 && eurc.balanceOf(address(router)) == 0, "router 0 TVL");
    }

    function test_safeErc20RejectsFalseReturnWithoutBurningLeaf() public {
        FalseReturnErc20 badToken = new FalseReturnErc20();
        bytes memory data = abi.encodeWithSelector(badToken.approve.selector, address(bobVault), 100);
        bytes32 digest = aliceVault.computeErc20ActionDigest(address(badToken), data, 0);
        bytes32 salt = keccak256("bad-erc20-salt");
        (bytes memory sig, bytes32[] memory proof) = WotsTestHelper.signDigest(aliceTree, 4, digest);

        bytes32 comm = aliceVault.computeCommitment(RELAYER, digest, 0, salt);
        vm.prank(RELAYER);
        aliceVault.commitAuthorization(comm);
        vm.roll(102);

        vm.prank(RELAYER);
        vm.expectRevert(PqHashVaultAccount.Erc20CallReturnedFalse.selector);
        aliceVault.executePqErc20Call(address(badToken), data, 4, sig, proof, salt);

        require(!aliceVault.isLeafUsed(4), "leaf 4 must remain unburned on false ERC-20 return");
        require(aliceVault.actionNonce() == 0, "actionNonce unchanged");

        // Good ERC-20 approve succeeds via executePqErc20Call
        bytes memory goodData = abi.encodeWithSelector(usdc.approve.selector, address(bobVault), 50_000_000);
        bytes32 goodDigest = aliceVault.computeErc20ActionDigest(address(usdc), goodData, 0);
        bytes32 goodSalt = keccak256("good-erc20-salt");
        (bytes memory gSig, bytes32[] memory gProof) = WotsTestHelper.signDigest(aliceTree, 4, goodDigest);
        bytes32 goodComm = aliceVault.computeCommitment(RELAYER, goodDigest, 0, goodSalt);
        vm.prank(RELAYER);
        aliceVault.commitAuthorization(goodComm);
        vm.roll(104);
        vm.prank(RELAYER);
        aliceVault.executePqErc20Call(address(usdc), goodData, 4, gSig, gProof, goodSalt);
        require(usdc.allowance(address(aliceVault), address(bobVault)) == 50_000_000, "allowance set");
        require(aliceVault.actionNonce() == 1, "actionNonce incremented");
    }

    function test_incompatibleCommitWindowsRejectedAndExpiredCleanupWorks() public {
        // Vault with window [150, 200] cannot intersect executor [2, 100]
        (PqHashVaultAccount slowVault,) = _deployVault(
            keccak256("deploy-slow"),
            keccak256("slow-seed"),
            keccak256("slow-salt"),
            2, 150, 200
        );
        address[] memory vaults = new address[](1);
        vaults[0] = address(slowVault);
        bytes32[] memory commits = new bytes32[](1);
        commits[0] = keccak256("c");

        vm.prank(RELAYER);
        vm.expectRevert(PqNettingExecutor.IncompatibleCommitWindows.selector);
        executor.commitCycleBatch(keccak256("r"), vaults, commits);

        // Permissionless cleanup of expired commits on both executor and vault
        vaults[0] = address(aliceVault);
        bytes32 rComm = keccak256("cleanup-relayer");
        bytes32 vComm = keccak256("cleanup-vault");
        vm.prank(RELAYER);
        executor.commitCycleBatch(rComm, vaults, commits);

        vm.roll(201);
        bytes32 relayerScope = bytes32(uint256(uint160(RELAYER)));
        vm.prank(ATTACKER);
        executor.cleanupExpiredRelayerCommit(RELAYER, rComm);
        vm.prank(ATTACKER);
        aliceVault.cleanupExpiredCommit(address(executor), relayerScope, commits[0]);

        // After cleanup, same commitment can be cleanly re-committed
        vm.prank(RELAYER);
        executor.commitCycleBatch(rComm, vaults, commits);
        require(vComm != bytes32(0), "unused var check");
    }

    function test_deterministicCrossLanguageVectorV2() public {
        require(block.chainid == 31337, "expected foundry default chainId 31337");
        bytes32 deploySalt = keccak256("DECCP:PQ-VECTOR-DEPLOY-SALT:v2");
        bytes32 masterSeed = keccak256("DECCP:PQ-VECTOR-SEED:v2");
        bytes32 keySalt = keccak256("DECCP:PQ-VECTOR-SALT:v2");
        bytes32 msgDigest = keccak256("DECCP:PQ-VECTOR-MSG:v2");

        (PqHashVaultAccount vecVault, WotsTestHelper.KeyTree memory tree) =
            _deployVault(deploySalt, masterSeed, keySalt, 3, 2, 100);
        (bytes memory sig, bytes32[] memory proof) = WotsTestHelper.signDigest(tree, 2, msgDigest);

        require(
            address(vecVault) == 0xEfb7e4C98b9f82890A1F72b193118bc085e314F5,
            "v2 vaultAddress mismatch"
        );
        require(
            tree.root == 0x305221cc8a4204c4cc2726048b63bef8feeaab9cc84ad768339b33ada3d10d8f,
            "v2 merkleRoot mismatch"
        );
        require(
            keccak256(sig) == 0xadfed354ca4a76d5bc0cd796617c05dfc313d17bee8a06cf00326b96ef333299,
            "v2 wotsSigHash mismatch"
        );
        require(
            proof[0] == 0xb5cdd2698439647f1b009d7b1769425b62f9494e1da3fefa80c3b5be214dd1c4 &&
            proof[1] == 0x20a770602934e98936fe3fedcd8e3964cc5dc198b42a25b9da1654095156c42e &&
            proof[2] == 0x269a29341b4bca32e19e67a22c18a90ee31bed8c6631b0a47f7dbd6d6ca623d6,
            "v2 proof vector mismatch"
        );
        require(vecVault.verifyWotsMerkle(msgDigest, 2, sig, proof), "v2 vector verify failed");
        emit CrossLanguageVectorV2(
            address(vecVault),
            tree.root,
            keccak256(sig),
            proof[0],
            proof[1],
            proof[2]
        );
    }
}
