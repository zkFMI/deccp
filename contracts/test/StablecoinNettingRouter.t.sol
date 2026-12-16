// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {StablecoinNettingRouter} from "../src/StablecoinNettingRouter.sol";

interface Vm {
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function prank(address msgSender) external;
    function warp(uint256 newTimestamp) external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
}

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

/// @notice Minimal ERC-1271 contract wallet fixture (Safe-like) for testing
///         `executeNetCycleEip3009Bytes` interoperability.
contract TestErc1271Wallet is IERC1271 {
    address public immutable owner;
    bytes4 internal constant MAGIC = 0x1626ba7e;

    constructor(address _owner) {
        owner = _owner;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (signature.length != 65) return 0xffffffff;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        address recovered = ecrecover(hash, v, r, s);
        return recovered == owner ? MAGIC : bytes4(0xffffffff);
    }
}

/// @notice Circle FiatTokenV2_2-compatible ERC-20 + EIP-3009 (`v/r/s` & `bytes`
///         with ERC-1271) + blacklist fixture strictly for Foundry tests.
contract TestEip3009Stablecoin {
    string public name = "USD Coin";
    string public version = "2";
    uint8 public decimals = 6;

    bytes32 public constant EIP712_DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 public constant TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    mapping(address => bool) public blacklisted;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function setBlacklisted(address account, bool flag) external {
        blacklisted[account] = flag;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(!blacklisted[from] && !blacklisted[to], "blacklisted");
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "allowance");
        allowance[from][msg.sender] = allowed - amount;
        _transfer(from, to, amount);
        return true;
    }

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                block.chainid,
                address(this)
            )
        );
    }

    function transferWithAuthorizationDigest(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                TRANSFER_WITH_AUTHORIZATION_TYPEHASH,
                from,
                to,
                value,
                validAfter,
                validBefore,
                nonce
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), structHash));
    }

    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        _checkWindowAndNonce(from, to, validAfter, validBefore, nonce);
        bytes32 digest = transferWithAuthorizationDigest(from, to, value, validAfter, validBefore, nonce);
        address recovered = ecrecover(digest, v, r, s);
        require(recovered != address(0) && recovered == from, "invalid signature");
        authorizationState[from][nonce] = true;
        _transfer(from, to, value);
    }

    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        bytes memory signature
    ) external {
        _checkWindowAndNonce(from, to, validAfter, validBefore, nonce);
        bytes32 digest = transferWithAuthorizationDigest(from, to, value, validAfter, validBefore, nonce);
        if (from.code.length > 0) {
            require(IERC1271(from).isValidSignature(digest, signature) == 0x1626ba7e, "invalid 1271 sig");
        } else {
            require(signature.length == 65, "sig len");
            bytes32 r;
            bytes32 s;
            uint8 v;
            assembly {
                r := mload(add(signature, 32))
                s := mload(add(signature, 64))
                v := byte(0, mload(add(signature, 96)))
            }
            address recovered = ecrecover(digest, v, r, s);
            require(recovered != address(0) && recovered == from, "invalid signature");
        }
        authorizationState[from][nonce] = true;
        _transfer(from, to, value);
    }

    function _checkWindowAndNonce(
        address from,
        address to,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce
    ) internal view {
        require(!blacklisted[from] && !blacklisted[to], "blacklisted");
        require(block.timestamp > validAfter, "not yet valid");
        require(block.timestamp < validBefore, "expired");
        require(!authorizationState[from][nonce], "authorization used");
    }

    function _transfer(address from, address to, uint256 amount) internal virtual {
        require(balanceOf[from] >= amount, "insufficient balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}

/// @notice Fee-on-transfer ERC-20 + EIP-3009 test fixture (1% transfer fee).
contract FeeOnTransferStablecoin is TestEip3009Stablecoin {
    address public feeSink;

    constructor(address _feeSink) {
        feeSink = _feeSink;
    }

    function _transfer(address from, address to, uint256 amount) internal override {
        require(balanceOf[from] >= amount, "insufficient balance");
        uint256 fee = amount / 100;
        if (fee == 0 && amount > 0) fee = 1;
        balanceOf[from] -= amount;
        balanceOf[to] += (amount - fee);
        balanceOf[feeSink] += fee;
        emit Transfer(from, to, amount - fee);
    }
}

/// @notice Rebasing/drift ERC-20 test fixture where payer loses extra 1 unit.
contract RebasingDriftStablecoin is TestEip3009Stablecoin {
    function _transfer(address from, address to, uint256 amount) internal override {
        require(balanceOf[from] >= amount + 1, "insufficient balance");
        balanceOf[from] -= (amount + 1);
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}

/// @notice ERC-1271 wallet returning wrong magic or reverting on signature checks.
contract BadErc1271Wallet is IERC1271 {
    bool public immutable shouldRevert;

    constructor(bool _shouldRevert) {
        shouldRevert = _shouldRevert;
    }

    function isValidSignature(bytes32, bytes calldata) external view returns (bytes4) {
        if (shouldRevert) revert("1271 wallet rejected");
        return 0xdeadbeef;
    }
}

contract StablecoinNettingRouterTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    StablecoinNettingRouter internal router;
    TestEip3009Stablecoin internal usdc;

    uint256 internal constant ALICE_PK = 0xA11CE;
    uint256 internal constant BOB_PK = 0xB0B;
    uint256 internal constant CAROL_PK = 0xCA401;

    address internal alice;
    address internal bob;
    address internal carol;

    function setUp() public {
        vm.warp(1_700_000_000);
        router = new StablecoinNettingRouter();
        usdc = new TestEip3009Stablecoin();
        alice = vm.addr(ALICE_PK);
        bob = vm.addr(BOB_PK);
        carol = vm.addr(CAROL_PK);
        usdc.mint(alice, 1_000_000_000);
        usdc.mint(bob, 1_000_000_000);
    }

    function test_eip3009AtomicNetCycleAndZeroTvl() public {
        bytes32 cycleId = keccak256("cycle-1");
        bytes32 proposalDigest = keccak256("proposal-1");
        bytes32 obligationRoot = keccak256("obligations-1");
        uint64 deadline = uint64(block.timestamp + 600);

        StablecoinNettingRouter.NetLeg[] memory legs = new StablecoinNettingRouter.NetLeg[](2);
        legs[0] = StablecoinNettingRouter.NetLeg({
            payer: alice,
            payee: carol,
            amount: 250_000_000,
            legContextDigest: keccak256("leg-0")
        });
        legs[1] = StablecoinNettingRouter.NetLeg({
            payer: bob,
            payee: carol,
            amount: 150_000_000,
            legContextDigest: keccak256("leg-1")
        });

        StablecoinNettingRouter.Eip3009Auth[] memory auths = new StablecoinNettingRouter.Eip3009Auth[](2);
        auths[0] = _signEip3009(ALICE_PK, legs[0], 0, deadline);
        auths[1] = _signEip3009(BOB_PK, legs[1], 0, deadline);

        router.executeNetCycleEip3009(cycleId, proposalDigest, obligationRoot, address(usdc), deadline, legs, auths);

        require(usdc.balanceOf(alice) == 750_000_000, "alice balance");
        require(usdc.balanceOf(bob) == 850_000_000, "bob balance");
        require(usdc.balanceOf(carol) == 400_000_000, "carol balance");
        require(usdc.balanceOf(address(router)) == 0, "router zero TVL");
        require(router.settledProposals(proposalDigest), "proposal marked settled");
        require(router.settledCycles(cycleId), "cycle marked settled");

        vm.expectRevert(StablecoinNettingRouter.AlreadySettled.selector);
        router.executeNetCycleEip3009(cycleId, proposalDigest, obligationRoot, address(usdc), deadline, legs, auths);
    }

    function test_freezeInSecondLegAtomicallyRevertsEntireCycle() public {
        bytes32 cycleId = keccak256("cycle-freeze");
        bytes32 proposalDigest = keccak256("proposal-freeze");
        bytes32 obligationRoot = keccak256("obligations-freeze");
        uint64 deadline = uint64(block.timestamp + 600);

        usdc.setBlacklisted(bob, true);

        StablecoinNettingRouter.NetLeg[] memory legs = new StablecoinNettingRouter.NetLeg[](2);
        legs[0] = StablecoinNettingRouter.NetLeg({
            payer: alice,
            payee: carol,
            amount: 250_000_000,
            legContextDigest: keccak256("leg-freeze-0")
        });
        legs[1] = StablecoinNettingRouter.NetLeg({
            payer: bob,
            payee: carol,
            amount: 150_000_000,
            legContextDigest: keccak256("leg-freeze-1")
        });

        StablecoinNettingRouter.Eip3009Auth[] memory auths = new StablecoinNettingRouter.Eip3009Auth[](2);
        auths[0] = _signEip3009(ALICE_PK, legs[0], 0, deadline);
        auths[1] = _signEip3009(BOB_PK, legs[1], 0, deadline);

        vm.expectRevert(bytes("blacklisted"));
        router.executeNetCycleEip3009(cycleId, proposalDigest, obligationRoot, address(usdc), deadline, legs, auths);

        require(usdc.balanceOf(alice) == 1_000_000_000, "alice untouched");
        require(usdc.balanceOf(carol) == 0, "carol untouched");
        require(usdc.balanceOf(address(router)) == 0, "router zero TVL");
        require(!router.settledProposals(proposalDigest), "not marked settled");
    }

    function test_eip712TransferFromRejectsForgedPayeeAndSettlesValidCycle() public {
        bytes32 cycleId = keccak256("cycle-tf");
        bytes32 proposalDigest = keccak256("proposal-tf");
        bytes32 obligationRoot = keccak256("obligations-tf");
        uint64 deadline = uint64(block.timestamp + 600);

        vm.prank(alice);
        usdc.approve(address(router), 300_000_000);

        StablecoinNettingRouter.NetLeg[] memory legs = new StablecoinNettingRouter.NetLeg[](1);
        legs[0] = StablecoinNettingRouter.NetLeg({
            payer: alice,
            payee: carol,
            amount: 300_000_000,
            legContextDigest: keccak256("leg-tf-0")
        });

        bytes32 digest = router.routerLegAuthDigest(
            cycleId,
            proposalDigest,
            obligationRoot,
            address(usdc),
            legs[0],
            deadline
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ALICE_PK, digest);
        StablecoinNettingRouter.RouterLegSignature[] memory sigs =
            new StablecoinNettingRouter.RouterLegSignature[](1);
        sigs[0] = StablecoinNettingRouter.RouterLegSignature({v: v, r: r, s: s});

        StablecoinNettingRouter.NetLeg[] memory tampered = new StablecoinNettingRouter.NetLeg[](1);
        tampered[0] = StablecoinNettingRouter.NetLeg({
            payer: alice,
            payee: bob,
            amount: 300_000_000,
            legContextDigest: keccak256("leg-tf-0")
        });
        vm.expectRevert(StablecoinNettingRouter.InvalidSignature.selector);
        router.executeNetCycleTransferFrom(
            cycleId,
            proposalDigest,
            obligationRoot,
            address(usdc),
            deadline,
            tampered,
            sigs
        );

        router.executeNetCycleTransferFrom(
            cycleId,
            proposalDigest,
            obligationRoot,
            address(usdc),
            deadline,
            legs,
            sigs
        );
        require(usdc.balanceOf(alice) == 700_000_000, "alice debited");
        require(usdc.balanceOf(carol) == 300_000_000, "carol credited");
        require(usdc.balanceOf(address(router)) == 0, "router zero TVL");
    }

    function test_eip3009BytesSupportsErc1271SmartWallet() public {
        TestErc1271Wallet safeWallet = new TestErc1271Wallet(alice);
        usdc.mint(address(safeWallet), 500_000_000);

        bytes32 cycleId = keccak256("cycle-1271");
        bytes32 proposalDigest = keccak256("proposal-1271");
        bytes32 obligationRoot = keccak256("obligations-1271");
        uint64 deadline = uint64(block.timestamp + 600);

        StablecoinNettingRouter.NetLeg[] memory legs = new StablecoinNettingRouter.NetLeg[](1);
        legs[0] = StablecoinNettingRouter.NetLeg({
            payer: address(safeWallet),
            payee: carol,
            amount: 200_000_000,
            legContextDigest: keccak256("leg-1271-0")
        });

        bytes32 digest = usdc.transferWithAuthorizationDigest(
            address(safeWallet),
            carol,
            200_000_000,
            0,
            deadline,
            legs[0].legContextDigest
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ALICE_PK, digest);
        StablecoinNettingRouter.Eip3009BytesAuth[] memory auths =
            new StablecoinNettingRouter.Eip3009BytesAuth[](1);
        auths[0] = StablecoinNettingRouter.Eip3009BytesAuth({
            validAfter: 0,
            validBefore: deadline,
            signature: abi.encodePacked(r, s, v)
        });

        router.executeNetCycleEip3009Bytes(
            cycleId,
            proposalDigest,
            obligationRoot,
            address(usdc),
            deadline,
            legs,
            auths
        );
        require(usdc.balanceOf(address(safeWallet)) == 300_000_000, "safe debited");
        require(usdc.balanceOf(carol) == 200_000_000, "carol credited");
        require(usdc.balanceOf(address(router)) == 0, "router zero TVL");
    }

    function test_roleReversalAndPreExistingRouterDustBalanceNeutrality() public {
        // Simulate stray dust sent directly to router before settlement.
        usdc.mint(address(router), 12_345);

        bytes32 cycleId = keccak256("cycle-role-rev");
        bytes32 proposalDigest = keccak256("proposal-role-rev");
        bytes32 obligationRoot = keccak256("obligations-role-rev");
        uint64 deadline = uint64(block.timestamp + 600);

        // Leg 0: alice -> bob (100), Leg 1: bob -> carol (200) (bob is both payee & payer).
        StablecoinNettingRouter.NetLeg[] memory legs = new StablecoinNettingRouter.NetLeg[](2);
        legs[0] = StablecoinNettingRouter.NetLeg({
            payer: alice,
            payee: bob,
            amount: 100_000_000,
            legContextDigest: keccak256("leg-rr-0")
        });
        legs[1] = StablecoinNettingRouter.NetLeg({
            payer: bob,
            payee: carol,
            amount: 200_000_000,
            legContextDigest: keccak256("leg-rr-1")
        });

        StablecoinNettingRouter.Eip3009Auth[] memory auths = new StablecoinNettingRouter.Eip3009Auth[](2);
        auths[0] = _signEip3009(ALICE_PK, legs[0], 0, deadline);
        auths[1] = _signEip3009(BOB_PK, legs[1], 0, deadline);

        router.executeNetCycleEip3009(cycleId, proposalDigest, obligationRoot, address(usdc), deadline, legs, auths);

        require(usdc.balanceOf(alice) == 900_000_000, "alice");
        require(usdc.balanceOf(bob) == 900_000_000, "bob net -100");
        require(usdc.balanceOf(carol) == 200_000_000, "carol");
        require(usdc.balanceOf(address(router)) == 12_345, "router balance unchanged");
    }

    function test_eip3009OpenIntervalTimeBoundaries() public {
        uint64 nowTs = uint64(block.timestamp);
        uint64 deadline = nowTs + 100;

        StablecoinNettingRouter.NetLeg[] memory legs = new StablecoinNettingRouter.NetLeg[](1);
        legs[0] = StablecoinNettingRouter.NetLeg({
            payer: alice,
            payee: carol,
            amount: 10_000_000,
            legContextDigest: keccak256("leg-time-0")
        });

        // Empty open interval: validBefore == validAfter + 1 must revert with InvalidTimeWindow.
        StablecoinNettingRouter.Eip3009Auth[] memory badWindow = new StablecoinNettingRouter.Eip3009Auth[](1);
        badWindow[0] = _signEip3009(ALICE_PK, legs[0], nowTs, nowTs + 1);
        vm.expectRevert(StablecoinNettingRouter.InvalidTimeWindow.selector);
        router.executeNetCycleEip3009(
            keccak256("c-badwin"),
            keccak256("p-badwin"),
            keccak256("o-badwin"),
            address(usdc),
            deadline,
            legs,
            badWindow
        );

        // timestamp == validAfter must fail inside EIP-3009 open interval.
        StablecoinNettingRouter.Eip3009Auth[] memory atStart = new StablecoinNettingRouter.Eip3009Auth[](1);
        atStart[0] = _signEip3009(ALICE_PK, legs[0], nowTs, nowTs + 10);
        vm.expectRevert(bytes("not yet valid"));
        router.executeNetCycleEip3009(
            keccak256("c-atstart"),
            keccak256("p-atstart"),
            keccak256("o-atstart"),
            address(usdc),
            deadline,
            legs,
            atStart
        );

        // timestamp == validBefore must fail inside EIP-3009 open interval.
        vm.warp(nowTs + 10);
        vm.expectRevert(bytes("expired"));
        router.executeNetCycleEip3009(
            keccak256("c-atend"),
            keccak256("p-atend"),
            keccak256("o-atend"),
            address(usdc),
            deadline,
            legs,
            atStart
        );

        // timestamp == deadline + 1 must revert with CycleExpired.
        vm.warp(deadline + 1);
        vm.expectRevert(StablecoinNettingRouter.CycleExpired.selector);
        router.executeNetCycleEip3009(
            keccak256("c-pastdl"),
            keccak256("p-pastdl"),
            keccak256("o-pastdl"),
            address(usdc),
            deadline,
            legs,
            atStart
        );
    }

    function test_multiTokenAtomicPvpUsdcEurcAndRollback() public {
        TestEip3009Stablecoin eurc = new TestEip3009Stablecoin();
        eurc.mint(bob, 1_000_000_000);

        uint64 deadline = uint64(block.timestamp + 600);
        StablecoinNettingRouter.MultiTokenNetLeg[] memory legs =
            new StablecoinNettingRouter.MultiTokenNetLeg[](2);
        legs[0] = StablecoinNettingRouter.MultiTokenNetLeg({
            token: address(usdc),
            payer: alice,
            payee: bob,
            amount: 100_000_000,
            legContextDigest: keccak256("pvp-usdc-0")
        });
        legs[1] = StablecoinNettingRouter.MultiTokenNetLeg({
            token: address(eurc),
            payer: bob,
            payee: alice,
            amount: 92_000_000,
            legContextDigest: keccak256("pvp-eurc-1")
        });
        bytes32 legsHash = keccak256(abi.encode(legs));

        StablecoinNettingRouter.Eip3009Auth[] memory auths =
            new StablecoinNettingRouter.Eip3009Auth[](2);
        auths[0] = _signEip3009For(usdc, ALICE_PK, legs[0].payer, legs[0].payee, legs[0].amount, legs[0].legContextDigest, 0, deadline);
        auths[1] = _signEip3009For(eurc, BOB_PK, legs[1].payer, legs[1].payee, legs[1].amount, legs[1].legContextDigest, 0, deadline);

        // 0. Dropping the counter-currency EURC leg must fail PvP binding check (InvalidSignature)!
        {
            bytes32 cDrop = keccak256("pvp-drop-cycle");
            bytes32 pDrop = keccak256("pvp-drop-prop");
            bytes32 oDrop = keccak256("pvp-drop-obl");
            StablecoinNettingRouter.MultiTokenNetLeg[] memory onlyUsdc =
                new StablecoinNettingRouter.MultiTokenNetLeg[](1);
            onlyUsdc[0] = legs[0];
            StablecoinNettingRouter.Eip3009Auth[] memory onlyAuth =
                new StablecoinNettingRouter.Eip3009Auth[](1);
            onlyAuth[0] = auths[0];
            StablecoinNettingRouter.RouterLegSignature[] memory fullBindingOnlyAlice =
                new StablecoinNettingRouter.RouterLegSignature[](1);
            fullBindingOnlyAlice[0] = _signPvpBinding(ALICE_PK, cDrop, pDrop, oDrop, legsHash, legs[0], deadline);
            vm.expectRevert(StablecoinNettingRouter.InvalidSignature.selector);
            router.executeMultiTokenNetCycleEip3009(
                cDrop, pDrop, oDrop, deadline, onlyUsdc, onlyAuth, fullBindingOnlyAlice
            );
        }

        // 1. Freeze second currency (EURC) -> entire PvP reverts atomically; USDC untouched!
        bytes32 cFail = keccak256("pvp-fail-cycle");
        bytes32 pFail = keccak256("pvp-fail-prop");
        bytes32 oFail = keccak256("pvp-fail-obl");
        StablecoinNettingRouter.RouterLegSignature[] memory failBindings =
            new StablecoinNettingRouter.RouterLegSignature[](2);
        failBindings[0] = _signPvpBinding(ALICE_PK, cFail, pFail, oFail, legsHash, legs[0], deadline);
        failBindings[1] = _signPvpBinding(BOB_PK, cFail, pFail, oFail, legsHash, legs[1], deadline);

        eurc.setBlacklisted(bob, true);
        vm.expectRevert(bytes("blacklisted"));
        router.executeMultiTokenNetCycleEip3009(
            cFail, pFail, oFail, deadline, legs, auths, failBindings
        );
        require(usdc.balanceOf(alice) == 1_000_000_000, "alice USDC untouched on PvP rollback");
        require(eurc.balanceOf(bob) == 1_000_000_000, "bob EURC untouched on PvP rollback");
        require(!router.settledCycles(cFail), "failed cycle not marked settled");

        // 2. Unfreeze -> atomic PvP settles both currencies cleanly with zero router TVL!
        bytes32 cOk = keccak256("pvp-ok-cycle");
        bytes32 pOk = keccak256("pvp-ok-prop");
        bytes32 oOk = keccak256("pvp-ok-obl");
        StablecoinNettingRouter.RouterLegSignature[] memory okBindings =
            new StablecoinNettingRouter.RouterLegSignature[](2);
        okBindings[0] = _signPvpBinding(ALICE_PK, cOk, pOk, oOk, legsHash, legs[0], deadline);
        okBindings[1] = _signPvpBinding(BOB_PK, cOk, pOk, oOk, legsHash, legs[1], deadline);

        eurc.setBlacklisted(bob, false);
        router.executeMultiTokenNetCycleEip3009(
            cOk, pOk, oOk, deadline, legs, auths, okBindings
        );
        require(usdc.balanceOf(alice) == 900_000_000, "alice paid 100 USDC");
        require(usdc.balanceOf(bob) == 1_100_000_000, "bob received 100 USDC");
        require(eurc.balanceOf(bob) == 908_000_000, "bob paid 92 EURC");
        require(eurc.balanceOf(alice) == 92_000_000, "alice received 92 EURC");
        require(usdc.balanceOf(address(router)) == 0, "router zero USDC TVL");
        require(eurc.balanceOf(address(router)) == 0, "router zero EURC TVL");
    }

    function test_multiTokenTransferFromAndEip3009BytesModes() public {
        TestEip3009Stablecoin eurc = new TestEip3009Stablecoin();
        TestErc1271Wallet safeAlice = new TestErc1271Wallet(alice);
        usdc.mint(address(safeAlice), 500_000_000);
        eurc.mint(bob, 500_000_000);

        uint64 deadline = uint64(block.timestamp + 600);
        StablecoinNettingRouter.MultiTokenNetLeg[] memory legs =
            new StablecoinNettingRouter.MultiTokenNetLeg[](2);
        legs[0] = StablecoinNettingRouter.MultiTokenNetLeg({
            token: address(usdc),
            payer: address(safeAlice),
            payee: bob,
            amount: 50_000_000,
            legContextDigest: keccak256("mt-1271-0")
        });
        legs[1] = StablecoinNettingRouter.MultiTokenNetLeg({
            token: address(eurc),
            payer: bob,
            payee: address(safeAlice),
            amount: 45_000_000,
            legContextDigest: keccak256("mt-1271-1")
        });
        bytes32 mtBytesHash = keccak256(abi.encode(legs));
        bytes32 cBytes = keccak256("mt-bytes-c");
        bytes32 pBytes = keccak256("mt-bytes-p");
        bytes32 oBytes = keccak256("mt-bytes-o");

        StablecoinNettingRouter.Eip3009BytesAuth[] memory bytesAuths =
            new StablecoinNettingRouter.Eip3009BytesAuth[](2);
        bytes[] memory pvpBytesBindings = new bytes[](2);
        {
            bytes32 d0 = usdc.transferWithAuthorizationDigest(
                address(safeAlice), bob, 50_000_000, 0, deadline, legs[0].legContextDigest
            );
            (uint8 v0, bytes32 r0, bytes32 s0) = vm.sign(ALICE_PK, d0);
            bytesAuths[0] = StablecoinNettingRouter.Eip3009BytesAuth({
                validAfter: 0,
                validBefore: deadline,
                signature: abi.encodePacked(r0, s0, v0)
            });
            bytes32 b0 = router.multiTokenLegAuthDigest(cBytes, pBytes, oBytes, mtBytesHash, legs[0], deadline);
            (uint8 bv0, bytes32 br0, bytes32 bs0) = vm.sign(ALICE_PK, b0);
            pvpBytesBindings[0] = abi.encodePacked(br0, bs0, bv0);

            bytes32 d1 = eurc.transferWithAuthorizationDigest(
                bob, address(safeAlice), 45_000_000, 0, deadline, legs[1].legContextDigest
            );
            (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(BOB_PK, d1);
            bytesAuths[1] = StablecoinNettingRouter.Eip3009BytesAuth({
                validAfter: 0,
                validBefore: deadline,
                signature: abi.encodePacked(r1, s1, v1)
            });
            bytes32 b1 = router.multiTokenLegAuthDigest(cBytes, pBytes, oBytes, mtBytesHash, legs[1], deadline);
            (uint8 bv1, bytes32 br1, bytes32 bs1) = vm.sign(BOB_PK, b1);
            pvpBytesBindings[1] = abi.encodePacked(br1, bs1, bv1);
        }
        router.executeMultiTokenNetCycleEip3009Bytes(
            cBytes, pBytes, oBytes, deadline, legs, bytesAuths, pvpBytesBindings
        );
        require(usdc.balanceOf(address(safeAlice)) == 450_000_000, "safeAlice paid USDC");
        require(eurc.balanceOf(address(safeAlice)) == 45_000_000, "safeAlice got EURC");

        // Also test multi-token TransferFrom mode with full legsHash binding!
        vm.prank(alice);
        usdc.approve(address(router), 20_000_000);
        vm.prank(bob);
        eurc.approve(address(router), 18_000_000);
        StablecoinNettingRouter.MultiTokenNetLeg[] memory tfLegs =
            new StablecoinNettingRouter.MultiTokenNetLeg[](2);
        tfLegs[0] = StablecoinNettingRouter.MultiTokenNetLeg({
            token: address(usdc),
            payer: alice,
            payee: bob,
            amount: 20_000_000,
            legContextDigest: keccak256("mt-tf-0")
        });
        tfLegs[1] = StablecoinNettingRouter.MultiTokenNetLeg({
            token: address(eurc),
            payer: bob,
            payee: alice,
            amount: 18_000_000,
            legContextDigest: keccak256("mt-tf-1")
        });
        bytes32 tfHash = keccak256(abi.encode(tfLegs));
        bytes32 cId = keccak256("mt-tf-c");
        bytes32 pDig = keccak256("mt-tf-p");
        bytes32 oRoot = keccak256("mt-tf-o");
        StablecoinNettingRouter.RouterLegSignature[] memory sigs =
            new StablecoinNettingRouter.RouterLegSignature[](2);
        sigs[0] = _signPvpBinding(ALICE_PK, cId, pDig, oRoot, tfHash, tfLegs[0], deadline);
        sigs[1] = _signPvpBinding(BOB_PK, cId, pDig, oRoot, tfHash, tfLegs[1], deadline);
        router.executeMultiTokenNetCycleTransferFrom(cId, pDig, oRoot, deadline, tfLegs, sigs);
        require(usdc.balanceOf(alice) == 980_000_000, "alice tf USDC");
        require(eurc.balanceOf(alice) == 18_000_000, "alice tf EURC");
    }

    function _signPvpBinding(
        uint256 pk,
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        bytes32 legsHash,
        StablecoinNettingRouter.MultiTokenNetLeg memory leg,
        uint64 deadline
    ) internal view returns (StablecoinNettingRouter.RouterLegSignature memory) {
        bytes32 digest = router.multiTokenLegAuthDigest(
            cycleId, proposalDigest, obligationRoot, legsHash, leg, deadline
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return StablecoinNettingRouter.RouterLegSignature(v, r, s);
    }

    function test_feeOnTransferAndRebasingTokensRejectedAtomically() public {
        FeeOnTransferStablecoin feeToken = new FeeOnTransferStablecoin(carol);
        feeToken.mint(alice, 1_000_000);
        uint64 deadline = uint64(block.timestamp + 600);

        StablecoinNettingRouter.NetLeg[] memory legs = new StablecoinNettingRouter.NetLeg[](1);
        legs[0] = StablecoinNettingRouter.NetLeg(alice, bob, 100_000, keccak256("fee-leg"));
        StablecoinNettingRouter.Eip3009Auth[] memory auths = new StablecoinNettingRouter.Eip3009Auth[](1);
        auths[0] = _signEip3009For(feeToken, ALICE_PK, alice, bob, 100_000, legs[0].legContextDigest, 0, deadline);

        vm.expectRevert(StablecoinNettingRouter.ExactDeliveryMismatch.selector);
        router.executeNetCycleEip3009(
            keccak256("fee-c"), keccak256("fee-p"), keccak256("fee-o"), address(feeToken), deadline, legs, auths
        );
        require(feeToken.balanceOf(alice) == 1_000_000, "fee token rolled back");

        RebasingDriftStablecoin rebaseToken = new RebasingDriftStablecoin();
        rebaseToken.mint(alice, 1_000_000);
        auths[0] = _signEip3009For(rebaseToken, ALICE_PK, alice, bob, 100_000, legs[0].legContextDigest, 0, deadline);
        vm.expectRevert(StablecoinNettingRouter.ExactDeliveryMismatch.selector);
        router.executeNetCycleEip3009(
            keccak256("reb-c"), keccak256("reb-p"), keccak256("reb-o"), address(rebaseToken), deadline, legs, auths
        );
        require(rebaseToken.balanceOf(alice) == 1_000_000, "rebasing token rolled back");
    }

    function test_erc1271InvalidMagicAndRevertingWalletRejected() public {
        BadErc1271Wallet badMagic = new BadErc1271Wallet(false);
        BadErc1271Wallet reverting = new BadErc1271Wallet(true);
        usdc.mint(address(badMagic), 500_000);
        usdc.mint(address(reverting), 500_000);
        uint64 deadline = uint64(block.timestamp + 600);

        StablecoinNettingRouter.NetLeg[] memory legs = new StablecoinNettingRouter.NetLeg[](1);
        StablecoinNettingRouter.Eip3009BytesAuth[] memory auths =
            new StablecoinNettingRouter.Eip3009BytesAuth[](1);
        auths[0] = StablecoinNettingRouter.Eip3009BytesAuth(0, deadline, hex"1234");

        legs[0] = StablecoinNettingRouter.NetLeg(address(badMagic), carol, 100_000, keccak256("bad-1271-a"));
        vm.expectRevert(bytes("invalid 1271 sig"));
        router.executeNetCycleEip3009Bytes(
            keccak256("1271-a"), keccak256("1271-pa"), keccak256("1271-oa"), address(usdc), deadline, legs, auths
        );

        legs[0] = StablecoinNettingRouter.NetLeg(address(reverting), carol, 100_000, keccak256("bad-1271-b"));
        vm.expectRevert(bytes("1271 wallet rejected"));
        router.executeNetCycleEip3009Bytes(
            keccak256("1271-b"), keccak256("1271-pb"), keccak256("1271-ob"), address(usdc), deadline, legs, auths
        );
    }

    function test_duplicateLegContextDigestReverts() public {
        uint64 deadline = uint64(block.timestamp + 600);
        vm.prank(alice);
        usdc.approve(address(router), 200_000);

        bytes32 dupCtx = keccak256("dup-ctx");
        StablecoinNettingRouter.NetLeg[] memory legs = new StablecoinNettingRouter.NetLeg[](2);
        legs[0] = StablecoinNettingRouter.NetLeg(alice, carol, 100_000, dupCtx);
        legs[1] = StablecoinNettingRouter.NetLeg(alice, carol, 100_000, dupCtx);

        bytes32 cId = keccak256("dup-c");
        bytes32 pDig = keccak256("dup-p");
        bytes32 oRoot = keccak256("dup-o");
        bytes32 digest = router.routerLegAuthDigest(cId, pDig, oRoot, address(usdc), legs[0], deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ALICE_PK, digest);
        StablecoinNettingRouter.RouterLegSignature[] memory sigs =
            new StablecoinNettingRouter.RouterLegSignature[](2);
        sigs[0] = StablecoinNettingRouter.RouterLegSignature(v, r, s);
        sigs[1] = StablecoinNettingRouter.RouterLegSignature(v, r, s);

        vm.expectRevert(StablecoinNettingRouter.DuplicateLegContext.selector);
        router.executeNetCycleTransferFrom(cId, pDig, oRoot, address(usdc), deadline, legs, sigs);
    }

    function testFuzz_multiCycleConservationAndZeroTvl(uint96 a1, uint96 a2, uint96 dust) public {
        uint256 amt1 = (uint256(a1) % 400_000_000) + 1;
        uint256 amt2 = (uint256(a2) % 400_000_000) + 1;
        uint256 initialDust = uint256(dust) % 1_000_000;
        if (initialDust > 0) {
            usdc.mint(address(router), initialDust);
        }
        uint256 totalBefore = usdc.balanceOf(alice) + usdc.balanceOf(bob) + usdc.balanceOf(carol);
        uint64 deadline = uint64(block.timestamp + 600);

        StablecoinNettingRouter.NetLeg[] memory legs = new StablecoinNettingRouter.NetLeg[](2);
        legs[0] = StablecoinNettingRouter.NetLeg(alice, bob, amt1, keccak256(abi.encode("f0", amt1, amt2)));
        legs[1] = StablecoinNettingRouter.NetLeg(bob, carol, amt2, keccak256(abi.encode("f1", amt1, amt2)));
        StablecoinNettingRouter.Eip3009Auth[] memory auths = new StablecoinNettingRouter.Eip3009Auth[](2);
        auths[0] = _signEip3009(ALICE_PK, legs[0], 0, deadline);
        auths[1] = _signEip3009(BOB_PK, legs[1], 0, deadline);

        router.executeNetCycleEip3009(
            keccak256(abi.encode("fc", amt1, amt2)),
            keccak256(abi.encode("fp", amt1, amt2)),
            keccak256(abi.encode("fo", amt1, amt2)),
            address(usdc),
            deadline,
            legs,
            auths
        );

        uint256 totalAfter = usdc.balanceOf(alice) + usdc.balanceOf(bob) + usdc.balanceOf(carol);
        require(totalAfter == totalBefore, "total supply conserved across cycle");
        require(usdc.balanceOf(address(router)) == initialDust, "router balance strictly invariant");
    }

    function _signEip3009For(
        TestEip3009Stablecoin token,
        uint256 pk,
        address payer,
        address payee,
        uint256 amount,
        bytes32 nonce,
        uint256 validAfter,
        uint256 validBefore
    ) internal view returns (StablecoinNettingRouter.Eip3009Auth memory) {
        bytes32 digest = token.transferWithAuthorizationDigest(
            payer,
            payee,
            amount,
            validAfter,
            validBefore,
            nonce
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return StablecoinNettingRouter.Eip3009Auth({
            validAfter: validAfter,
            validBefore: validBefore,
            v: v,
            r: r,
            s: s
        });
    }

    function _signEip3009(
        uint256 pk,
        StablecoinNettingRouter.NetLeg memory leg,
        uint256 validAfter,
        uint256 validBefore
    ) internal view returns (StablecoinNettingRouter.Eip3009Auth memory) {
        bytes32 digest = usdc.transferWithAuthorizationDigest(
            leg.payer,
            leg.payee,
            leg.amount,
            validAfter,
            validBefore,
            leg.legContextDigest
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return StablecoinNettingRouter.Eip3009Auth({
            validAfter: validAfter,
            validBefore: validBefore,
            v: v,
            r: r,
            s: s
        });
    }
}
