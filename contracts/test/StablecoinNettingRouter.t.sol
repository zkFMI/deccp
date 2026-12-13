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

    function _transfer(address from, address to, uint256 amount) internal {
        require(balanceOf[from] >= amount, "insufficient balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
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
