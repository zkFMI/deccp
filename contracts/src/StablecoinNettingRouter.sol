// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title StablecoinNettingRouter
/// @notice Non-custodial, zero-TVL, immutable atomic multilateral netting router
///         for DeCCP / DeFMI confidential net-settlement cycles.
///
/// Architectural invariants:
/// 1. Zero custody / zero TVL at rest: this contract has no owner, no admin,
///    no upgrade hook, no withdrawal path, and holds zero token balances across
///    transactions. Every transfer moves directly from payer to payee.
/// 2. Atomic all-or-nothing execution: if any leg fails (insufficient balance,
///    expired authorization, invalid signature, or issuer freeze/blacklist),
///    the entire cycle reverts with zero partial settlement or fund lockup.
/// 3. Cryptographic binding to DeCCP:
///    - Mode 1 (EIP-3009, e.g. Circle USDC/EURC): calls token.transferWithAuthorization
///      with `nonce == leg.legContextDigest` so each payer's signature authorizes
///      only that exact net leg (payer, payee, amount, deadline, DeCCP context).
///    - Mode 2 (EIP-712 RouterLegAuth + ERC-20 transferFrom): verifies an explicit
///      per-leg EIP-712 signature from `leg.payer` bound to `(chainId, router,
///      cycleId, proposalDigest, obligationRoot, token, payer, payee, amount,
///      legContextDigest, deadline)` before invoking `transferFrom`, eliminating
///      allowance-frontrunning or arbitrary payee redirection.

interface IERC20Balance {
    function balanceOf(address account) external view returns (uint256);
}

interface IEip3009Token is IERC20Balance {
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
    ) external;
}

contract StablecoinNettingRouter {
    uint8 public constant MODE_EIP3009 = 1;
    uint8 public constant MODE_EIP712_TRANSFER_FROM = 2;

    bytes32 public constant EIP712_DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 public constant ROUTER_NAME_HASH = keccak256("DeFMI StablecoinNettingRouter");
    bytes32 public constant ROUTER_VERSION_HASH = keccak256("1");

    bytes32 public constant ROUTER_LEG_AUTH_TYPEHASH = keccak256(
        "RouterLegAuth(bytes32 cycleId,bytes32 proposalDigest,bytes32 obligationRoot,address token,address payer,address payee,uint256 amount,bytes32 legContextDigest,uint64 deadline)"
    );

    struct NetLeg {
        address payer;
        address payee;
        uint256 amount;
        bytes32 legContextDigest;
    }

    struct Eip3009Auth {
        uint256 validAfter;
        uint256 validBefore;
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    struct RouterLegSignature {
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    mapping(bytes32 => bool) public settledProposals;
    mapping(bytes32 => bool) public settledCycles;
    uint256 private _locked = 1;

    event LegSettled(
        bytes32 indexed proposalDigest,
        bytes32 indexed legContextDigest,
        address indexed token,
        address payer,
        address payee,
        uint256 amount
    );

    event CycleSettled(
        bytes32 indexed cycleId,
        bytes32 indexed proposalDigest,
        bytes32 indexed obligationRoot,
        address token,
        bytes32 legsHash,
        uint256 legCount,
        uint8 mode
    );

    error ReentrantCall();
    error InvalidCycleParams();
    error CycleExpired();
    error AlreadySettled();
    error InvalidLeg();
    error AuthLengthMismatch();
    error InvalidSignature();
    error TransferFailed();
    error ExactDeliveryMismatch();
    error NonZeroRouterBalance();

    modifier nonReentrant() {
        if (_locked != 1) revert ReentrantCall();
        _locked = 2;
        _;
        _locked = 1;
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                ROUTER_NAME_HASH,
                ROUTER_VERSION_HASH,
                block.chainid,
                address(this)
            )
        );
    }

    function routerLegAuthDigest(
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        address token,
        NetLeg calldata leg,
        uint64 deadline
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                ROUTER_LEG_AUTH_TYPEHASH,
                cycleId,
                proposalDigest,
                obligationRoot,
                token,
                leg.payer,
                leg.payee,
                leg.amount,
                leg.legContextDigest,
                deadline
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    /// @notice Execute an atomic multilateral net cycle using EIP-3009
    ///         (Circle USDC / EURC `transferWithAuthorization`).
    function executeNetCycleEip3009(
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        address token,
        uint64 deadline,
        NetLeg[] calldata legs,
        Eip3009Auth[] calldata auths
    ) external nonReentrant {
        if (legs.length != auths.length) revert AuthLengthMismatch();
        bytes32 legsHash = _beginCycle(cycleId, proposalDigest, obligationRoot, token, deadline, legs);

        uint256 routerBalanceBefore = IERC20Balance(token).balanceOf(address(this));

        for (uint256 i = 0; i < legs.length; ++i) {
            NetLeg calldata leg = legs[i];
            Eip3009Auth calldata auth = auths[i];
            _validateLeg(leg);
            if (auth.validBefore > deadline) revert CycleExpired();

            uint256 payeeBefore = IERC20Balance(token).balanceOf(leg.payee);
            IEip3009Token(token).transferWithAuthorization(
                leg.payer,
                leg.payee,
                leg.amount,
                auth.validAfter,
                auth.validBefore,
                leg.legContextDigest,
                auth.v,
                auth.r,
                auth.s
            );
            uint256 payeeAfter = IERC20Balance(token).balanceOf(leg.payee);
            if (payeeAfter < payeeBefore || payeeAfter - payeeBefore != leg.amount) {
                revert ExactDeliveryMismatch();
            }

            emit LegSettled(proposalDigest, leg.legContextDigest, token, leg.payer, leg.payee, leg.amount);
        }

        if (IERC20Balance(token).balanceOf(address(this)) != routerBalanceBefore) {
            revert NonZeroRouterBalance();
        }

        emit CycleSettled(
            cycleId,
            proposalDigest,
            obligationRoot,
            token,
            legsHash,
            legs.length,
            MODE_EIP3009
        );
    }

    /// @notice Execute an atomic multilateral net cycle for standard ERC-20
    ///         stablecoins using explicit per-leg EIP-712 payer authorizations
    ///         plus ERC-20 `transferFrom`.
    function executeNetCycleTransferFrom(
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        address token,
        uint64 deadline,
        NetLeg[] calldata legs,
        RouterLegSignature[] calldata signatures
    ) external nonReentrant {
        if (legs.length != signatures.length) revert AuthLengthMismatch();
        bytes32 legsHash = _beginCycle(cycleId, proposalDigest, obligationRoot, token, deadline, legs);

        uint256 routerBalanceBefore = IERC20Balance(token).balanceOf(address(this));

        for (uint256 i = 0; i < legs.length; ++i) {
            NetLeg calldata leg = legs[i];
            RouterLegSignature calldata sig = signatures[i];
            _validateLeg(leg);

            bytes32 digest = routerLegAuthDigest(
                cycleId,
                proposalDigest,
                obligationRoot,
                token,
                leg,
                deadline
            );
            if (!_verifyEcdsa(digest, leg.payer, sig.v, sig.r, sig.s)) {
                revert InvalidSignature();
            }

            uint256 payeeBefore = IERC20Balance(token).balanceOf(leg.payee);
            _safeTransferFrom(token, leg.payer, leg.payee, leg.amount);
            uint256 payeeAfter = IERC20Balance(token).balanceOf(leg.payee);
            if (payeeAfter < payeeBefore || payeeAfter - payeeBefore != leg.amount) {
                revert ExactDeliveryMismatch();
            }

            emit LegSettled(proposalDigest, leg.legContextDigest, token, leg.payer, leg.payee, leg.amount);
        }

        if (IERC20Balance(token).balanceOf(address(this)) != routerBalanceBefore) {
            revert NonZeroRouterBalance();
        }

        emit CycleSettled(
            cycleId,
            proposalDigest,
            obligationRoot,
            token,
            legsHash,
            legs.length,
            MODE_EIP712_TRANSFER_FROM
        );
    }

    function _beginCycle(
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        address token,
        uint64 deadline,
        NetLeg[] calldata legs
    ) internal returns (bytes32 legsHash) {
        if (
            cycleId == bytes32(0) ||
            proposalDigest == bytes32(0) ||
            obligationRoot == bytes32(0) ||
            token == address(0) ||
            legs.length == 0
        ) {
            revert InvalidCycleParams();
        }
        if (block.timestamp > deadline) revert CycleExpired();
        if (settledProposals[proposalDigest] || settledCycles[cycleId]) revert AlreadySettled();

        settledProposals[proposalDigest] = true;
        settledCycles[cycleId] = true;
        legsHash = keccak256(abi.encode(legs));
    }

    function _validateLeg(NetLeg calldata leg) internal pure {
        if (
            leg.payer == address(0) ||
            leg.payee == address(0) ||
            leg.payer == leg.payee ||
            leg.amount == 0 ||
            leg.legContextDigest == bytes32(0)
        ) {
            revert InvalidLeg();
        }
    }

    function _verifyEcdsa(
        bytes32 digest,
        address expectedSigner,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal pure returns (bool) {
        if (v != 27 && v != 28) return false;
        // Enforce low-S canonical ECDSA signatures (secp256k1n / 2).
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) {
            return false;
        }
        address recovered = ecrecover(digest, v, r, s);
        return recovered != address(0) && recovered == expectedSigner;
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        (bool ok, bytes memory data) = token.call(
            abi.encodeWithSelector(0x23b872dd, from, to, amount) // transferFrom(address,address,uint256)
        );
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert TransferFailed();
        }
    }
}
