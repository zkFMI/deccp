// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title StablecoinNettingRouter
/// @notice Non-custodial, balance-neutral ("zero-TVL"), immutable atomic
///         multilateral netting router for DeCCP / DeFMI settlement cycles.
///
/// Architectural invariants:
/// 1. Non-custodial & balance-neutral: this contract has no owner, no admin,
///    no upgrade hook, no withdrawal path, and never receives or holds user
///    funds across or within transactions (`routerBalanceAfter == routerBalanceBefore`).
///    Every transfer moves directly from payer to payee.
/// 2. Atomic all-or-nothing execution: if any leg fails (insufficient balance,
///    expired authorization, invalid signature, or issuer freeze/blacklist),
///    the entire cycle reverts with zero partial settlement or fund lockup.
/// 3. Cryptographic binding to DeCCP & wallet compatibility:
///    - Mode 1 (`executeNetCycleEip3009`): EIP-3009 `v/r/s` (EOA / ECDSA MPC /
///      ECDSA hardware wallets) on Circle USDC/EURC (`nonce == leg.legContextDigest`).
///    - Mode 2 (`executeNetCycleTransferFrom`): EIP-712 `RouterLegAuth` `v/r/s`
///      (EOA / ECDSA MPC) + ERC-20 `transferFrom` for non-EIP-3009 stablecoins.
///    - Mode 3 (`executeNetCycleEip3009Bytes`): Circle `FiatTokenV2_2` EIP-3009
///      variable-length `bytes signature` supporting ERC-1271 / Safe multisigs.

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

    /// @notice Circle FiatTokenV2_2 ERC-1271 compatible EIP-3009 overload.
    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        bytes memory signature
    ) external;
}

contract StablecoinNettingRouter {
    uint8 public constant MODE_EIP3009 = 1;
    uint8 public constant MODE_EIP712_TRANSFER_FROM = 2;
    uint8 public constant MODE_EIP3009_BYTES = 3;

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

    struct Eip3009BytesAuth {
        uint256 validAfter;
        uint256 validBefore;
        bytes signature;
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
    error InvalidTimeWindow();
    error AlreadySettled();
    error InvalidLeg();
    error AuthLengthMismatch();
    error InvalidSignature();
    error TransferFailed();
    error ExactDeliveryMismatch();
    error RouterBalanceChanged();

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

    /// @notice Mode 1: Atomic multilateral net cycle using EIP-3009 `v/r/s`
    ///         (EOA / ECDSA MPC wallets on Circle USDC / EURC).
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
            _validateEip3009Window(auth.validAfter, auth.validBefore, deadline);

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
            _verifyExactDelivery(token, leg.payee, payeeBefore, leg.amount);

            emit LegSettled(proposalDigest, leg.legContextDigest, token, leg.payer, leg.payee, leg.amount);
        }

        _verifyRouterBalanceNeutral(token, routerBalanceBefore);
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

    /// @notice Mode 3: Atomic multilateral net cycle using Circle FiatTokenV2_2
    ///         EIP-3009 variable-length `bytes signature` (supports ERC-1271 / Safe).
    function executeNetCycleEip3009Bytes(
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        address token,
        uint64 deadline,
        NetLeg[] calldata legs,
        Eip3009BytesAuth[] calldata auths
    ) external nonReentrant {
        if (legs.length != auths.length) revert AuthLengthMismatch();
        bytes32 legsHash = _beginCycle(cycleId, proposalDigest, obligationRoot, token, deadline, legs);

        uint256 routerBalanceBefore = IERC20Balance(token).balanceOf(address(this));

        for (uint256 i = 0; i < legs.length; ++i) {
            NetLeg calldata leg = legs[i];
            Eip3009BytesAuth calldata auth = auths[i];
            _validateLeg(leg);
            _validateEip3009Window(auth.validAfter, auth.validBefore, deadline);
            if (auth.signature.length == 0) revert InvalidSignature();

            uint256 payeeBefore = IERC20Balance(token).balanceOf(leg.payee);
            IEip3009Token(token).transferWithAuthorization(
                leg.payer,
                leg.payee,
                leg.amount,
                auth.validAfter,
                auth.validBefore,
                leg.legContextDigest,
                auth.signature
            );
            _verifyExactDelivery(token, leg.payee, payeeBefore, leg.amount);

            emit LegSettled(proposalDigest, leg.legContextDigest, token, leg.payer, leg.payee, leg.amount);
        }

        _verifyRouterBalanceNeutral(token, routerBalanceBefore);
        emit CycleSettled(
            cycleId,
            proposalDigest,
            obligationRoot,
            token,
            legsHash,
            legs.length,
            MODE_EIP3009_BYTES
        );
    }

    /// @notice Mode 2: Atomic multilateral net cycle for standard ERC-20
    ///         stablecoins using explicit per-leg EIP-712 payer authorizations
    ///         (EOA / ECDSA MPC) plus ERC-20 `transferFrom`.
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
            _verifyExactDelivery(token, leg.payee, payeeBefore, leg.amount);

            emit LegSettled(proposalDigest, leg.legContextDigest, token, leg.payer, leg.payee, leg.amount);
        }

        _verifyRouterBalanceNeutral(token, routerBalanceBefore);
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

    /// @dev Circle EIP-3009 enforces strict open interval `(validAfter, validBefore)`,
    ///      so at least one executable integer second requires `validBefore >= validAfter + 2`.
    function _validateEip3009Window(
        uint256 validAfter,
        uint256 validBefore,
        uint64 deadline
    ) internal pure {
        if (validBefore > deadline) revert CycleExpired();
        if (validBefore < validAfter + 2) revert InvalidTimeWindow();
    }

    function _verifyExactDelivery(
        address token,
        address payee,
        uint256 payeeBefore,
        uint256 expectedAmount
    ) internal view {
        uint256 payeeAfter = IERC20Balance(token).balanceOf(payee);
        if (payeeAfter < payeeBefore || payeeAfter - payeeBefore != expectedAmount) {
            revert ExactDeliveryMismatch();
        }
    }

    function _verifyRouterBalanceNeutral(address token, uint256 routerBalanceBefore) internal view {
        if (IERC20Balance(token).balanceOf(address(this)) != routerBalanceBefore) {
            revert RouterBalanceChanged();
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
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) {
            return false;
        }
        address recovered = ecrecover(digest, v, r, s);
        return recovered != address(0) && recovered == expectedSigner;
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        (bool ok, bytes memory data) = token.call(
            abi.encodeWithSelector(0x23b872dd, from, to, amount)
        );
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert TransferFailed();
        }
    }
}
