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

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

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
    uint8 public constant MODE_MULTI_EIP3009 = 4;
    uint8 public constant MODE_MULTI_EIP712_TRANSFER_FROM = 5;
    uint8 public constant MODE_MULTI_EIP3009_BYTES = 6;

    bytes32 public constant EIP712_DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 public constant ROUTER_NAME_HASH = keccak256("DeFMI StablecoinNettingRouter");
    bytes32 public constant ROUTER_VERSION_HASH = keccak256("1");

    bytes32 public constant ROUTER_LEG_AUTH_TYPEHASH = keccak256(
        "RouterLegAuth(bytes32 cycleId,bytes32 proposalDigest,bytes32 obligationRoot,address token,address payer,address payee,uint256 amount,bytes32 legContextDigest,uint64 deadline)"
    );
    bytes32 public constant MULTI_TOKEN_LEG_AUTH_TYPEHASH = keccak256(
        "MultiTokenLegAuth(bytes32 cycleId,bytes32 proposalDigest,bytes32 obligationRoot,bytes32 legsHash,address token,address payer,address payee,uint256 amount,bytes32 legContextDigest,uint64 deadline)"
    );
    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;

    struct NetLeg {
        address payer;
        address payee;
        uint256 amount;
        bytes32 legContextDigest;
    }

    struct MultiTokenNetLeg {
        address token;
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

    event MultiTokenCycleSettled(
        bytes32 indexed cycleId,
        bytes32 indexed proposalDigest,
        bytes32 indexed obligationRoot,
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
    error DuplicateLegContext();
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

            uint256 payerBefore = IERC20Balance(token).balanceOf(leg.payer);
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
            _verifyExactTransfer(token, leg.payer, payerBefore, leg.payee, payeeBefore, leg.amount);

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

            uint256 payerBefore = IERC20Balance(token).balanceOf(leg.payer);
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
            _verifyExactTransfer(token, leg.payer, payerBefore, leg.payee, payeeBefore, leg.amount);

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

            uint256 payerBefore = IERC20Balance(token).balanceOf(leg.payer);
            uint256 payeeBefore = IERC20Balance(token).balanceOf(leg.payee);
            _safeTransferFrom(token, leg.payer, leg.payee, leg.amount);
            _verifyExactTransfer(token, leg.payer, payerBefore, leg.payee, payeeBefore, leg.amount);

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

    /// @notice EIP-712 digest binding one payer's multi-token PvP leg to the
    ///         complete multi-currency settlement set (`legsHash`), cycle ID,
    ///         proposal digest, obligation root, and deadline.
    function multiTokenLegAuthDigest(
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        bytes32 legsHash,
        MultiTokenNetLeg calldata leg,
        uint64 deadline
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                MULTI_TOKEN_LEG_AUTH_TYPEHASH,
                cycleId,
                proposalDigest,
                obligationRoot,
                legsHash,
                leg.token,
                leg.payer,
                leg.payee,
                leg.amount,
                leg.legContextDigest,
                deadline
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    /// @notice Mode 4: Atomic multi-currency PvP multilateral net cycle
    ///         (e.g., USDC x EURC) using EIP-3009 `v/r/s` PLUS per-leg EIP-712
    ///         `MultiTokenLegAuth` bindings over the complete `legsHash`.
    function executeMultiTokenNetCycleEip3009(
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        uint64 deadline,
        MultiTokenNetLeg[] calldata legs,
        Eip3009Auth[] calldata auths,
        RouterLegSignature[] calldata pvpBindings
    ) external nonReentrant {
        if (legs.length != auths.length || legs.length != pvpBindings.length) {
            revert AuthLengthMismatch();
        }
        bytes32 legsHash = _beginMultiTokenCycle(cycleId, proposalDigest, obligationRoot, deadline, legs);

        uint256[] memory routerBalancesBefore = new uint256[](legs.length);
        for (uint256 i = 0; i < legs.length; ++i) {
            _validateMultiTokenLeg(legs[i]);
            routerBalancesBefore[i] = IERC20Balance(legs[i].token).balanceOf(address(this));
        }

        for (uint256 i = 0; i < legs.length; ++i) {
            MultiTokenNetLeg calldata leg = legs[i];
            Eip3009Auth calldata auth = auths[i];
            RouterLegSignature calldata binding = pvpBindings[i];
            _validateEip3009Window(auth.validAfter, auth.validBefore, deadline);

            bytes32 bindDigest = multiTokenLegAuthDigest(
                cycleId, proposalDigest, obligationRoot, legsHash, leg, deadline
            );
            if (!_verifyEcdsa(bindDigest, leg.payer, binding.v, binding.r, binding.s)) {
                revert InvalidSignature();
            }

            uint256 payerBefore = IERC20Balance(leg.token).balanceOf(leg.payer);
            uint256 payeeBefore = IERC20Balance(leg.token).balanceOf(leg.payee);
            IEip3009Token(leg.token).transferWithAuthorization(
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
            _verifyExactTransfer(leg.token, leg.payer, payerBefore, leg.payee, payeeBefore, leg.amount);

            emit LegSettled(proposalDigest, leg.legContextDigest, leg.token, leg.payer, leg.payee, leg.amount);
        }

        for (uint256 i = 0; i < legs.length; ++i) {
            _verifyRouterBalanceNeutral(legs[i].token, routerBalancesBefore[i]);
        }

        emit MultiTokenCycleSettled(
            cycleId,
            proposalDigest,
            obligationRoot,
            legsHash,
            legs.length,
            MODE_MULTI_EIP3009
        );
    }

    /// @notice Mode 6: Atomic multi-currency PvP multilateral net cycle using
    ///         EIP-3009 `bytes signature` (supports ERC-1271 / Safe) PLUS
    ///         per-leg `MultiTokenLegAuth` bindings (EOA or ERC-1271) over `legsHash`.
    function executeMultiTokenNetCycleEip3009Bytes(
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        uint64 deadline,
        MultiTokenNetLeg[] calldata legs,
        Eip3009BytesAuth[] calldata auths,
        bytes[] calldata pvpBindings
    ) external nonReentrant {
        if (legs.length != auths.length || legs.length != pvpBindings.length) {
            revert AuthLengthMismatch();
        }
        bytes32 legsHash = _beginMultiTokenCycle(cycleId, proposalDigest, obligationRoot, deadline, legs);

        uint256[] memory routerBalancesBefore = new uint256[](legs.length);
        for (uint256 i = 0; i < legs.length; ++i) {
            _validateMultiTokenLeg(legs[i]);
            routerBalancesBefore[i] = IERC20Balance(legs[i].token).balanceOf(address(this));
        }

        for (uint256 i = 0; i < legs.length; ++i) {
            MultiTokenNetLeg calldata leg = legs[i];
            Eip3009BytesAuth calldata auth = auths[i];
            _validateEip3009Window(auth.validAfter, auth.validBefore, deadline);
            if (auth.signature.length == 0 || pvpBindings[i].length == 0) revert InvalidSignature();

            bytes32 bindDigest = multiTokenLegAuthDigest(
                cycleId, proposalDigest, obligationRoot, legsHash, leg, deadline
            );
            if (!_verifyFlexibleSignature(bindDigest, leg.payer, pvpBindings[i])) {
                revert InvalidSignature();
            }

            uint256 payerBefore = IERC20Balance(leg.token).balanceOf(leg.payer);
            uint256 payeeBefore = IERC20Balance(leg.token).balanceOf(leg.payee);
            IEip3009Token(leg.token).transferWithAuthorization(
                leg.payer,
                leg.payee,
                leg.amount,
                auth.validAfter,
                auth.validBefore,
                leg.legContextDigest,
                auth.signature
            );
            _verifyExactTransfer(leg.token, leg.payer, payerBefore, leg.payee, payeeBefore, leg.amount);

            emit LegSettled(proposalDigest, leg.legContextDigest, leg.token, leg.payer, leg.payee, leg.amount);
        }

        for (uint256 i = 0; i < legs.length; ++i) {
            _verifyRouterBalanceNeutral(legs[i].token, routerBalancesBefore[i]);
        }

        emit MultiTokenCycleSettled(
            cycleId,
            proposalDigest,
            obligationRoot,
            legsHash,
            legs.length,
            MODE_MULTI_EIP3009_BYTES
        );
    }

    /// @notice Mode 5: Atomic multi-currency PvP multilateral net cycle using
    ///         per-leg EIP-712 `MultiTokenLegAuth` payer authorizations (binding
    ///         the complete `legsHash`) plus ERC-20 `transferFrom`.
    function executeMultiTokenNetCycleTransferFrom(
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        uint64 deadline,
        MultiTokenNetLeg[] calldata legs,
        RouterLegSignature[] calldata signatures
    ) external nonReentrant {
        if (legs.length != signatures.length) revert AuthLengthMismatch();
        bytes32 legsHash = _beginMultiTokenCycle(cycleId, proposalDigest, obligationRoot, deadline, legs);

        uint256[] memory routerBalancesBefore = new uint256[](legs.length);
        for (uint256 i = 0; i < legs.length; ++i) {
            _validateMultiTokenLeg(legs[i]);
            routerBalancesBefore[i] = IERC20Balance(legs[i].token).balanceOf(address(this));
        }

        for (uint256 i = 0; i < legs.length; ++i) {
            MultiTokenNetLeg calldata leg = legs[i];
            RouterLegSignature calldata sig = signatures[i];

            bytes32 digest = multiTokenLegAuthDigest(
                cycleId, proposalDigest, obligationRoot, legsHash, leg, deadline
            );
            if (!_verifyEcdsa(digest, leg.payer, sig.v, sig.r, sig.s)) {
                revert InvalidSignature();
            }

            uint256 payerBefore = IERC20Balance(leg.token).balanceOf(leg.payer);
            uint256 payeeBefore = IERC20Balance(leg.token).balanceOf(leg.payee);
            _safeTransferFrom(leg.token, leg.payer, leg.payee, leg.amount);
            _verifyExactTransfer(leg.token, leg.payer, payerBefore, leg.payee, payeeBefore, leg.amount);

            emit LegSettled(proposalDigest, leg.legContextDigest, leg.token, leg.payer, leg.payee, leg.amount);
        }

        for (uint256 i = 0; i < legs.length; ++i) {
            _verifyRouterBalanceNeutral(legs[i].token, routerBalancesBefore[i]);
        }

        emit MultiTokenCycleSettled(
            cycleId,
            proposalDigest,
            obligationRoot,
            legsHash,
            legs.length,
            MODE_MULTI_EIP712_TRANSFER_FROM
        );
    }

    function _verifyFlexibleSignature(
        bytes32 digest,
        address expectedSigner,
        bytes calldata signature
    ) internal view returns (bool) {
        if (expectedSigner.code.length > 0) {
            (bool ok, bytes memory ret) = expectedSigner.staticcall(
                abi.encodeWithSelector(IERC1271.isValidSignature.selector, digest, signature)
            );
            return ok && ret.length >= 32 && abi.decode(ret, (bytes4)) == ERC1271_MAGIC;
        }
        if (signature.length != 65) return false;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        return _verifyEcdsa(digest, expectedSigner, v, r, s);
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

        for (uint256 i = 0; i < legs.length; ++i) {
            for (uint256 j = 0; j < i; ++j) {
                if (legs[j].legContextDigest == legs[i].legContextDigest) {
                    revert DuplicateLegContext();
                }
            }
        }
        settledProposals[proposalDigest] = true;
        settledCycles[cycleId] = true;
        legsHash = keccak256(abi.encode(legs));
    }

    function _beginMultiTokenCycle(
        bytes32 cycleId,
        bytes32 proposalDigest,
        bytes32 obligationRoot,
        uint64 deadline,
        MultiTokenNetLeg[] calldata legs
    ) internal returns (bytes32 legsHash) {
        if (
            cycleId == bytes32(0) ||
            proposalDigest == bytes32(0) ||
            obligationRoot == bytes32(0) ||
            legs.length == 0
        ) {
            revert InvalidCycleParams();
        }
        if (block.timestamp > deadline) revert CycleExpired();
        if (settledProposals[proposalDigest] || settledCycles[cycleId]) revert AlreadySettled();

        for (uint256 i = 0; i < legs.length; ++i) {
            for (uint256 j = 0; j < i; ++j) {
                if (legs[j].legContextDigest == legs[i].legContextDigest) {
                    revert DuplicateLegContext();
                }
            }
        }
        settledProposals[proposalDigest] = true;
        settledCycles[cycleId] = true;
        legsHash = keccak256(abi.encode(legs));
    }

    function _validateMultiTokenLeg(MultiTokenNetLeg calldata leg) internal pure {
        if (
            leg.token == address(0) ||
            leg.payer == address(0) ||
            leg.payee == address(0) ||
            leg.payer == leg.payee ||
            leg.amount == 0 ||
            leg.legContextDigest == bytes32(0)
        ) {
            revert InvalidLeg();
        }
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
        if (validBefore <= validAfter || validBefore - validAfter < 2) revert InvalidTimeWindow();
    }

    function _verifyExactTransfer(
        address token,
        address payer,
        uint256 payerBefore,
        address payee,
        uint256 payeeBefore,
        uint256 expectedAmount
    ) internal view {
        uint256 payerAfter = IERC20Balance(token).balanceOf(payer);
        uint256 payeeAfter = IERC20Balance(token).balanceOf(payee);
        if (
            payerAfter > payerBefore ||
            payerBefore - payerAfter != expectedAmount ||
            payeeAfter < payeeBefore ||
            payeeAfter - payeeBefore != expectedAmount
        ) {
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
