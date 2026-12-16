// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title PqHashVaultAccount
/// @notice Non-custodial, immutable, zero-ECDSA ERC-1271 Post-Quantum Smart Account
///         using DeCCP Domain-Separated Winternitz-Keccak256 v1 (tweaked hash-chain
///         OTS, w=16, 67 chains — distinct from RFC 8391 bitmask WOTS+) inside a
///         domain-separated Merkle tree, gated by a mandatory anti-frontrun Commit-Reveal.
///
/// Security & protocol invariants:
/// 1. Zero ECDSA / secp256k1 / DLP dependency: authorization relies strictly on
///    domain-separated Keccak-256 hash chains and Merkle inclusion proofs.
/// 2. Stateful OTS leaf burn: each Merkle leaf (one-time Winternitz key) is permanently
///    marked used in `usedLeafWords[leafIndex >> 8]` bit `(leafIndex & 0xff)` upon
///    verification; leaf reuse reverts.
/// 3. Anti-frontrun Commit-Reveal: a caller commits to
///    `commitment = keccak256("DECCP:PQ-COMMIT:v1" || uint256(chainid) || address(this) || caller || scope || digest || salt)`
///    stored under slot `keccak256(msg.sender || scope || commitment)` (where `scope`
///    is `bytes32(0)` for direct callers, or `bytes32(uint256(uint160(relayer)))` for
///    scoped coordinators like `PqNettingExecutor`) at least `minCommitDelay` blocks
///    before reveal and within `maxCommitWindow` blocks (both endpoints inclusive).
/// 4. ERC-1271 compatibility: Circle FiatTokenV2_2 EIP-3009 `bytes signature`
///    (StablecoinNettingRouter Modes 3 & 6) verifies authorized digests via
///    `isValidSignature(hash, abi.encode(uint256(leafIndex)))`.
contract PqHashVaultAccount {
    bytes4 public constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    uint256 public constant WOTS_MSG_CHAINS = 64;
    uint256 public constant WOTS_CSUM_CHAINS = 3;
    uint256 public constant WOTS_CHAINS = 67;
    uint256 public constant WOTS_W_MINUS_1 = 15;
    uint256 public constant WOTS_SIG_BYTES = WOTS_CHAINS * 32; // 2144 bytes

    uint8 public constant MAX_TREE_HEIGHT = 20;

    bytes32 public immutable merkleRoot;
    uint8 public immutable treeHeight;
    uint32 public immutable maxLeaves;
    bytes32 public immutable keySalt;
    uint64 public immutable minCommitDelay;
    uint64 public immutable maxCommitWindow;

    /// @notice Packed bitmap of permanently burned WOTS+ leaf indices.
    mapping(uint256 => uint256) public usedLeafWords;

    /// @notice Commit block number per caller-and-scope namespaced slot
    ///         `keccak256(abi.encodePacked(msg.sender, scope, commitment))` (0 == absent/consumed).
    mapping(bytes32 => uint256) public commitBlocks;

    /// @notice Maps an authorized digest to `leafIndex + 1` (0 == unauthorized).
    mapping(bytes32 => uint256) public authorizedDigests;

    /// @notice Monotonic nonce for `executePqCall` actions.
    uint256 public actionNonce;

    uint256 private _locked = 1;

    event AuthorizationCommitted(bytes32 indexed commitment, uint256 blockNumber);
    event DigestAuthorized(bytes32 indexed digest, uint32 indexed leafIndex, address indexed caller);
    event PqCallExecuted(
        uint256 indexed nonce,
        uint32 indexed leafIndex,
        address indexed target,
        uint256 value,
        bytes32 dataHash
    );

    error InvalidConfig();
    error ReentrantCall();
    error InvalidCommitment();
    error CommitmentAlreadyExists();
    error CommitmentNotFound();
    error CommitTooEarly();
    error CommitExpired();
    error InvalidDigest();
    error LeafOutOfRange();
    error LeafAlreadyUsed();
    error DigestAlreadyAuthorized();
    error InvalidSignatureLength();
    error InvalidMerkleProofLength();
    error InvalidPqSignature();
    error InvalidTarget();
    error CallFailed();

    modifier nonReentrant() {
        if (_locked != 1) revert ReentrantCall();
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor(
        bytes32 _merkleRoot,
        uint8 _treeHeight,
        bytes32 _keySalt,
        uint64 _minCommitDelay,
        uint64 _maxCommitWindow
    ) {
        if (
            _merkleRoot == bytes32(0) ||
            _keySalt == bytes32(0) ||
            _treeHeight == 0 ||
            _treeHeight > MAX_TREE_HEIGHT ||
            _minCommitDelay == 0 ||
            _maxCommitWindow < _minCommitDelay
        ) {
            revert InvalidConfig();
        }
        merkleRoot = _merkleRoot;
        treeHeight = _treeHeight;
        maxLeaves = uint32(1) << _treeHeight;
        keySalt = _keySalt;
        minCommitDelay = _minCommitDelay;
        maxCommitWindow = _maxCommitWindow;
    }

    receive() external payable {}

    /// @notice Returns true if the one-time WOTS+ leaf at `leafIndex` has been burned.
    function isLeafUsed(uint32 leafIndex) public view returns (bool) {
        uint256 word = usedLeafWords[uint256(leafIndex) >> 8];
        return (word & (uint256(1) << (uint256(leafIndex) & 0xff))) != 0;
    }

    /// @notice Computes the domain-separated commit-reveal commitment binding
    ///         chainId, vault address, expected reveal caller, caller-defined scope,
    ///         digest, and salt.
    /// @dev Direct callers use `scope = bytes32(0)` via `computeCommitment`.
    ///      Shared coordinators (e.g., `PqNettingExecutor`) pass
    ///      `bytes32(uint256(uint160(relayer)))` so no third-party relayer can
    ///      frontrun-grief another relayer's commit slot.
    function computeScopedCommitment(
        address caller,
        bytes32 scope,
        bytes32 digest,
        bytes32 salt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "DECCP:PQ-COMMIT:v1",
                block.chainid,
                address(this),
                caller,
                scope,
                digest,
                salt
            )
        );
    }

    /// @notice Convenience wrapper for direct callers (`scope = bytes32(0)`).
    function computeCommitment(
        address caller,
        bytes32 digest,
        bytes32 salt
    ) public view returns (bytes32) {
        return computeScopedCommitment(caller, bytes32(0), digest, salt);
    }

    /// @notice Computes the domain-separated digest for `executePqCall`.
    function computeActionDigest(
        address target,
        uint256 value,
        bytes calldata data,
        uint256 nonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "DECCP:PQ-EXEC:v1",
                block.chainid,
                address(this),
                target,
                value,
                keccak256(data),
                nonce
            )
        );
    }

    /// @notice Phase 1 (Commit, direct caller): records an opaque commitment
    ///         namespaced by `(msg.sender, bytes32(0))`.
    function commitAuthorization(bytes32 commitment) external {
        _commitAuthorization(bytes32(0), commitment);
    }

    /// @notice Phase 1 (Commit, scoped coordinator): records an opaque commitment
    ///         namespaced by `(msg.sender, scope)` so shared coordinators can isolate
    ///         each relayer's commit slots against mempool griefing.
    function commitAuthorizationScoped(bytes32 scope, bytes32 commitment) external {
        _commitAuthorization(scope, commitment);
    }

    /// @notice Phase 2 (Reveal & Authorize, direct caller): verifies the commit-reveal
    ///         timing, verifies the WOTS+ Keccak-256 signature and Merkle proof, burns
    ///         the one-time leaf, and authorizes `digest` for ERC-1271 validation.
    function authorizeDigest(
        bytes32 digest,
        uint32 leafIndex,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof,
        bytes32 salt
    ) external nonReentrant {
        _authorizeDigest(bytes32(0), digest, leafIndex, wotsSig, merkleProof, salt);
    }

    /// @notice Phase 2 (Reveal & Authorize, scoped coordinator).
    function authorizeDigestScoped(
        bytes32 scope,
        bytes32 digest,
        uint32 leafIndex,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof,
        bytes32 salt
    ) external nonReentrant {
        _authorizeDigest(scope, digest, leafIndex, wotsSig, merkleProof, salt);
    }

    function _commitAuthorization(bytes32 scope, bytes32 commitment) internal {
        if (commitment == bytes32(0)) revert InvalidCommitment();
        bytes32 slot = keccak256(abi.encodePacked(msg.sender, scope, commitment));
        if (commitBlocks[slot] != 0) revert CommitmentAlreadyExists();
        commitBlocks[slot] = block.number;
        emit AuthorizationCommitted(commitment, block.number);
    }

    function _authorizeDigest(
        bytes32 scope,
        bytes32 digest,
        uint32 leafIndex,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof,
        bytes32 salt
    ) internal {
        if (digest == bytes32(0)) revert InvalidDigest();
        if (authorizedDigests[digest] != 0) revert DigestAlreadyAuthorized();
        _consumeCommitAndVerifyWots(scope, digest, leafIndex, wotsSig, merkleProof, salt);
        authorizedDigests[digest] = uint256(leafIndex) + 1;
        emit DigestAuthorized(digest, leafIndex, msg.sender);
    }

    /// @notice ERC-1271 signature validation for Circle FiatTokenV2_2 EIP-3009
    ///         `bytes signature` (StablecoinNettingRouter Modes 3 & 6) and
    ///         multi-token PvP `MultiTokenLegAuth` bindings.
    /// @dev Expects `signature` to be `abi.encode(uint32(leafIndex))` (32 bytes).
    function isValidSignature(
        bytes32 hash,
        bytes calldata signature
    ) external view returns (bytes4) {
        if (hash == bytes32(0) || signature.length != 32) {
            return ERC1271_INVALID;
        }
        uint256 encodedLeaf = abi.decode(signature, (uint256));
        if (encodedLeaf >= maxLeaves) {
            return ERC1271_INVALID;
        }
        uint32 leafIndex = uint32(encodedLeaf);
        if (authorizedDigests[hash] == uint256(leafIndex) + 1 && isLeafUsed(leafIndex)) {
            return ERC1271_MAGIC;
        }
        return ERC1271_INVALID;
    }

    /// @notice Executes an arbitrary call (e.g., ERC-20 `approve`, key-rotation
    ///         sweep to a successor PqHashVaultAccount) gated strictly by
    ///         Commit-Reveal + WOTS+ Merkle signature (zero ECDSA).
    function executePqCall(
        address target,
        uint256 value,
        bytes calldata data,
        uint32 leafIndex,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof,
        bytes32 salt
    ) external nonReentrant returns (bytes memory result) {
        if (target == address(0) || target == address(this)) revert InvalidTarget();
        uint256 nonce = actionNonce;
        bytes32 digest = computeActionDigest(target, value, data, nonce);
        _consumeCommitAndVerifyWots(bytes32(0), digest, leafIndex, wotsSig, merkleProof, salt);
        actionNonce = nonce + 1;

        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) revert CallFailed();

        emit PqCallExecuted(nonce, leafIndex, target, value, keccak256(data));
        return ret;
    }

    /// @notice Pure/view verifier for WOTS+ Keccak-256 (w=16) + Merkle inclusion proof.
    function verifyWotsMerkle(
        bytes32 digest,
        uint32 leafIndex,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof
    ) public view returns (bool) {
        if (
            leafIndex >= maxLeaves ||
            wotsSig.length != WOTS_SIG_BYTES ||
            merkleProof.length != treeHeight
        ) {
            return false;
        }

        bytes32[] memory pkChains = new bytes32[](WOTS_CHAINS);
        uint256 checksum = 0;

        // 1. 64 message nibble chains (big-endian bytes, high nibble first)
        for (uint256 byteIdx = 0; byteIdx < 32; ++byteIdx) {
            uint8 b = uint8(digest[byteIdx]);
            uint8 hi = b >> 4;
            uint8 lo = b & 0x0f;
            checksum += (WOTS_W_MINUS_1 - uint256(hi)) + (WOTS_W_MINUS_1 - uint256(lo));

            uint256 c0 = byteIdx * 2;
            uint256 c1 = c0 + 1;
            pkChains[c0] = _finishChain(
                _loadSigWord(wotsSig, c0),
                leafIndex,
                uint16(c0),
                hi
            );
            pkChains[c1] = _finishChain(
                _loadSigWord(wotsSig, c1),
                leafIndex,
                uint16(c1),
                lo
            );
        }

        // 2. 3 checksum nibble chains (big-endian base-16 of checksum in [0, 960])
        uint8 cs0 = uint8((checksum >> 8) & 0x0f);
        uint8 cs1 = uint8((checksum >> 4) & 0x0f);
        uint8 cs2 = uint8(checksum & 0x0f);
        pkChains[64] = _finishChain(_loadSigWord(wotsSig, 64), leafIndex, 64, cs0);
        pkChains[65] = _finishChain(_loadSigWord(wotsSig, 65), leafIndex, 65, cs1);
        pkChains[66] = _finishChain(_loadSigWord(wotsSig, 66), leafIndex, 66, cs2);

        // 3. Leaf hash (domain-separated)
        bytes32 pkDigest = _hashPkChains(pkChains);
        bytes32 node = keccak256(
            abi.encodePacked(
                "DECCP:WOTS-LEAF:v1",
                keySalt,
                block.chainid,
                leafIndex,
                pkDigest
            )
        );

        // 4. Merkle tree climb (domain-separated internal nodes)
        uint32 idx = leafIndex;
        for (uint256 depth = 0; depth < merkleProof.length; ++depth) {
            bytes32 sibling = merkleProof[depth];
            if ((idx & 1) == 0) {
                node = keccak256(abi.encodePacked("DECCP:WOTS-NODE:v1", node, sibling));
            } else {
                node = keccak256(abi.encodePacked("DECCP:WOTS-NODE:v1", sibling, node));
            }
            idx >>= 1;
        }
        return node == merkleRoot;
    }

    function _consumeCommitAndVerifyWots(
        bytes32 scope,
        bytes32 digest,
        uint32 leafIndex,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof,
        bytes32 salt
    ) internal {
        if (leafIndex >= maxLeaves) revert LeafOutOfRange();
        if (isLeafUsed(leafIndex)) revert LeafAlreadyUsed();
        if (wotsSig.length != WOTS_SIG_BYTES) revert InvalidSignatureLength();
        if (merkleProof.length != treeHeight) revert InvalidMerkleProofLength();

        bytes32 commitment = computeScopedCommitment(msg.sender, scope, digest, salt);
        bytes32 slot = keccak256(abi.encodePacked(msg.sender, scope, commitment));
        uint256 cBlock = commitBlocks[slot];
        if (cBlock == 0) revert CommitmentNotFound();
        if (block.number < cBlock + minCommitDelay) revert CommitTooEarly();
        if (block.number > cBlock + maxCommitWindow) revert CommitExpired();

        // Consume commitment and burn one-time leaf BEFORE verification completes
        // (atomic revert restores storage if WOTS+ verification fails).
        commitBlocks[slot] = 0;
        usedLeafWords[uint256(leafIndex) >> 8] |= (uint256(1) << (uint256(leafIndex) & 0xff));

        if (!verifyWotsMerkle(digest, leafIndex, wotsSig, merkleProof)) {
            revert InvalidPqSignature();
        }
    }

    function _finishChain(
        bytes32 x,
        uint32 leafIndex,
        uint16 chainIdx,
        uint8 digit
    ) internal view returns (bytes32 current) {
        current = x;
        for (uint8 pos = digit; pos < uint8(WOTS_W_MINUS_1); ++pos) {
            current = keccak256(
                abi.encodePacked(
                    "DECCP:WOTS-CHAIN:v1",
                    keySalt,
                    block.chainid,
                    leafIndex,
                    chainIdx,
                    pos,
                    current
                )
            );
        }
    }

    function _loadSigWord(bytes calldata wotsSig, uint256 chainIdx) internal pure returns (bytes32 word) {
        assembly {
            word := calldataload(add(wotsSig.offset, mul(chainIdx, 32)))
        }
    }

    function _hashPkChains(bytes32[] memory pkChains) internal pure returns (bytes32 digest) {
        assembly {
            digest := keccak256(add(pkChains, 32), mul(mload(pkChains), 32))
        }
    }
}
