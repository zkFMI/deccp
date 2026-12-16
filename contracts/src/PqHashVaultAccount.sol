// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface IPqVaultFactoryParams {
    function pendingVaultParams()
        external
        view
        returns (
            bytes32 merkleRoot,
            uint8 treeHeight,
            bytes32 keySalt,
            uint64 minCommitDelay,
            uint64 maxCommitWindow
        );
}

/// @title PqHashVaultAccount
/// @notice Non-custodial, zero-ECDSA ERC-1271 Post-Quantum Smart Account using
///         DeCCP Domain-Separated Winternitz-Keccak256 v2 (tweaked hash-chain OTS,
///         w=16, 67 chains — distinct from RFC 8391 bitmask WOTS+) inside a
///         domain-separated Merkle tree, with:
///         1. Vault-and-epoch domain separation (`chainid`, `address(this)`, `keyEpoch`)
///            baked into every WOTS chain step and Merkle leaf (deployed deterministically
///            via `PqHashVaultFactory` CREATE2 so no two vaults can ever share OTS leaves).
///         2. Infinite lifetime via PQ-authorized `rotateMerkleRoot`: the final leaf
///            (`maxLeaves - 1`) of every epoch is reserved strictly for root rotation so
///            settlement traffic can never lock funds by exhausting leaves.
///         3. Caller-and-scope namespaced Commit-Reveal (`keccak256(msg.sender || scope || commitment)`)
///            with permissionless cleanup of expired commits.
///         4. Finite-expiry ERC-1271 authorizations (`validUntil`) + PQ `revokeAuthorizedDigest`.
///         5. Safe ERC-20 execution (`executePqErc20Call`, rejecting `false` returns) and
///            full revert-data propagation on `executePqCall`.
contract PqHashVaultAccount {
    bytes4 public constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    uint256 public constant WOTS_MSG_CHAINS = 64;
    uint256 public constant WOTS_CSUM_CHAINS = 3;
    uint256 public constant WOTS_CHAINS = 67;
    uint256 public constant WOTS_W_MINUS_1 = 15;
    uint256 public constant WOTS_SIG_BYTES = WOTS_CHAINS * 32; // 2144 bytes
    uint8 public constant MAX_TREE_HEIGHT = 20;

    uint64 public immutable minCommitDelay;
    uint64 public immutable maxCommitWindow;

    /// @notice Active Merkle key epoch (monotonically incremented by `rotateMerkleRoot`).
    uint64 public keyEpoch;
    bytes32 public merkleRoot;
    uint8 public treeHeight;
    uint32 public maxLeaves;
    bytes32 public keySalt;

    /// @notice Packed bitmap of permanently burned leaves per `keyEpoch`.
    mapping(uint64 => mapping(uint256 => uint256)) public usedLeafWords;

    /// @notice Commit block number per `(msg.sender, scope, commitment)` slot (0 == absent).
    mapping(bytes32 => uint256) public commitBlocks;

    struct DigestAuth {
        uint64 epoch;
        uint32 leafIndex;
        uint64 validUntil;
        bool revoked;
    }

    /// @notice Finite-expiry, revocable ERC-1271 digest authorizations.
    mapping(bytes32 => DigestAuth) public digestAuths;

    /// @notice Monotonic nonce for `executePqCall` and `executePqErc20Call`.
    uint256 public actionNonce;

    uint256 private _locked = 1;

    event AuthorizationCommitted(bytes32 indexed commitment, uint256 blockNumber);
    event ExpiredCommitCleaned(bytes32 indexed slot, address indexed cleaner);
    event DigestAuthorized(
        bytes32 indexed digest,
        uint64 indexed epoch,
        uint32 indexed leafIndex,
        address caller,
        uint64 validUntil
    );
    event DigestRevoked(bytes32 indexed digest, uint64 indexed epoch, uint32 indexed leafIndex);
    event MerkleRootRotated(
        uint64 indexed newEpoch,
        bytes32 indexed newMerkleRoot,
        uint8 newTreeHeight,
        bytes32 newKeySalt,
        uint32 consumedLeafIndex
    );
    event PqCallExecuted(
        uint256 indexed nonce,
        uint64 indexed epoch,
        uint32 indexed leafIndex,
        address target,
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
    error CommitNotExpired();
    error InvalidDigest();
    error InvalidExpiry();
    error LeafOutOfRange();
    error ReservedRotationLeaf();
    error LeafAlreadyUsed();
    error DigestAlreadyAuthorized();
    error DigestNotAuthorized();
    error DigestAlreadyRevoked();
    error InvalidSignatureLength();
    error InvalidMerkleProofLength();
    error InvalidPqSignature();
    error InvalidTarget();
    error Erc20CallReturnedFalse();

    modifier nonReentrant() {
        if (_locked != 1) revert ReentrantCall();
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor() {
        (
            bytes32 _merkleRoot,
            uint8 _treeHeight,
            bytes32 _keySalt,
            uint64 _minCommitDelay,
            uint64 _maxCommitWindow
        ) = IPqVaultFactoryParams(msg.sender).pendingVaultParams();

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

    /// @notice Returns true if `leafIndex` has been burned in `epoch`.
    function isEpochLeafUsed(uint64 epoch, uint32 leafIndex) public view returns (bool) {
        uint256 word = usedLeafWords[epoch][uint256(leafIndex) >> 8];
        return (word & (uint256(1) << (uint256(leafIndex) & 0xff))) != 0;
    }

    /// @notice Returns true if `leafIndex` has been burned in the active `keyEpoch`.
    function isLeafUsed(uint32 leafIndex) public view returns (bool) {
        return isEpochLeafUsed(keyEpoch, leafIndex);
    }

    /// @notice Computes the domain-separated commit-reveal commitment binding
    ///         `(chainid, vault, caller, scope, digest, validUntil, salt)`.
    /// @dev For non-ERC1271 actions (`executePqCall`, `executePqErc20Call`, `rotateMerkleRoot`,
    ///      `revokeAuthorizedDigest`), `validUntil` is `0`.
    function computeScopedCommitment(
        address caller,
        bytes32 scope,
        bytes32 digest,
        uint64 validUntil,
        bytes32 salt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "DECCP:PQ-COMMIT:v2",
                block.chainid,
                address(this),
                caller,
                scope,
                digest,
                validUntil,
                salt
            )
        );
    }

    /// @notice Convenience wrapper for direct callers (`scope = bytes32(0)`).
    function computeCommitment(
        address caller,
        bytes32 digest,
        uint64 validUntil,
        bytes32 salt
    ) public view returns (bytes32) {
        return computeScopedCommitment(caller, bytes32(0), digest, validUntil, salt);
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
                "DECCP:PQ-EXEC:v2",
                block.chainid,
                address(this),
                target,
                value,
                keccak256(data),
                nonce
            )
        );
    }

    /// @notice Computes the domain-separated digest for `executePqErc20Call`.
    function computeErc20ActionDigest(
        address token,
        bytes calldata data,
        uint256 nonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "DECCP:PQ-ERC20:v1",
                block.chainid,
                address(this),
                token,
                keccak256(data),
                nonce
            )
        );
    }

    /// @notice Computes the domain-separated digest for `rotateMerkleRoot`.
    function computeRotationDigest(
        uint64 currentEpoch,
        bytes32 newMerkleRoot,
        uint8 newTreeHeight,
        bytes32 newKeySalt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "DECCP:PQ-ROTATE:v1",
                block.chainid,
                address(this),
                currentEpoch,
                newMerkleRoot,
                newTreeHeight,
                newKeySalt
            )
        );
    }

    /// @notice Computes the domain-separated digest for `revokeAuthorizedDigest`.
    function computeRevokeDigest(bytes32 digest) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked("DECCP:PQ-REVOKE:v1", block.chainid, address(this), digest)
        );
    }

    /// @notice Phase 1 (Commit, direct caller).
    function commitAuthorization(bytes32 commitment) external {
        _commitAuthorization(bytes32(0), commitment);
    }

    /// @notice Phase 1 (Commit, scoped coordinator such as `PqNettingExecutor`).
    function commitAuthorizationScoped(bytes32 scope, bytes32 commitment) external {
        _commitAuthorization(scope, commitment);
    }

    /// @notice Permissionless storage cleanup for expired commit slots.
    function cleanupExpiredCommit(address caller, bytes32 scope, bytes32 commitment) external {
        bytes32 slot = keccak256(abi.encodePacked(caller, scope, commitment));
        uint256 cBlock = commitBlocks[slot];
        if (cBlock == 0) revert CommitmentNotFound();
        if (block.number <= cBlock + maxCommitWindow) revert CommitNotExpired();
        commitBlocks[slot] = 0;
        emit ExpiredCommitCleaned(slot, msg.sender);
    }

    /// @notice Phase 2 (Reveal & Authorize, direct caller) with mandatory finite expiry.
    function authorizeDigest(
        bytes32 digest,
        uint64 validUntil,
        uint32 leafIndex,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof,
        bytes32 salt
    ) external nonReentrant {
        _authorizeDigest(bytes32(0), digest, validUntil, leafIndex, wotsSig, merkleProof, salt);
    }

    /// @notice Phase 2 (Reveal & Authorize, scoped coordinator) with mandatory finite expiry.
    function authorizeDigestScoped(
        bytes32 scope,
        bytes32 digest,
        uint64 validUntil,
        uint32 leafIndex,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof,
        bytes32 salt
    ) external nonReentrant {
        _authorizeDigest(scope, digest, validUntil, leafIndex, wotsSig, merkleProof, salt);
    }

    /// @notice PQ-authorized revocation of a previously authorized ERC-1271 digest.
    function revokeAuthorizedDigest(
        bytes32 digest,
        uint32 leafIndex,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof,
        bytes32 salt
    ) external nonReentrant {
        DigestAuth storage auth = digestAuths[digest];
        if (auth.validUntil == 0) revert DigestNotAuthorized();
        if (auth.revoked) revert DigestAlreadyRevoked();

        bytes32 revokeDigest = computeRevokeDigest(digest);
        _consumeCommitAndVerifyWots(
            bytes32(0),
            revokeDigest,
            0,
            leafIndex,
            false,
            wotsSig,
            merkleProof,
            salt
        );
        auth.revoked = true;
        emit DigestRevoked(digest, keyEpoch, leafIndex);
    }

    /// @notice ERC-1271 signature validation enforcing finite expiry, revocation status,
    ///         and burned-leaf membership in the authorizing key epoch.
    /// @dev Expects `signature` to be `abi.encode(uint256(leafIndex))` (32 bytes).
    function isValidSignature(
        bytes32 hash,
        bytes calldata signature
    ) external view returns (bytes4) {
        if (hash == bytes32(0) || signature.length != 32) {
            return ERC1271_INVALID;
        }
        DigestAuth storage auth = digestAuths[hash];
        if (auth.validUntil == 0 || auth.revoked || block.timestamp > auth.validUntil) {
            return ERC1271_INVALID;
        }
        uint256 encodedLeaf = abi.decode(signature, (uint256));
        if (
            encodedLeaf == uint256(auth.leafIndex) &&
            isEpochLeafUsed(auth.epoch, auth.leafIndex)
        ) {
            return ERC1271_MAGIC;
        }
        return ERC1271_INVALID;
    }

    /// @notice PQ-authorized key rotation to a fresh Merkle tree (`keyEpoch + 1`).
    ///         Allowed to consume the reserved final leaf `maxLeaves - 1` so funds
    ///         can never be trapped by regular settlement leaf exhaustion.
    function rotateMerkleRoot(
        bytes32 newMerkleRoot,
        uint8 newTreeHeight,
        bytes32 newKeySalt,
        uint32 leafIndex,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof,
        bytes32 salt
    ) external nonReentrant {
        if (
            newMerkleRoot == bytes32(0) ||
            newKeySalt == bytes32(0) ||
            newTreeHeight == 0 ||
            newTreeHeight > MAX_TREE_HEIGHT
        ) {
            revert InvalidConfig();
        }
        uint64 curEpoch = keyEpoch;
        bytes32 rotDigest = computeRotationDigest(curEpoch, newMerkleRoot, newTreeHeight, newKeySalt);
        _consumeCommitAndVerifyWots(
            bytes32(0),
            rotDigest,
            0,
            leafIndex,
            true,
            wotsSig,
            merkleProof,
            salt
        );

        uint64 nextEpoch = curEpoch + 1;
        keyEpoch = nextEpoch;
        merkleRoot = newMerkleRoot;
        treeHeight = newTreeHeight;
        maxLeaves = uint32(1) << newTreeHeight;
        keySalt = newKeySalt;

        emit MerkleRootRotated(nextEpoch, newMerkleRoot, newTreeHeight, newKeySalt, leafIndex);
    }

    /// @notice Safe ERC-20 call (`approve`, `transfer`, etc.) gated by Commit-Reveal +
    ///         Winternitz-Keccak256 signature. Reverts cleanly (without burning the leaf)
    ///         if the target reverts OR returns `false`.
    function executePqErc20Call(
        address token,
        bytes calldata data,
        uint32 leafIndex,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof,
        bytes32 salt
    ) external nonReentrant {
        if (token == address(0) || token == address(this) || token.code.length == 0) {
            revert InvalidTarget();
        }
        uint256 nonce = actionNonce;
        bytes32 digest = computeErc20ActionDigest(token, data, nonce);
        _consumeCommitAndVerifyWots(
            bytes32(0),
            digest,
            0,
            leafIndex,
            false,
            wotsSig,
            merkleProof,
            salt
        );
        actionNonce = nonce + 1;

        (bool ok, bytes memory ret) = token.call(data);
        if (!ok) {
            _bubbleRevert(ret);
        }
        if (ret.length > 0 && !(ret.length == 32 && abi.decode(ret, (bool)))) {
            revert Erc20CallReturnedFalse();
        }

        emit PqCallExecuted(nonce, keyEpoch, leafIndex, token, 0, keccak256(data));
    }

    /// @notice Executes a general external call gated by Commit-Reveal + Winternitz-Keccak256
    ///         signature, propagating target revert data directly.
    /// @dev Does not inspect boolean ERC-20 return values; use `executePqErc20Call` for ERC-20 calls.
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
        _consumeCommitAndVerifyWots(
            bytes32(0),
            digest,
            0,
            leafIndex,
            false,
            wotsSig,
            merkleProof,
            salt
        );
        actionNonce = nonce + 1;

        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            _bubbleRevert(ret);
        }

        emit PqCallExecuted(nonce, keyEpoch, leafIndex, target, value, keccak256(data));
        return ret;
    }

    /// @notice Pure/view verifier for DeCCP Domain-Separated Winternitz-Keccak256 v2
    ///         against the active `keyEpoch` and `merkleRoot`.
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

        for (uint256 byteIdx = 0; byteIdx < 32; ++byteIdx) {
            uint8 b = uint8(digest[byteIdx]);
            uint8 hi = b >> 4;
            uint8 lo = b & 0x0f;
            checksum += (WOTS_W_MINUS_1 - uint256(hi)) + (WOTS_W_MINUS_1 - uint256(lo));

            uint256 c0 = byteIdx * 2;
            uint256 c1 = c0 + 1;
            pkChains[c0] = _finishChain(_loadSigWord(wotsSig, c0), leafIndex, uint16(c0), hi);
            pkChains[c1] = _finishChain(_loadSigWord(wotsSig, c1), leafIndex, uint16(c1), lo);
        }

        uint8 cs0 = uint8((checksum >> 8) & 0x0f);
        uint8 cs1 = uint8((checksum >> 4) & 0x0f);
        uint8 cs2 = uint8(checksum & 0x0f);
        pkChains[64] = _finishChain(_loadSigWord(wotsSig, 64), leafIndex, 64, cs0);
        pkChains[65] = _finishChain(_loadSigWord(wotsSig, 65), leafIndex, 65, cs1);
        pkChains[66] = _finishChain(_loadSigWord(wotsSig, 66), leafIndex, 66, cs2);

        bytes32 pkDigest = _hashPkChains(pkChains);
        bytes32 node = keccak256(
            abi.encodePacked(
                "DECCP:WOTS-LEAF:v2",
                keySalt,
                block.chainid,
                address(this),
                keyEpoch,
                leafIndex,
                pkDigest
            )
        );

        uint32 idx = leafIndex;
        for (uint256 depth = 0; depth < merkleProof.length; ++depth) {
            bytes32 sibling = merkleProof[depth];
            if ((idx & 1) == 0) {
                node = keccak256(abi.encodePacked("DECCP:WOTS-NODE:v2", node, sibling));
            } else {
                node = keccak256(abi.encodePacked("DECCP:WOTS-NODE:v2", sibling, node));
            }
            idx >>= 1;
        }
        return node == merkleRoot;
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
        uint64 validUntil,
        uint32 leafIndex,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof,
        bytes32 salt
    ) internal {
        if (digest == bytes32(0)) revert InvalidDigest();
        if (validUntil == 0 || validUntil < block.timestamp) revert InvalidExpiry();
        if (digestAuths[digest].validUntil != 0) revert DigestAlreadyAuthorized();

        _consumeCommitAndVerifyWots(
            scope,
            digest,
            validUntil,
            leafIndex,
            false,
            wotsSig,
            merkleProof,
            salt
        );

        uint64 curEpoch = keyEpoch;
        digestAuths[digest] = DigestAuth({
            epoch: curEpoch,
            leafIndex: leafIndex,
            validUntil: validUntil,
            revoked: false
        });
        emit DigestAuthorized(digest, curEpoch, leafIndex, msg.sender, validUntil);
    }

    function _consumeCommitAndVerifyWots(
        bytes32 scope,
        bytes32 digest,
        uint64 validUntil,
        uint32 leafIndex,
        bool allowReservedLeaf,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof,
        bytes32 salt
    ) internal {
        if (leafIndex >= maxLeaves) revert LeafOutOfRange();
        if (!allowReservedLeaf && leafIndex == maxLeaves - 1) revert ReservedRotationLeaf();
        if (isLeafUsed(leafIndex)) revert LeafAlreadyUsed();
        if (wotsSig.length != WOTS_SIG_BYTES) revert InvalidSignatureLength();
        if (merkleProof.length != treeHeight) revert InvalidMerkleProofLength();

        bytes32 commitment = computeScopedCommitment(msg.sender, scope, digest, validUntil, salt);
        bytes32 slot = keccak256(abi.encodePacked(msg.sender, scope, commitment));
        uint256 cBlock = commitBlocks[slot];
        if (cBlock == 0) revert CommitmentNotFound();
        if (block.number < cBlock + minCommitDelay) revert CommitTooEarly();
        if (block.number > cBlock + maxCommitWindow) revert CommitExpired();

        commitBlocks[slot] = 0;
        usedLeafWords[keyEpoch][uint256(leafIndex) >> 8] |= (uint256(1) << (uint256(leafIndex) & 0xff));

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
        bytes32 saltVal = keySalt;
        uint64 epochVal = keyEpoch;
        for (uint8 pos = digit; pos < uint8(WOTS_W_MINUS_1); ++pos) {
            current = keccak256(
                abi.encodePacked(
                    "DECCP:WOTS-CHAIN:v2",
                    saltVal,
                    block.chainid,
                    address(this),
                    epochVal,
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

    function _bubbleRevert(bytes memory ret) internal pure {
        if (ret.length == 0) revert InvalidTarget();
        assembly {
            revert(add(ret, 32), mload(ret))
        }
    }
}
