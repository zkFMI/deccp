// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PqHashVaultAccount} from "./PqHashVaultAccount.sol";

/// @title PqHashVaultFactory
/// @notice Zero-ECDSA, immutable CREATE2 factory for `PqHashVaultAccount`.
///
/// Breaks the CREATE2 circular dependency between `address(this)` and the initial
/// WOTS Merkle root:
/// 1. `PqHashVaultAccount`'s creation code takes zero constructor arguments, so
///    `VAULT_INIT_CODE_HASH = keccak256(type(PqHashVaultAccount).creationCode)` is constant.
/// 2. Off-chain signers compute `vaultAddr = predictVaultAddress(deploySalt)` BEFORE
///    generating epoch-0 WOTS leaves bound to `(chainId, vaultAddr, keyEpoch = 0)`.
/// 3. `deployVault(...)` sets transient deployment parameters, deploys via CREATE2,
///    `PqHashVaultAccount`'s constructor pulls those parameters via callback, and
///    `deployVault` clears them before returning.
contract PqHashVaultFactory {
    struct PendingParams {
        bytes32 merkleRoot;
        uint8 treeHeight;
        bytes32 keySalt;
        uint64 minCommitDelay;
        uint64 maxCommitWindow;
        bool active;
    }

    bytes32 public immutable vaultInitCodeHash;
    PendingParams private _pending;
    uint256 private _locked = 1;

    event PqVaultDeployed(
        address indexed vault,
        bytes32 indexed deploySalt,
        bytes32 indexed merkleRoot,
        uint8 treeHeight,
        bytes32 keySalt
    );

    error ReentrantCall();
    error NoPendingDeployment();

    constructor() {
        vaultInitCodeHash = keccak256(type(PqHashVaultAccount).creationCode);
    }

    /// @notice Predicts the exact deterministic vault address for `deploySalt`.
    function predictVaultAddress(bytes32 deploySalt) public view returns (address) {
        bytes32 hash = keccak256(
            abi.encodePacked(bytes1(0xff), address(this), deploySalt, vaultInitCodeHash)
        );
        return address(uint160(uint256(hash)));
    }

    /// @notice Callback invoked strictly by `PqHashVaultAccount`'s constructor.
    function pendingVaultParams()
        external
        view
        returns (
            bytes32 merkleRoot,
            uint8 treeHeight,
            bytes32 keySalt,
            uint64 minCommitDelay,
            uint64 maxCommitWindow
        )
    {
        if (!_pending.active) revert NoPendingDeployment();
        return (
            _pending.merkleRoot,
            _pending.treeHeight,
            _pending.keySalt,
            _pending.minCommitDelay,
            _pending.maxCommitWindow
        );
    }

    /// @notice Deploys a new `PqHashVaultAccount` at `predictVaultAddress(deploySalt)`.
    function deployVault(
        bytes32 deploySalt,
        bytes32 merkleRoot,
        uint8 treeHeight,
        bytes32 keySalt,
        uint64 minCommitDelay,
        uint64 maxCommitWindow
    ) external returns (PqHashVaultAccount vault) {
        if (_locked != 1) revert ReentrantCall();
        _locked = 2;

        _pending = PendingParams({
            merkleRoot: merkleRoot,
            treeHeight: treeHeight,
            keySalt: keySalt,
            minCommitDelay: minCommitDelay,
            maxCommitWindow: maxCommitWindow,
            active: true
        });

        vault = new PqHashVaultAccount{salt: deploySalt}();

        delete _pending;
        _locked = 1;

        emit PqVaultDeployed(address(vault), deploySalt, merkleRoot, treeHeight, keySalt);
    }
}
