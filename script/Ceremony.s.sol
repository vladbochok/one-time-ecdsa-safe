// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.21;

import {Script, console} from "forge-std/Script.sol";
import {ISafe} from "@safe-global/safe-smart-account/contracts/interfaces/ISafe.sol";
import {Enum} from "@safe-global/safe-smart-account/contracts/libraries/Enum.sol";
import {MultiSend} from "@safe-global/safe-smart-account/contracts/libraries/MultiSend.sol";
import {SignMessageLib} from "@safe-global/safe-smart-account/contracts/libraries/SignMessageLib.sol";
import {OneTimeSignerFallbackHandler} from "../src/OneTimeSignerFallbackHandler.sol";
import {OneTimeSignerGuard} from "../src/OneTimeSignerGuard.sol";
import {OneTimeSignerSetup} from "../src/OneTimeSignerSetup.sol";
import {KeyTree} from "./utils/KeyTree.sol";
import {Migration} from "./utils/Migration.sol";

/**
 * @title Ceremony - The steps that move a Safe to one-time signers, and that sign with them. See the README.
 * @dev A pool file is a JSON array of the signer's addresses, in derivation order (see `derive-pool.sh`).
 */
contract Ceremony is Script {
    // Canonical Safe 1.5.0 deployments.
    address internal constant SAFE_MIGRATION = 0x6439e7ABD8Bb915A5263094784C5CF561c4172AC;
    address internal constant MULTI_SEND = 0x218543288004CD07832472D464648173c77D7eB7;
    address internal constant SIGN_MESSAGE_LIB = 0x4FfeF8222648872B3dE295Ba1e49110E61f5b5aa;
    address internal constant SAFE_1_3_0 = 0xd9Db270c1B5E3Bd161E8c8503c55cEABeE709552;
    address internal constant SAFE_L2_1_3_0 = 0x3E5c63644E683549055b9Be8653de26E0B4CD36E;
    address internal constant SAFE_1_5_0 = 0xFf51A5898e281Db6DfC7855790607438dF2ca44b;
    bytes32 internal constant SALT = keccak256("one-time-ecdsa-safe");
    uint256 internal constant SECP256K1N_HALF = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    /// @notice Once per chain: deploys the guard, the fallback handler and the setup contract at fixed CREATE2 addresses.
    function deploy() external {
        vm.startBroadcast();
        OneTimeSignerGuard guard = new OneTimeSignerGuard{salt: SALT}();
        OneTimeSignerFallbackHandler handler = new OneTimeSignerFallbackHandler{salt: SALT}();
        OneTimeSignerSetup setup = new OneTimeSignerSetup{salt: SALT}(guard, handler);
        vm.stopBroadcast();
        console.log("guard  ", address(guard));
        console.log("handler", address(handler));
        console.log("setup  ", address(setup));
    }

    /// @notice Each signer: prints the Merkle root of their pool, to publish. Same root as OpenZeppelin's StandardMerkleTree.
    function root(string calldata poolFile) external view {
        address[] memory keys = readPool(poolFile);
        console.log("keys", keys.length);
        console.log("root", vm.toString(KeyTree.root(KeyTree.build(keys))));
    }

    /// @notice Anyone: creates the vault of each root for `safe`, skipping those that exist. Pass roots in `getOwners()` order.
    function vaults(OneTimeSignerGuard guard, address safe, bytes32[] calldata roots) external {
        vm.startBroadcast();
        for (uint256 i = 0; i < roots.length; ++i) {
            address vault = guard.vaultAddress(safe, roots[i]);
            if (vault.code.length == 0) guard.createVault(safe, roots[i]);
            console.log("vault", i, vault);
        }
        vm.stopBroadcast();
    }

    /// @notice Current owners: the migration transaction to sign. Roots replace `getOwners()` in order; the threshold stays.
    function migration(OneTimeSignerGuard guard, OneTimeSignerSetup setup, ISafe safe, bytes32[] calldata roots) external view {
        address[] memory owners = safe.getOwners();
        require(roots.length == owners.length, "One root per current owner");
        require(address(setup.GUARD()) == address(guard), "Setup uses another guard");
        address[] memory newOwners = new address[](roots.length);
        for (uint256 i = 0; i < roots.length; ++i) {
            newOwners[i] = guard.vaultAddress(address(safe), roots[i]);
            require(guard.isVault(newOwners[i]), "Create the vaults first");
            console.log("owner", owners[i], "->", newOwners[i]);
        }
        address singleton = address(uint160(uint256(vm.load(address(safe), bytes32(0)))));
        require(singleton != SAFE_L2_1_3_0, "SafeL2: use migrateL2Singleton");
        require(singleton == SAFE_1_3_0 || singleton == SAFE_1_5_0, "Unsupported Safe version");
        address safeMigration = singleton == SAFE_1_3_0 ? SAFE_MIGRATION : address(0);
        bytes memory batch = Migration.transactions(address(safe), safeMigration, setup, owners, newOwners);
        printSafeTx(safe, MULTI_SEND, abi.encodeCall(MultiSend.multiSend, (batch)), Enum.Operation.DelegateCall);
    }

    /// @notice Signers of a member Safe: the transaction that approves `digest` on-chain, replacing an off-chain EIP-1271 signature.
    function approval(ISafe safe, bytes32 digest) external view {
        printSafeTx(safe, SIGN_MESSAGE_LIB, abi.encodeCall(SignMessageLib.signMessage, (abi.encode(digest))), Enum.Operation.DelegateCall);
    }

    /**
     * @notice Each signer, offline: turns an `eth_sign` signature of `safeTxHash` by pool key `index` into the vault's signature
     *         data. Checks the signature recovers to that key, so a wrong path or hash fails here and not on-chain.
     */
    function vaultSignature(string calldata poolFile, uint256 index, bytes32 safeTxHash, bytes calldata ethSignature) external view {
        address[] memory keys = readPool(poolFile);
        require(ethSignature.length == 65, "Expected a 65-byte signature");
        bytes32 r = bytes32(ethSignature[0:32]);
        bytes32 s = bytes32(ethSignature[32:64]);
        uint8 v = uint8(ethSignature[64]);
        if (v < 27) v += 27;
        require(uint256(s) <= SECP256K1N_HALF, "High s value");
        bytes32 digest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", safeTxHash));
        require(ecrecover(digest, v, r, s) == keys[index], "Signature is not from this pool key");
        // v + 4 marks an eth_sign signature for the vault.
        bytes memory data = abi.encode(keys[index], r, s, v + 4, KeyTree.proof(KeyTree.build(keys), index));
        console.log("key", keys[index]);
        console.log("VAULT_SIGNATURE", vm.toString(data));
    }

    /// @notice Executor: packs the vault signatures into the Safe's `signatures` argument, sorted by vault.
    function signatures(address[] memory vaultList, bytes[] memory data) external pure {
        require(vaultList.length == data.length, "One signature per vault");
        for (uint256 i = 1; i < vaultList.length; ++i) {
            for (uint256 j = i; j > 0 && vaultList[j - 1] > vaultList[j]; --j) {
                (vaultList[j - 1], vaultList[j]) = (vaultList[j], vaultList[j - 1]);
                (data[j - 1], data[j]) = (data[j], data[j - 1]);
            }
        }
        bytes memory staticPart;
        bytes memory dynamicPart;
        for (uint256 i = 0; i < vaultList.length; ++i) {
            uint256 offset = vaultList.length * 65 + dynamicPart.length;
            staticPart = abi.encodePacked(staticPart, uint256(uint160(vaultList[i])), offset, uint8(0));
            dynamicPart = abi.encodePacked(dynamicPart, data[i].length, data[i]);
        }
        console.log("SIGNATURES", vm.toString(abi.encodePacked(staticPart, dynamicPart)));
    }

    function readPool(string calldata poolFile) internal view returns (address[] memory) {
        return vm.parseJsonAddressArray(vm.readFile(poolFile), "$");
    }

    function printSafeTx(ISafe safe, address to, bytes memory data, Enum.Operation operation) internal view {
        uint256 nonce = safe.nonce();
        bytes32 safeTxHash = safe.getTransactionHash(to, 0, data, operation, 0, 0, 0, address(0), address(0), nonce);
        console.log("safe      ", address(safe));
        console.log("to        ", to);
        console.log("value      0");
        console.log("operation ", uint8(operation));
        console.log("nonce     ", nonce);
        console.log("DATA", vm.toString(data));
        console.log("SAFE_TX_HASH", vm.toString(safeTxHash));
    }
}
