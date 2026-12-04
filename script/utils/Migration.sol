// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.21;

import {IOwnerManager} from "@safe-global/safe-smart-account/contracts/interfaces/IOwnerManager.sol";
import {Enum} from "@safe-global/safe-smart-account/contracts/libraries/Enum.sol";
import {SafeMigration} from "@safe-global/safe-smart-account/contracts/libraries/SafeMigration.sol";
import {OneTimeSignerSetup} from "../../src/OneTimeSignerSetup.sol";

/**
 * @title Migration - Builds the one Safe transaction that moves an existing Safe to one-time signers.
 * @notice The transaction is a delegatecall to MultiSend that, in order:
 *         1. upgrades the Safe in place to 1.5.0 with Safe's `SafeMigration`, if `safeMigration` is set (1.3.0 Safes);
 *         2. delegatecalls {OneTimeSignerSetup-configure}: disables modules, sets the guard, module guard and fallback handler;
 *         3. swaps each current owner for its vault, keeping the threshold and the Safe address.
 * @dev Off-chain tooling for scripts and tests; never deployed.
 */
library Migration {
    address internal constant SENTINEL_OWNERS = address(0x1);

    /// @param owners Current owners in `getOwners()` order. @param newOwners Replacement for each; equal entries are kept.
    function transactions(
        address safe,
        address safeMigration,
        OneTimeSignerSetup setup,
        address[] memory owners,
        address[] memory newOwners
    ) internal pure returns (bytes memory batch) {
        require(owners.length == newOwners.length, "One new owner per owner");
        if (safeMigration != address(0)) {
            batch = encode(Enum.Operation.DelegateCall, safeMigration, abi.encodeCall(SafeMigration.migrateSingleton, ()));
        }
        batch = bytes.concat(batch, encode(Enum.Operation.DelegateCall, address(setup), abi.encodeCall(OneTimeSignerSetup.configure, ())));
        // `swapOwner` keeps list positions, so each new owner precedes the next swap.
        address previous = SENTINEL_OWNERS;
        for (uint256 i = 0; i < owners.length; ++i) {
            if (owners[i] != newOwners[i]) {
                bytes memory swap = abi.encodeCall(IOwnerManager.swapOwner, (previous, owners[i], newOwners[i]));
                batch = bytes.concat(batch, encode(Enum.Operation.Call, safe, swap));
            }
            previous = newOwners[i];
        }
    }

    function encode(Enum.Operation operation, address to, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(operation), to, uint256(0), data.length, data);
    }
}
