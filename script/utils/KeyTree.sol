// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.21;

/**
 * @title KeyTree - Merkle tree over a pool of one-time key addresses.
 * @notice Same tree as `StandardMerkleTree.of(keys.map(k => [k]), ["address"])` in OpenZeppelin's merkle-tree package, so
 *         signers can check a root with that package. {OneTimeSignerVault} verifies the proofs.
 * @dev Off-chain tooling for scripts and tests; never deployed. Leaves are sorted by hash and stored in a flat array, root first.
 */
library KeyTree {
    struct Tree {
        bytes32[] nodes;
        // Position of each key's leaf in `nodes`, in the order of the input keys.
        uint256[] leafIndex;
    }

    function hashLeaf(address key) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(key))));
    }

    function hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    function build(address[] memory keys) internal pure returns (Tree memory tree) {
        uint256 n = keys.length;
        require(n > 0, "Empty pool");
        bytes32[] memory leaves = new bytes32[](n);
        uint256[] memory order = new uint256[](n);
        for (uint256 i = 0; i < n; ++i) {
            leaves[i] = hashLeaf(keys[i]);
            order[i] = i;
        }
        // Insertion sort by leaf hash, carrying the original key positions along.
        for (uint256 i = 1; i < n; ++i) {
            for (uint256 j = i; j > 0 && leaves[order[j - 1]] > leaves[order[j]]; --j) {
                (order[j - 1], order[j]) = (order[j], order[j - 1]);
            }
        }
        for (uint256 i = 1; i < n; ++i) {
            require(leaves[order[i - 1]] != leaves[order[i]], "Duplicate key");
        }

        tree.nodes = new bytes32[](2 * n - 1);
        tree.leafIndex = new uint256[](n);
        for (uint256 i = 0; i < n; ++i) {
            uint256 position = tree.nodes.length - 1 - i;
            tree.nodes[position] = leaves[order[i]];
            tree.leafIndex[order[i]] = position;
        }
        for (uint256 i = tree.nodes.length - n; i > 0; --i) {
            tree.nodes[i - 1] = hashPair(tree.nodes[2 * i - 1], tree.nodes[2 * i]);
        }
    }

    function root(Tree memory tree) internal pure returns (bytes32) {
        return tree.nodes[0];
    }

    /// @notice Proof for the key at `keyIndex` in the input order.
    function proof(Tree memory tree, uint256 keyIndex) internal pure returns (bytes32[] memory path) {
        uint256 index = tree.leafIndex[keyIndex];
        uint256 length = 0;
        for (uint256 i = index; i > 0; i = (i - 1) / 2) {
            ++length;
        }
        path = new bytes32[](length);
        for (uint256 k = 0; index > 0; ++k) {
            path[k] = tree.nodes[index % 2 == 1 ? index + 1 : index - 1];
            index = (index - 1) / 2;
        }
    }
}
