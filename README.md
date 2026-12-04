# one-time-ecdsa-safe

One-time signer keys for [Safe](https://github.com/safe-global/safe-smart-account) multisigs, so a Safe keeps operating if
ECDSA gets broken, whether by a quantum computer or by a new classical algorithm.

> [!WARNING]
> Unaudited research code.

## The problem

Safe owners sign with ECDSA. Every signature reveals the signer's public key, and a regular owner reuses the same key for
years, so their public key sits on-chain long before anyone can attack it.

If quantum computers, or an algorithm found by a superintelligent AI, ever break ECDSA, an attacker could derive the owners' keys
from those public keys and drain a multisig holding millions of dollars.

## The approach

The complete fix is a different signature scheme, such as post-quantum signatures, but verifying those on the EVM is still very
expensive. This project uses one-time ECDSA keys instead:

- Each signer derives a pool of addresses from their seed. An address is only a hash of a public key, so before a key signs there
  is nothing to attack.
- The Safe accepts each address only once. As soon as a key signs, it is marked as used, and the Safe never accepts another
  signature from that address.
- Breaking a key takes time once its public key is exposed. By then the signed transaction is already on-chain and the key is
  dead. So the Safe keeps operating even if ECDSA keys can be broken in days or hours.

It's not a complete solution, but it lets a critical multisig be prepared for the day ECDSA breaks.

## Rules for signers

These matter as much as the contracts:

- Use the addresses **only for this multisig**: never send a transaction from them, and never reuse them on another Safe or chain.
- Derive them on hardened paths and never share the extended public key (xpub) of that branch.
- Collect signatures privately and execute them quickly: a key is exposed from the moment its signature is shared until the
  transaction executes. An attacker would have to break `threshold` keys within that window.

## Design

Each signer has a vault, a Safe owner that commits to their pool of addresses with a Merkle root and serves one Safe. A guard
burns every key that signs, in the same transaction. Safe itself is unchanged, and modules are disabled because they bypass owner
signatures.

| Contract | Role |
|---|---|
| `OneTimeSignerVault` | Safe owner (EIP-1271). Accepts a signature from an unused key in its pool, only for the Safe it was created for. One per signer and Safe, so the threshold still counts people. |
| `OneTimeSignerGuard` | Creates vaults. Transaction guard: burns each signing key, rejects extra signatures, which would expose keys without burning them, and rejects signatures from any owner that is not one of its vaults. Module guard: rejects module transactions, which need no owner signature. |
| `OneTimeSignerFallbackHandler` | Accepts only messages signed on-chain, because off-chain signatures can't burn keys. |
| `OneTimeSignerSetup` | Configures a Safe at setup or migration in one step: disables all modules and sets both guards and the fallback handler. |

To rotate a pool, swap in a new vault with `swapOwner`. Replacing the ECDSA keys with hash-based one-time keys (e.g. WOTS+) would
remove the dependency on ECDSA entirely.

## Moving an existing Safe

One Safe transaction, signed by the current owners, moves a Safe to one-time signers: it upgrades a 1.3.0 Safe in place to 1.5.0
with Safe's `SafeMigration`, sets the guard and fallback handler, and swaps each owner for their vault. The address and threshold
stay. [`script/Ceremony.s.sol`](script/Ceremony.s.sol) has one entry point per step; run everything from the repository root, with
pool files under `pools/`.

1. Once per chain, deploy the guard, handler and setup contract:
   `forge script script/Ceremony.s.sol --sig "deploy()" --rpc-url $RPC --broadcast`
2. Each signer derives a pool on a dedicated hardware wallet, on a range of accounts used for nothing else, one range per Safe
   and chain: `script/derive-pool.sh 1000 256 pools/alice.json --ledger`
3. Each signer publishes the root: `forge script script/Ceremony.s.sol --sig "root(string)" pools/alice.json`. Anyone can check it
   with OpenZeppelin's `StandardMerkleTree.of(addresses.map(a => [a]), ["address"]).root`.
4. Anyone creates the vaults, roots in `getOwners()` order:
   `forge script script/Ceremony.s.sol --sig "vaults(address,address,bytes32[])" $GUARD $SAFE "[$ROOT_0,...]" --broadcast`
5. The current owners sign and execute the migration transaction this prints, as they sign any transaction today:
   `forge script script/Ceremony.s.sol --sig "migration(address,address,address,bytes32[])" $GUARD $SETUP $SAFE "[$ROOT_0,...]"`

## Signing with one-time keys

1. The proposer prints the Safe transaction and its hash. To approve a message for the Security Council or another EIP-1271
   check, that transaction is `approval(address,bytes32)`, which marks the message as signed on-chain.
2. Each signer signs the hash with their next key, and sends the output to the executor only:
   `script/sign.sh pools/alice.json 1000 <index> <safeTxHash> --ledger`
3. The executor packs exactly `threshold` signatures with `signatures(address[],bytes[])` and calls `execTransaction`, through a
   private RPC on L1. The guard burns every key in that transaction.
4. If a signed transaction is abandoned, burn its keys with a Safe transaction calling `revokeKeys` on the guard.

## Usage

```shell
git clone --recursive https://github.com/vladbochok/one-time-ecdsa-safe.git && cd one-time-ecdsa-safe
forge test
```

[`test/fork/GovernanceFork.t.sol`](test/fork/GovernanceFork.t.sol) runs the migration on a mainnet fork against the ZKsync
governance Safes, with their real owners approving, then soft-freezes through the Security Council, executes an emergency
upgrade through the Emergency Upgrade Board, and acts as the Era Chain Admin owner, all with one-time keys. It needs an archive
RPC: `MAINNET_RPC=<url> forge test --match-path test/fork/GovernanceFork.t.sol`.

LGPL-3.0, like Safe.
