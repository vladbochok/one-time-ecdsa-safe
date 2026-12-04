#!/usr/bin/env bash
# Signs a Safe transaction hash with one key of a pool and prints the vault signature data to send to the executor.
#
# The device signs the hash with eth_sign and shows it, so compare it with the hash you verified. Each index signs once:
# indexes already used are kept in <pool.json>.used, and the script refuses them.
#
# Usage: script/sign.sh <pools/pool.json> <first-account> <index> <safe-tx-hash> <cast wallet flags...>
#   script/sign.sh pools/alice.json 1000 0 0xabc... --ledger
set -euo pipefail

if [ $# -lt 5 ]; then
  sed -n '2,9p' "$0" >&2
  exit 1
fi
pool=$1
first=$2
index=$3
hash=$4
shift 4
used="$pool.used"

if [ -f "$used" ] && grep -qx "$index" "$used"; then
  echo "Key $index of $pool was already used" >&2
  exit 1
fi
# Burned locally before signing: a signature that leaves this machine exposes the key even if it never executes.
echo "$index" >> "$used"

signature=$(cast wallet sign --mnemonic-derivation-path "m/44'/60'/$((first + index))'/0/0" "$@" "$hash")
cd "$(dirname "$0")/.."
# Pool files live under pools/, the only folder forge scripts may read.
forge script script/Ceremony.s.sol --sig "vaultSignature(string,uint256,bytes32,bytes)" "$pool" "$index" "$hash" "$signature" \
  | grep -E "^\s*(key|VAULT_SIGNATURE)" | sed 's/^ *//'
