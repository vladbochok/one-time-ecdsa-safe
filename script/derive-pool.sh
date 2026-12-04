#!/usr/bin/env bash
# Derives a pool of one-time key addresses and writes them as a JSON array.
#
# Key i is at m/44'/60'/<first + i>'/0/0: every key sits under its own hardened account, so no extended public key of a
# parent reveals the others. Only addresses are written, but the device hands each public key to this computer once: run it
# on a clean, offline machine.
#
# Usage: script/derive-pool.sh <first-account> <count> <pools/pool.json> <cast wallet flags...>
#   script/derive-pool.sh 1000 256 pools/alice.json --ledger
#   script/derive-pool.sh 1000 16 pools/alice.json --mnemonic "test test ... junk"   # testing only
set -euo pipefail

if [ $# -lt 4 ]; then
  sed -n '2,11p' "$0" >&2
  exit 1
fi
first=$1
count=$2
out=$3
shift 3

addresses=()
for ((i = 0; i < count; i++)); do
  addresses+=("\"$(cast wallet address --mnemonic-derivation-path "m/44'/60'/$((first + i))'/0/0" "$@")\"")
done
(IFS=,; echo "[${addresses[*]}]") > "$out"
echo "Wrote $count addresses to $out (accounts $first to $((first + count - 1)))" >&2
