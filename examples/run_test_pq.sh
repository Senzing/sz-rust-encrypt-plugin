#!/bin/sh
# Run test_pq with throwaway keys.
# Usage: run_test_pq.sh <path to sz_pq_keytool> <path to test_pq>
set -eu
keytool=$1
test_pq=$2

keys=$("$keytool" keygen 2>/dev/null)
SZ_PQ_DECAP_KEY=$(printf '%s\n' "$keys" | sed -n 's/^SZ_PQ_DECAP_KEY=//p')
encap=$(printf '%s\n' "$keys" | sed -n 's/^SZ_PQ_ENCAP_KEY=//p')
SZ_PQ_WRAPPED_KEY=$("$keytool" wrap "$encap" 2>/dev/null | sed -n 's/^SZ_PQ_WRAPPED_KEY=//p')
export SZ_PQ_DECAP_KEY SZ_PQ_WRAPPED_KEY
exec "$test_pq"
