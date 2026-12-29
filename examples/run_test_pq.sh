#!/bin/sh
# Run test_plugin on the post-quantum plugin with throwaway keys.
# Usage: run_test_pq.sh <path to sz_pq_keytool> <path to test_plugin> <plugin library>
set -eu
keytool=$1
test_plugin=$2
library=$3

keys=$("$keytool" keygen 2>/dev/null)
decap=$(printf '%s\n' "$keys" | sed -n 's/^SZ_PQ_DECAP_KEY=//p')
encap=$(printf '%s\n' "$keys" | sed -n 's/^SZ_PQ_ENCAP_KEY=//p')
wrapped() {
  "$keytool" wrap "$encap" 2>/dev/null | sed -n 's/^SZ_PQ_WRAPPED_KEY=//p'
}
value_key=$(wrapped)
hash_key=$(wrapped)
exec "$test_plugin" "$library" "ENCRYPTION_KEY=$decap" "ENCRYPTION_WRAPPED_KEY=$value_key" \
  "ENCRYPTION_HASH_KEY=$hash_key"
