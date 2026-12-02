/* End-to-end test of the post-quantum plugin through its C interface.
 *
 * Needs SZ_PQ_DECAP_KEY and SZ_PQ_WRAPPED_KEY from sz_pq_keytool:
 *
 *   eval "$(target/release/sz_pq_keytool keygen | grep -v '^#' | sed 's/^/export /')"
 *   eval "export $(target/release/sz_pq_keytool wrap "$SZ_PQ_ENCAP_KEY")"
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/sz_encrypt_plugin.h"

extern int64_t G2Encryption_InitPlugin(const CParameterList*, char*, size_t, size_t*);
extern int64_t G2Encryption_ClosePlugin(char*, size_t, size_t*);
extern int64_t G2Encryption_GetSignature(char*, size_t, size_t*, char*, size_t, size_t*);
extern int64_t G2Encryption_ValidateSignatureCompatibility(const char*, size_t, char*, size_t, size_t*);
extern int64_t G2Encryption_EncryptDataField(const char*, size_t, char*, size_t, size_t*, char*, size_t, size_t*);
extern int64_t G2Encryption_DecryptDataField(const char*, size_t, char*, size_t, size_t*, char*, size_t, size_t*);
extern int64_t G2Encryption_EncryptDataFieldDeterministic(const char*, size_t, char*, size_t, size_t*, char*,
                                                          size_t, size_t*);
extern int64_t G2Encryption_DecryptDataFieldDeterministic(const char*, size_t, char*, size_t, size_t*, char*,
                                                          size_t, size_t*);

typedef int64_t (*FieldFn)(const char*, size_t, char*, size_t, size_t*, char*, size_t, size_t*);

#define BUF 1024

static char err[BUF];
static size_t err_size;
static int failures;

static void check(int ok, const char* what) {
  printf("%s %s\n", ok ? "PASS" : "FAIL", what);
  if (!ok) {
    failures++;
    if (err_size) printf("     error: %.*s\n", (int)err_size, err);
  }
}

static int call(FieldFn fn, const char* in, char* out, size_t* out_size) {
  err_size = 0;
  *out_size = 0;
  return fn(in, strlen(in), out, BUF, out_size, err, sizeof(err), &err_size) == 0;
}

static void round_trip(FieldFn enc, FieldFn dec, const char* label, const char* plain) {
  char ct1[BUF], ct2[BUF], pt[BUF];
  size_t n1 = 0, n2 = 0, np = 0;
  char what[128];

  snprintf(what, sizeof(what), "%s encrypt", label);
  check(call(enc, plain, ct1, &n1) && call(enc, plain, ct2, &n2), what);
  snprintf(what, sizeof(what), "%s decrypt round trip (%zu -> %zu chars)", label, strlen(plain), n1);
  check(call(dec, ct1, pt, &np) && np == strlen(plain) && memcmp(pt, plain, np) == 0, what);

  int same = n1 == n2 && memcmp(ct1, ct2, n1) == 0;
  snprintf(what, sizeof(what), "%s ciphertexts %s", label, enc == G2Encryption_EncryptDataField ? "differ" : "match");
  check(enc == G2Encryption_EncryptDataField ? !same : same, what);
}

int main(void) {
  if (!getenv("SZ_PQ_DECAP_KEY") || !getenv("SZ_PQ_WRAPPED_KEY")) {
    fprintf(stderr, "Set SZ_PQ_DECAP_KEY and SZ_PQ_WRAPPED_KEY (see header comment).\n");
    return 2;
  }

  check(G2Encryption_InitPlugin(NULL, err, sizeof(err), &err_size) == 0, "init (ML-KEM-768 unwrap)");

  char sig[256];
  size_t sig_size = 0;
  check(G2Encryption_GetSignature(sig, sizeof(sig), &sig_size, err, sizeof(err), &err_size) == 0 &&
          strncmp(sig, "AES256_GCM_SIV_MLKEM768_v1.0", sig_size) == 0,
        "signature");
  check(G2Encryption_ValidateSignatureCompatibility(sig, sig_size, err, sizeof(err), &err_size) == 0,
        "validate own signature");
  check(G2Encryption_ValidateSignatureCompatibility("AES256_CBC_v1.0", 15, err, sizeof(err), &err_size) ==
          G2_ENCRYPTION_PLUGIN___FAILED_SIGNATURE_VALIDATION,
        "reject AES-CBC signature");

  round_trip(G2Encryption_EncryptDataFieldDeterministic, G2Encryption_DecryptDataFieldDeterministic,
             "deterministic", "John Smith");
  round_trip(G2Encryption_EncryptDataField, G2Encryption_DecryptDataField, "randomized", "John Smith");

  char small[8];
  size_t small_size = 0;
  check(G2Encryption_EncryptDataField("John Smith", 10, small, sizeof(small), &small_size, err, sizeof(err),
                                      &err_size) == G2_ENCRYPTION_PLUGIN___OUTPUT_BUFFER_SIZE_ERROR,
        "small buffer reports OUTPUT_BUFFER_SIZE_ERROR");

  check(G2Encryption_ClosePlugin(err, sizeof(err), &err_size) == 0, "close");

  printf("%s: %d failure(s)\n", failures ? "FAILED" : "OK", failures);
  return failures ? 1 : 0;
}
