/* End-to-end test of the post-quantum plugin through its C interface.
 *
 * Needs SZ_PQ_DECAP_KEY and SZ_PQ_WRAPPED_KEY. examples/run_test_pq.sh makes
 * throwaway keys with sz_pq_keytool and runs this test; the CMake targets
 * run_pq_test (root) and run_test_pq (examples/) call that script.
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
/* Format prefix plus an 8-hex key check value: 25 characters, the most the
 * engine stores (SYS_VARS.VAR_VALUE VARCHAR(25)). */
#define SIGNATURE_PREFIX "GCMSIV_MLKEM1024_"
#define SIGNATURE_LEN 25

static char err[BUF];
static size_t err_size;
static int failures;

static void check(int passed, const char* what) {
  printf("%s %s\n", passed ? "PASS" : "FAIL", what);
  if (!passed) {
    failures++;
    if (err_size) printf("     error: %.*s\n", (int)err_size, err);
  }
}

/* Runs one field call; on success out is NUL-terminated and *out_size is its length. */
static int call(FieldFn func, const char* input, char* out, size_t* out_size) {
  err_size = 0;
  *out_size = 0;
  out[0] = '\0';
  return func(input, strlen(input), out, BUF, out_size, err, sizeof(err), &err_size) == 0;
}

static void round_trip(FieldFn enc, FieldFn dec, int deterministic, const char* label, const char* plain) {
  char ct1[BUF] = "";
  char ct2[BUF] = "";
  char decrypted[BUF] = "";
  size_t ct1_size = 0;
  size_t ct2_size = 0;
  size_t decrypted_size = 0;
  char what[128];

  snprintf(what, sizeof(what), "%s encrypt", label);
  int encrypted = call(enc, plain, ct1, &ct1_size) && call(enc, plain, ct2, &ct2_size);
  check(encrypted, what);
  if (!encrypted) return;

  snprintf(what, sizeof(what), "%s decrypt round trip (%zu -> %zu chars)", label, strlen(plain), ct1_size);
  check(call(dec, ct1, decrypted, &decrypted_size) && decrypted_size == strlen(plain) &&
          memcmp(decrypted, plain, decrypted_size) == 0,
        what);

  int same = ct1_size == ct2_size && memcmp(ct1, ct2, ct1_size) == 0;
  snprintf(what, sizeof(what), "%s ciphertexts %s", label, deterministic ? "match" : "differ");
  check(deterministic ? same : !same, what);
}

int main(void) {
  if (!getenv("SZ_PQ_DECAP_KEY") || !getenv("SZ_PQ_WRAPPED_KEY")) {
    fprintf(stderr, "Set SZ_PQ_DECAP_KEY and SZ_PQ_WRAPPED_KEY (see header comment).\n");
    return 2;
  }

  err_size = 0;
  check(G2Encryption_InitPlugin(NULL, err, sizeof(err), &err_size) == 0, "init (ML-KEM-1024 unwrap)");
  if (failures) return 1;

  char sig[256] = "";
  size_t sig_size = 0;
  err_size = 0;
  check(G2Encryption_GetSignature(sig, sizeof(sig), &sig_size, err, sizeof(err), &err_size) == 0 &&
          sig_size == SIGNATURE_LEN && memcmp(sig, SIGNATURE_PREFIX, strlen(SIGNATURE_PREFIX)) == 0,
        "signature (format prefix + key check value)");
  err_size = 0;
  check(G2Encryption_ValidateSignatureCompatibility(sig, sig_size, err, sizeof(err), &err_size) == 0,
        "validate own signature");
  err_size = 0;
  check(G2Encryption_ValidateSignatureCompatibility("AES256_CBC_v1.0", 15, err, sizeof(err), &err_size) ==
          G2_ENCRYPTION_PLUGIN___FAILED_SIGNATURE_VALIDATION,
        "reject AES-CBC signature");

  round_trip(G2Encryption_EncryptDataFieldDeterministic, G2Encryption_DecryptDataFieldDeterministic, 1,
             "deterministic", "John Smith");
  round_trip(G2Encryption_EncryptDataField, G2Encryption_DecryptDataField, 0, "randomized", "John Smith");

  char small[8];
  size_t small_size = 0;
  err_size = 0;
  check(G2Encryption_EncryptDataField("John Smith", 10, small, sizeof(small), &small_size, err, sizeof(err),
                                      &err_size) == G2_ENCRYPTION_PLUGIN___OUTPUT_BUFFER_SIZE_ERROR,
        "small buffer reports OUTPUT_BUFFER_SIZE_ERROR");

  err_size = 0;
  check(G2Encryption_ClosePlugin(err, sizeof(err), &err_size) == 0, "close");

  printf("%s: %d failure(s)\n", failures ? "FAILED" : "OK", failures);
  return failures ? 1 : 0;
}
