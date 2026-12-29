/* Loads an encryption plugin the way Senzing V5 does and checks it.
 *
 * Usage: test_plugin <library> [--text] [NAME=VALUE ...]
 * --text checks with UTF-8 text only, for a plugin whose format takes no other
 * bytes (as those of V4 did).
 * The pairs are the session's settings (the DATA_ENCRYPTION group). They hold
 * keys, so use throwaway ones here.
 */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/sz_encrypt_plugin.h"

#define BUFFER_SIZE 4096
#define MAX_SETTINGS 16

static char error[BUFFER_SIZE];
static size_t error_size;
static int failures;

static void check(int passed, const char* what) {
  printf("%s %s\n", passed ? "PASS" : "FAIL", what);
  if (!passed) {
    failures++;
    printf("     last error: %s\n", error);
  }
}

static int is_printable_ascii(const uint8_t* data, size_t size) {
  size_t i;
  for (i = 0; i < size; i++)
    if (data[i] < 0x20 || data[i] > 0x7E) return 0;
  return 1;
}

/* UTF-8 text, then bytes that are not. */
static const uint8_t VALUE[] = {'J', 'o', 's', 0xC3, 0xA9, '%', 0, 0xFF};
#define TEXT_SIZE (sizeof VALUE - 2)

static void check_round_trip(uint64_t handle, SzEncryptionTransformFuncPtr encrypt,
                             SzEncryptionTransformFuncPtr decrypt, uint32_t format, size_t value_size,
                             const char* name) {
  uint8_t sealed[BUFFER_SIZE], opened[BUFFER_SIZE];
  size_t sealed_size = 0, opened_size = 0, needed = 0;

  printf("-- %s\n", name);
  check(encrypt(handle, VALUE, value_size, sealed, 0, &needed, error, sizeof error, &error_size) ==
            SZ_ENCRYPTION___OUTPUT_BUFFER_SIZE_ERROR,
        "a small buffer reports the size needed");
  check(encrypt(handle, VALUE, value_size, sealed, sizeof sealed, &sealed_size, error, sizeof error,
                &error_size) == SZ_ENCRYPTION___SUCCESS,
        "encrypt");
  check(sealed_size == needed, "the size is the one reported");
  check(format == SZ_ENCRYPTION_OUTPUT___BINARY || is_printable_ascii(sealed, sealed_size),
        "the output is what outputFormat says");
  if (decrypt == NULL) return; /* allowed for deterministic values */
  check(decrypt(handle, sealed, sealed_size, opened, sizeof opened, &opened_size, error, sizeof error,
                &error_size) == SZ_ENCRYPTION___SUCCESS,
        "decrypt");
  check(opened_size == value_size && memcmp(opened, VALUE, value_size) == 0, "the value is unchanged");
}

int main(int argc, char** argv) {
  CParameterTuple settings[MAX_SETTINGS];
  CParameterList list = {settings, 0};
  SzEncryptionGetApiFuncPtr get_api = NULL;
  const SzEncryptionPluginApi* api;
  uint8_t signature[BUFFER_SIZE];
  size_t signature_size = 0;
  uint64_t handle = 0;
  uint32_t format = 0;
  size_t value_size = sizeof VALUE;
  void* library;
  int i;

  if (argc < 2 || argc - 2 > MAX_SETTINGS) {
    fprintf(stderr, "usage: test_plugin <library> [--text] [NAME=VALUE ...] (at most %d)\n", MAX_SETTINGS);
    return 2;
  }
  for (i = 2; i < argc; i++) {
    char* equals = strchr(argv[i], '=');
    if (strcmp(argv[i], "--text") == 0) {
      value_size = TEXT_SIZE;
      continue;
    }
    if (equals == NULL) {
      fprintf(stderr, "setting %d is not NAME=VALUE\n", i - 1);
      return 2;
    }
    *equals = '\0';
    settings[list.numParameters].paramName = argv[i];
    settings[list.numParameters++].paramValue = equals + 1;
  }

  library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (library == NULL) {
    fprintf(stderr, "%s\n", dlerror());
    return 1;
  }
  *(void**)&get_api = dlsym(library, "SzEncryption_GetApi");
  api = get_api == NULL ? NULL : get_api(SZ_ENCRYPTION_ABI_VERSION);
  if (api == NULL || api->abiVersion < SZ_ENCRYPTION_ABI_VERSION || api->structSize < sizeof *api) {
    fprintf(stderr, "the library does not have version %d of the plugin interface\n", SZ_ENCRYPTION_ABI_VERSION);
    return 1;
  }

  if (api->open(&list, &handle, error, sizeof error, &error_size) != SZ_ENCRYPTION___SUCCESS) {
    fprintf(stderr, "open failed: %s\n", error);
    return 1;
  }
  check(api->outputFormat(handle, &format, error, sizeof error, &error_size) == SZ_ENCRYPTION___SUCCESS,
        "outputFormat");
  check(api->signature(handle, signature, sizeof signature, &signature_size, error, sizeof error, &error_size) ==
            SZ_ENCRYPTION___SUCCESS,
        "signature");
  printf("signature %.*s, output %s\n", (int)signature_size, (const char*)signature,
         format == SZ_ENCRYPTION_OUTPUT___ASCII ? "ASCII" : "binary");
  check(api->validateSignature(handle, signature, signature_size, error, sizeof error, &error_size) ==
            SZ_ENCRYPTION___SUCCESS,
        "its own signature is accepted");
  check(api->validateSignature(handle, (const uint8_t*)"other", 5, error, sizeof error, &error_size) ==
            SZ_ENCRYPTION___FAILED_SIGNATURE_VALIDATION,
        "another signature is refused");
  check_round_trip(handle, api->encrypt, api->decrypt, format, value_size, "encrypt");
  check_round_trip(handle, api->encryptDeterministic, api->decryptDeterministic, format, value_size,
                   "encryptDeterministic");
  check(api->close(handle, error, sizeof error, &error_size) == SZ_ENCRYPTION___SUCCESS, "close");

  if (failures) fprintf(stderr, "%d check(s) failed\n", failures);
  return failures ? 1 : 0;
}
