/* Check the provider's RSA implicit rejection contract with a test key. */
#include "helpers_prov.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/rsa.h>

#ifndef OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION
#define OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION "implicit-rejection"
#endif

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #expr); \
		goto end; \
	} \
} while (0)

static int check_setting(EVP_PKEY_CTX *ctx, unsigned int expected)
{
	unsigned int value = 2;
	OSSL_PARAM params[] = {
		OSSL_PARAM_uint(OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION, &value),
		OSSL_PARAM_END
	};

	return EVP_PKEY_CTX_get_params(ctx, params) > 0 &&
		OSSL_PARAM_modified(params) && value == expected;
}

int main(int argc, char **argv)
{
	EVP_PKEY *key = NULL;
	EVP_PKEY_CTX *ctx = NULL, *copy = NULL;
	unsigned int requested;
	OSSL_PARAM params[] = {
		OSSL_PARAM_uint(OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION, &requested),
		OSSL_PARAM_END
	};
	unsigned char input[256] = {0}, output[256], reference[256];
	unsigned char encrypted[256];
	size_t outlen, len;
	FILE *file = NULL;
	int ret = EXIT_FAILURE;
	int native = argc == 3;

	CHECK(argc == 2 || argc == 3);
	CHECK(providers_load());
	key = load_pkey(argv[1], "provider=pkcs11prov", NULL);
	CHECK(key != NULL);
	ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, "provider=pkcs11prov");
	CHECK(ctx != NULL);
	requested = native;
	CHECK(EVP_PKEY_decrypt_init_ex(ctx, params) > 0);
	CHECK(check_setting(ctx, native));
	CHECK(OSSL_PARAM_locate_const(EVP_PKEY_CTX_settable_params(ctx),
		OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION) != NULL);
	CHECK(OSSL_PARAM_locate_const(EVP_PKEY_CTX_gettable_params(ctx),
		OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION) != NULL);

	/* An unsupported request must fail, not silently leave a false guarantee. */
	requested = !native;
	CHECK(EVP_PKEY_CTX_set_params(ctx, params) <= 0);
	ERR_clear_error();
	CHECK(check_setting(ctx, native));
	copy = EVP_PKEY_CTX_dup(ctx);
	CHECK(copy != NULL && check_setting(copy, native));
	CHECK(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) > 0);
	CHECK(check_setting(ctx, 0));
	CHECK(check_setting(copy, native));
	CHECK(EVP_PKEY_encrypt_init(ctx) > 0);
	CHECK(check_setting(ctx, 0));
	if (native) {
		/* Exercise the length-zero success path with a valid empty message. */
		len = sizeof(encrypted);
		CHECK(EVP_PKEY_encrypt(ctx, encrypted, &len, input, 0) > 0);
		outlen = sizeof(output);
		CHECK(EVP_PKEY_decrypt(copy, output, &outlen, encrypted, len) > 0);
		CHECK(outlen == 0);
	}
	CHECK(EVP_PKEY_decrypt_init(ctx) > 0);
	CHECK(check_setting(ctx, native));

	if (native) {
		/* The fixture token's native result must reach EVP unchanged. */
		file = fopen(argv[2], "rb");
		CHECK(file != NULL);
		len = fread(reference, 1, sizeof(reference), file);
		CHECK(feof(file) && !ferror(file) && len > 0);
		CHECK(EVP_PKEY_get_size(key) == (int)sizeof(input));
		outlen = sizeof(output);
		ERR_clear_error();
		CHECK(EVP_PKEY_decrypt(copy, output, &outlen, input, sizeof(input)) > 0);
		CHECK(ERR_peek_error() == 0);
		CHECK(outlen == len && memcmp(output, reference, len) == 0);
	}

	requested = !native;
	CHECK(EVP_PKEY_decrypt_init_ex(ctx, params) <= 0);
	ERR_clear_error();
	ret = EXIT_SUCCESS;
end:
	if (ret != EXIT_SUCCESS)
		display_openssl_errors();
	if (file)
		fclose(file);
	EVP_PKEY_CTX_free(copy);
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(key);
	providers_cleanup();
	return ret;
}
#else
int main(void)
{
	return 77;
}
#endif
