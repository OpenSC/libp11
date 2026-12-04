/*
 * Copyright © 2026 Ahmed Semih Ozmekik
 * All rights reserved.
 *
 * PKCS#11 provider test
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include "helpers_prov.h"

#if OPENSSL_VERSION_NUMBER >= 0x30600000L

#include <string.h>

/*
 * Compare EVP_PKEY_get_security_category() of a PKCS#11 private key with
 * the value the default provider reports for the matching public key.
 */
int main(int argc, char *argv[])
{
	EVP_PKEY *token_key = NULL;
	EVP_PKEY *default_key = NULL;
	const OSSL_PROVIDER *prov;
	int category, expected;
	int ret = EXIT_FAILURE;

	if (argc < 3) {
		fprintf(stderr, "Usage: %s [private key URL] [public key file]\n", argv[0]);
		return ret;
	}

	/* Load pkcs11prov and default providers */
	if (!providers_load()) {
		display_openssl_errors();
		return ret;
	}

	token_key = load_pkey(argv[1], "provider=pkcs11prov", NULL);
	if (!token_key) {
		fprintf(stderr, "Cannot load private key: %s\n", argv[1]);
		display_openssl_errors();
		goto cleanup;
	}
	prov = EVP_PKEY_get0_provider(token_key);
	if (!prov || strcmp(OSSL_PROVIDER_get0_name(prov), "pkcs11prov") != 0) {
		fprintf(stderr, "Private key is not a pkcs11prov key\n");
		goto cleanup;
	}

	default_key = load_pubkey(argv[2], "provider=default");
	if (!default_key) {
		fprintf(stderr, "Cannot load public key: %s\n", argv[2]);
		display_openssl_errors();
		goto cleanup;
	}

	category = EVP_PKEY_get_security_category(token_key);
	expected = EVP_PKEY_get_security_category(default_key);
	printf("%s security category: pkcs11prov %d, default %d\n",
		EVP_PKEY_get0_type_name(token_key), category, expected);
	if (category != expected) {
		fprintf(stderr, "Security category mismatch\n");
		goto cleanup;
	}
	ret = EXIT_SUCCESS;

cleanup:
	EVP_PKEY_free(default_key);
	EVP_PKEY_free(token_key);
	providers_cleanup();
	printf("\n");
	return ret;
}

#else /* OPENSSL_VERSION_NUMBER >= 0x30600000L */

#include <stdio.h>

int main() {
	fprintf(stderr, "Skipped: requires OpenSSL >= 3.6\n");
	return 77;
}

#endif /* OPENSSL_VERSION_NUMBER >= 0x30600000L */

/* vim: set noexpandtab: */
