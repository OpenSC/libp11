/*
 * Copyright (C) 2026 OpenSC Project
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/* Regression test: a key or certificate removed with
 * PKCS11_remove_key() / PKCS11_remove_certificate() must no longer
 * be returned by enumeration in the same context. */

#include <libp11.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* IDs imported by remove-object.softhsm */
static const unsigned char removed_id[] = { 0x01, 0x02, 0x03, 0x04 };
static const unsigned char remaining_id[] = { 0x01, 0x02, 0x03, 0x14 };

static int id_matches(const unsigned char *id, size_t id_len,
		const unsigned char *expected, size_t expected_len)
{
	return id_len == expected_len && !memcmp(id, expected, expected_len);
}

int main(int argc, char **argv)
{
	PKCS11_CTX *ctx = NULL;
	PKCS11_SLOT *slots = NULL, *slot;
	PKCS11_KEY *keys;
	PKCS11_CERT *certs;
	EVP_PKEY *pkey = NULL;
	unsigned int nslots = 0, nkeys = 0, ncerts = 0, i;
	int ret = EXIT_FAILURE;

	if (argc != 3) {
		fprintf(stderr, "usage: %s [module] [PIN]\n", argv[0]);
		return EXIT_FAILURE;
	}

	ctx = PKCS11_CTX_new();
	if (!ctx || PKCS11_CTX_load(ctx, argv[1]) < 0 ||
			PKCS11_enumerate_slots(ctx, &slots, &nslots) < 0) {
		fprintf(stderr, "Failed to initialize PKCS#11\n");
		goto cleanup;
	}
	slot = PKCS11_find_token(ctx, slots, nslots);
	if (!slot || PKCS11_login(slot, 0, argv[2]) < 0) {
		fprintf(stderr, "Failed to log in to the test token\n");
		goto cleanup;
	}
	if (PKCS11_enumerate_keys(slot->token, &keys, &nkeys) < 0 ||
			nkeys != 2) {
		fprintf(stderr, "Expected two PKCS#11 private keys, got %u\n",
			nkeys);
		goto cleanup;
	}
	if (PKCS11_enumerate_certs(slot->token, &certs, &ncerts) < 0 ||
			ncerts != 2) {
		fprintf(stderr, "Expected two certificates, got %u\n", ncerts);
		goto cleanup;
	}

	/* Load the key to be removed, so its EVP_PKEY is cached when
	 * the cache entry is evicted. Keep the EVP_PKEY alive across
	 * the removal; it must stay valid to free afterwards. */
	for (i = 0; i < nkeys; i++) {
		if (id_matches(keys[i].id, keys[i].id_len,
				removed_id, sizeof(removed_id)))
			break;
	}
	if (i == nkeys) {
		fprintf(stderr, "Key to remove was not enumerated\n");
		goto cleanup;
	}
	pkey = PKCS11_get_private_key(&keys[i]);
	if (!pkey) {
		fprintf(stderr, "Failed to load the key to remove\n");
		goto cleanup;
	}
	if (PKCS11_remove_key(&keys[i]) < 0) {
		fprintf(stderr, "PKCS11_remove_key failed\n");
		goto cleanup;
	}
	EVP_PKEY_free(pkey);
	pkey = NULL;

	/* The certs array is separate from the keys array, so the
	 * pointers from the first enumeration are still valid here. */
	for (i = 0; i < ncerts; i++) {
		if (id_matches(certs[i].id, certs[i].id_len,
				removed_id, sizeof(removed_id)))
			break;
	}
	if (i == ncerts) {
		fprintf(stderr, "Certificate to remove was not enumerated\n");
		goto cleanup;
	}
	if (PKCS11_remove_certificate(&certs[i]) < 0) {
		fprintf(stderr, "PKCS11_remove_certificate failed\n");
		goto cleanup;
	}

	if (PKCS11_enumerate_keys(slot->token, &keys, &nkeys) < 0 ||
			nkeys != 1 ||
			!id_matches(keys[0].id, keys[0].id_len,
				remaining_id, sizeof(remaining_id))) {
		fprintf(stderr, "Removed key is still enumerated "
			"(nkeys=%u)\n", nkeys);
		goto cleanup;
	}
	if (PKCS11_enumerate_certs(slot->token, &certs, &ncerts) < 0 ||
			ncerts != 1 ||
			!id_matches(certs[0].id, certs[0].id_len,
				remaining_id, sizeof(remaining_id))) {
		fprintf(stderr, "Removed certificate is still enumerated "
			"(ncerts=%u)\n", ncerts);
		goto cleanup;
	}

	/* The public key is a separate token object: it must stay
	 * enumerated until it is removed itself. */
	if (PKCS11_enumerate_public_keys(slot->token, &keys, &nkeys) < 0 ||
			nkeys != 2) {
		fprintf(stderr, "Expected two public keys, got %u\n", nkeys);
		goto cleanup;
	}
	for (i = 0; i < nkeys; i++) {
		if (id_matches(keys[i].id, keys[i].id_len,
				removed_id, sizeof(removed_id)))
			break;
	}
	if (i == nkeys || PKCS11_remove_key(&keys[i]) < 0) {
		fprintf(stderr, "Removing the public key failed\n");
		goto cleanup;
	}
	if (PKCS11_enumerate_public_keys(slot->token, &keys, &nkeys) < 0 ||
			nkeys != 1 ||
			!id_matches(keys[0].id, keys[0].id_len,
				remaining_id, sizeof(remaining_id))) {
		fprintf(stderr, "Removed public key is still enumerated "
			"(nkeys=%u)\n", nkeys);
		goto cleanup;
	}
	if (PKCS11_enumerate_keys(slot->token, &keys, &nkeys) < 0 ||
			nkeys != 1) {
		fprintf(stderr, "Remaining private key is not enumerated\n");
		goto cleanup;
	}

	/* The remaining key must still be usable. */
	pkey = PKCS11_get_private_key(&keys[0]);
	if (!pkey) {
		fprintf(stderr, "Remaining key failed to load\n");
		goto cleanup;
	}
	ret = EXIT_SUCCESS;

cleanup:
	if (ret != EXIT_SUCCESS)
		ERR_print_errors_fp(stderr);
	EVP_PKEY_free(pkey);
	if (slots)
		PKCS11_release_all_slots(ctx, slots, nslots);
	if (ctx) {
		PKCS11_CTX_unload(ctx);
		PKCS11_CTX_free(ctx);
	}
	return ret;
}

/* vim: set noexpandtab: */
