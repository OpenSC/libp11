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

/* Regression test for removed-object cache eviction:
 *
 * - a key or certificate removed with PKCS11_remove_key() /
 *   PKCS11_remove_certificate() must no longer be returned by
 *   enumeration in the same context;
 * - removing objects must not move the remaining cache entries:
 *   pointers returned by an earlier enumeration keep referring to
 *   the same object until the next enumeration;
 * - a failed C_DestroyObject() (here: read-only session) keeps
 *   the cache entry, as the object still exists on the token;
 * - the remaining private key must still be usable for signing.
 */

#include <libp11.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* IDs imported by remove-object.softhsm */
static const unsigned char removed_id1[] = { 0x01, 0x02, 0x03, 0x04 };
static const unsigned char removed_id2[] = { 0x01, 0x02, 0x03, 0x14 };
static const unsigned char remaining_id[] = { 0x01, 0x02, 0x03, 0x24 };

static int id_matches(const unsigned char *id, size_t id_len,
		const unsigned char *expected, size_t expected_len)
{
	return id_len == expected_len && !memcmp(id, expected, expected_len);
}

static PKCS11_KEY *find_key(PKCS11_KEY *keys, unsigned int nkeys,
		const unsigned char *id, size_t id_len)
{
	unsigned int i;

	for (i = 0; i < nkeys; i++) {
		if (id_matches(keys[i].id, keys[i].id_len, id, id_len))
			return &keys[i];
	}
	return NULL;
}

static PKCS11_CERT *find_cert(PKCS11_CERT *certs, unsigned int ncerts,
		const unsigned char *id, size_t id_len)
{
	unsigned int i;

	for (i = 0; i < ncerts; i++) {
		if (id_matches(certs[i].id, certs[i].id_len, id, id_len))
			return &certs[i];
	}
	return NULL;
}

/* Sign fixed data with the key; returns 0 on success. */
static int sign_with_key(PKCS11_KEY *key)
{
	static const unsigned char data[] = "remove-object test";
	EVP_PKEY *pkey = NULL;
	EVP_MD_CTX *mdctx = NULL;
	unsigned char sig[512];
	unsigned int siglen = sizeof(sig);
	int ret = -1;

	pkey = PKCS11_get_private_key(key);
	if (!pkey)
		goto cleanup;
	mdctx = EVP_MD_CTX_new();
	if (!mdctx)
		goto cleanup;
	if (EVP_SignInit(mdctx, EVP_sha256()) != 1 ||
			EVP_SignUpdate(mdctx, data, sizeof(data)) != 1 ||
			EVP_SignFinal(mdctx, sig, &siglen, pkey) != 1 ||
			siglen == 0)
		goto cleanup;
	ret = 0;

cleanup:
	EVP_MD_CTX_free(mdctx);
	EVP_PKEY_free(pkey);
	return ret;
}

int main(int argc, char **argv)
{
	PKCS11_CTX *ctx = NULL;
	PKCS11_SLOT *slots = NULL, *slot;
	PKCS11_KEY *keys, *key_ptrs[3], *survivor;
	PKCS11_CERT *certs, *cert_ptrs[3], *cert_survivor;
	EVP_PKEY *pkey = NULL;
	unsigned int nslots = 0, nkeys = 0, ncerts = 0;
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
	if (!slot) {
		fprintf(stderr, "Failed to find the test token\n");
		goto cleanup;
	}

	/* Start with a read-only session: C_DestroyObject() must
	 * fail there, and the failed removal must keep the cache
	 * entry.  Removal needs a read/write session opened before
	 * login, otherwise it fails with CKR_SESSION_READ_ONLY. */
	if (PKCS11_open_session(slot, 0) < 0 ||
			PKCS11_login(slot, 0, argv[2]) < 0) {
		fprintf(stderr, "Failed to log in to the test token\n");
		goto cleanup;
	}
	if (PKCS11_enumerate_keys(slot->token, &keys, &nkeys) < 0 ||
			nkeys != 3) {
		fprintf(stderr, "Expected three PKCS#11 private keys, "
			"got %u\n", nkeys);
		goto cleanup;
	}
	survivor = find_key(keys, nkeys, removed_id1, sizeof(removed_id1));
	if (!survivor) {
		fprintf(stderr, "Key to remove was not enumerated\n");
		goto cleanup;
	}
	if (PKCS11_remove_key(survivor) == 0) {
		fprintf(stderr, "Removing a key in a read-only session "
			"unexpectedly succeeded\n");
		goto cleanup;
	}
	ERR_clear_error();
	if (PKCS11_enumerate_keys(slot->token, &keys, &nkeys) < 0 ||
			nkeys != 3 ||
			!find_key(keys, nkeys, removed_id1,
				sizeof(removed_id1))) {
		fprintf(stderr, "Failed removal dropped the cache entry "
			"(nkeys=%u)\n", nkeys);
		goto cleanup;
	}

	/* Switch to a read/write session and log in again. */
	if (PKCS11_open_session(slot, 1) < 0 ||
			PKCS11_login(slot, 0, argv[2]) < 0) {
		fprintf(stderr, "Failed to open a read/write session\n");
		goto cleanup;
	}

	/* Take pointers to all three keys from one enumeration,
	 * remove two of them, and check that every pointer still
	 * refers to the same object afterwards. */
	if (PKCS11_enumerate_keys(slot->token, &keys, &nkeys) < 0 ||
			nkeys != 3) {
		fprintf(stderr, "Expected three PKCS#11 private keys, "
			"got %u\n", nkeys);
		goto cleanup;
	}
	key_ptrs[0] = find_key(keys, nkeys, removed_id1, sizeof(removed_id1));
	key_ptrs[1] = find_key(keys, nkeys, removed_id2, sizeof(removed_id2));
	key_ptrs[2] = find_key(keys, nkeys, remaining_id,
			sizeof(remaining_id));
	if (!key_ptrs[0] || !key_ptrs[1] || !key_ptrs[2]) {
		fprintf(stderr, "Not all private keys were enumerated\n");
		goto cleanup;
	}

	/* Load a key to be removed, so its EVP_PKEY is cached when
	 * the cache entry is evicted.  Keep the EVP_PKEY alive across
	 * the removal; it must stay valid to free afterwards. */
	pkey = PKCS11_get_private_key(key_ptrs[0]);
	if (!pkey) {
		fprintf(stderr, "Failed to load the key to remove\n");
		goto cleanup;
	}
	/* Remove in enumeration order, so a compacting cache would
	 * shift the remaining entries under the saved pointers. */
	{
		PKCS11_KEY *first = key_ptrs[0] < key_ptrs[1] ?
			key_ptrs[0] : key_ptrs[1];
		PKCS11_KEY *second = first == key_ptrs[0] ?
			key_ptrs[1] : key_ptrs[0];

		if (PKCS11_remove_key(first) < 0 ||
				PKCS11_remove_key(second) < 0) {
			fprintf(stderr, "PKCS11_remove_key failed\n");
			goto cleanup;
		}
	}
	EVP_PKEY_free(pkey);
	pkey = NULL;

	if (!id_matches(key_ptrs[0]->id, key_ptrs[0]->id_len,
				removed_id1, sizeof(removed_id1)) ||
			!id_matches(key_ptrs[1]->id, key_ptrs[1]->id_len,
				removed_id2, sizeof(removed_id2)) ||
			!id_matches(key_ptrs[2]->id, key_ptrs[2]->id_len,
				remaining_id, sizeof(remaining_id))) {
		fprintf(stderr, "Removal changed what an earlier "
			"enumeration pointer refers to\n");
		goto cleanup;
	}

	/* Removing an already removed key must fail, not destroy
	 * whatever object may have reused the handle. */
	if (PKCS11_remove_key(key_ptrs[0]) == 0) {
		fprintf(stderr, "Removing an already removed key "
			"unexpectedly succeeded\n");
		goto cleanup;
	}
	ERR_clear_error();

	if (PKCS11_enumerate_keys(slot->token, &keys, &nkeys) < 0 ||
			nkeys != 1 ||
			!id_matches(keys[0].id, keys[0].id_len,
				remaining_id, sizeof(remaining_id))) {
		fprintf(stderr, "Removed keys are still enumerated "
			"(nkeys=%u)\n", nkeys);
		goto cleanup;
	}

	/* The remaining private key must still sign. */
	if (sign_with_key(&keys[0]) < 0) {
		fprintf(stderr, "Remaining private key cannot sign\n");
		goto cleanup;
	}

	/* Same pointer-stability check for certificates. */
	if (PKCS11_enumerate_certs(slot->token, &certs, &ncerts) < 0 ||
			ncerts != 3) {
		fprintf(stderr, "Expected three certificates, got %u\n",
			ncerts);
		goto cleanup;
	}
	cert_ptrs[0] = find_cert(certs, ncerts, removed_id1,
			sizeof(removed_id1));
	cert_ptrs[1] = find_cert(certs, ncerts, removed_id2,
			sizeof(removed_id2));
	cert_ptrs[2] = find_cert(certs, ncerts, remaining_id,
			sizeof(remaining_id));
	if (!cert_ptrs[0] || !cert_ptrs[1] || !cert_ptrs[2]) {
		fprintf(stderr, "Not all certificates were enumerated\n");
		goto cleanup;
	}
	{
		PKCS11_CERT *first = cert_ptrs[0] < cert_ptrs[1] ?
			cert_ptrs[0] : cert_ptrs[1];
		PKCS11_CERT *second = first == cert_ptrs[0] ?
			cert_ptrs[1] : cert_ptrs[0];

		if (PKCS11_remove_certificate(first) < 0 ||
				PKCS11_remove_certificate(second) < 0) {
			fprintf(stderr, "PKCS11_remove_certificate failed\n");
			goto cleanup;
		}
	}
	cert_survivor = cert_ptrs[2];
	if (!id_matches(cert_ptrs[0]->id, cert_ptrs[0]->id_len,
				removed_id1, sizeof(removed_id1)) ||
			!id_matches(cert_ptrs[1]->id, cert_ptrs[1]->id_len,
				removed_id2, sizeof(removed_id2)) ||
			!id_matches(cert_survivor->id, cert_survivor->id_len,
				remaining_id, sizeof(remaining_id))) {
		fprintf(stderr, "Removal changed what an earlier "
			"certificate pointer refers to\n");
		goto cleanup;
	}
	if (PKCS11_enumerate_certs(slot->token, &certs, &ncerts) < 0 ||
			ncerts != 1 ||
			!id_matches(certs[0].id, certs[0].id_len,
				remaining_id, sizeof(remaining_id))) {
		fprintf(stderr, "Removed certificates are still "
			"enumerated (ncerts=%u)\n", ncerts);
		goto cleanup;
	}

	/* The public keys are separate token objects: they must stay
	 * enumerated until removed themselves. */
	if (PKCS11_enumerate_public_keys(slot->token, &keys, &nkeys) < 0 ||
			nkeys != 3) {
		fprintf(stderr, "Expected three public keys, got %u\n",
			nkeys);
		goto cleanup;
	}
	key_ptrs[0] = find_key(keys, nkeys, removed_id1, sizeof(removed_id1));
	key_ptrs[1] = find_key(keys, nkeys, removed_id2, sizeof(removed_id2));
	key_ptrs[2] = find_key(keys, nkeys, remaining_id,
			sizeof(remaining_id));
	if (!key_ptrs[0] || !key_ptrs[1] || !key_ptrs[2]) {
		fprintf(stderr, "Not all public keys were enumerated\n");
		goto cleanup;
	}
	{
		PKCS11_KEY *first = key_ptrs[0] < key_ptrs[1] ?
			key_ptrs[0] : key_ptrs[1];
		PKCS11_KEY *second = first == key_ptrs[0] ?
			key_ptrs[1] : key_ptrs[0];

		if (PKCS11_remove_key(first) < 0 ||
				PKCS11_remove_key(second) < 0) {
			fprintf(stderr, "Removing a public key failed\n");
			goto cleanup;
		}
	}
	if (!id_matches(key_ptrs[2]->id, key_ptrs[2]->id_len,
				remaining_id, sizeof(remaining_id))) {
		fprintf(stderr, "Removal changed what an earlier "
			"public key pointer refers to\n");
		goto cleanup;
	}
	if (PKCS11_enumerate_public_keys(slot->token, &keys, &nkeys) < 0 ||
			nkeys != 1 ||
			!id_matches(keys[0].id, keys[0].id_len,
				remaining_id, sizeof(remaining_id))) {
		fprintf(stderr, "Removed public keys are still enumerated "
			"(nkeys=%u)\n", nkeys);
		goto cleanup;
	}
	if (PKCS11_enumerate_keys(slot->token, &keys, &nkeys) < 0 ||
			nkeys != 1) {
		fprintf(stderr, "Remaining private key is not enumerated\n");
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
