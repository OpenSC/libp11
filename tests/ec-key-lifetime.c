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

/* Observe reference counts in this single-threaded test so a leaked
 * reference fails the test without relying on a memory checker. */
#include "libp11-int.h"
#include <stdio.h>
#include <stdlib.h>

#if !defined(OPENSSL_NO_EC) && !defined(LIBRESSL_VERSION_NUMBER)
#include <openssl/ec.h>

int main(int argc, char **argv)
{
	PKCS11_CTX *ctx = NULL;
	PKCS11_SLOT *slots = NULL, *slot;
	PKCS11_KEY *keys;
	PKCS11_OBJECT_private *object;
	EVP_PKEY *pkey = NULL;
	EC_KEY *ec = NULL, *copy = NULL;
	unsigned int nslots = 0, nkeys = 0;
	int slot_refs, key_refs, ret = EXIT_FAILURE;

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
	slot_refs = slot->_private->refcnt;
	if (PKCS11_enumerate_keys(slot->token, &keys, &nkeys) < 0 || nkeys != 1) {
		fprintf(stderr, "Expected one PKCS#11 private key\n");
		goto cleanup;
	}
	pkey = PKCS11_get_private_key(&keys[0]);
	if (!pkey || !(ec = EVP_PKEY_get1_EC_KEY(pkey))) {
		fprintf(stderr, "Failed to load the PKCS#11 EC key\n");
		goto cleanup;
	}

	/* The slot cache keeps the backing object alive across both checks. */
	object = keys[0]._private;
	key_refs = object->refcnt;
	copy = EC_KEY_dup(ec);
	if (!copy || object->refcnt != key_refs + 1) {
		fprintf(stderr, "EC key copy did not retain the PKCS#11 object\n");
		goto cleanup;
	}
	EC_KEY_free(copy);
	copy = NULL;
	if (object->refcnt != key_refs) {
		fprintf(stderr, "Freeing an EC key copy did not release its reference\n");
		goto cleanup;
	}

	/* Evict the cached key too. The slot itself remains valid after logout. */
	EC_KEY_free(ec);
	ec = NULL;
	EVP_PKEY_free(pkey);
	pkey = NULL;
	if (PKCS11_logout(slot) < 0) {
		fprintf(stderr, "Failed to log out of the test token\n");
		goto cleanup;
	}
	if (slot->_private->refcnt != slot_refs) {
		fprintf(stderr, "EC key still holds a slot reference after cache eviction\n");
		goto cleanup;
	}
	ret = EXIT_SUCCESS;

cleanup:
	if (ret != EXIT_SUCCESS)
		ERR_print_errors_fp(stderr);
	EC_KEY_free(copy);
	EC_KEY_free(ec);
	EVP_PKEY_free(pkey);
	if (slots)
		PKCS11_release_all_slots(ctx, slots, nslots);
	if (ctx) {
		PKCS11_CTX_unload(ctx);
		PKCS11_CTX_free(ctx);
	}
	return ret;
}

#else

int main(void)
{
	fprintf(stderr, "Skipped: test requires OpenSSL with EC support\n");
	return 77;
}

#endif

/* vim: set noexpandtab: */
