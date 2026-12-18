/* libp11, a simple layer on top of PKCS#11 API
 * Copyright (C) 2005 Olaf Kirch <okir@lst.de>
 * Copyright (C) 2016-2026 Michał Trojnara <Michal.Trojnara@stunnel.org>
 * Copyright © 2026 Mobi - Com Polska Sp. z o.o.
 *
 *  This library is free software; you can redistribute it and/or
 *  modify it under the terms of the GNU Lesser General Public
 *  License as published by the Free Software Foundation; either
 *  version 2.1 of the License, or (at your option) any later version.
 *
 *  This library is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 *  Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU Lesser General Public
 *  License along with this library; if not, write to the Free Software
 *  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA 02111-1307  USA
 */

#include "libp11-int.h"
#include <string.h>
#include <openssl/ui.h>
#include <openssl/bn.h>

/* The maximum length of PIN */
#define MAX_PIN_LENGTH   256

/* EVP_PKEY ex_data used by provider/native key handling. */
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
static int evp_pkey_ex_index = 0;
#endif /* OPENSSL_VERSION_NUMBER >= 0x30000000L */


/******************************************************************************/
/* PKCS#11 key object handling and algorithm-specific key parameters          */
/******************************************************************************/

#if !defined(OPENSSL_NO_ECX) && OPENSSL_VERSION_NUMBER >= 0x30000000L
/* DER OIDs */
static const unsigned char OID_ED25519[] = { 0x06, 0x03, 0x2B, 0x65, 0x70 };
static const unsigned char OID_ED448[]   = { 0x06, 0x03, 0x2B, 0x65, 0x71 };
static const unsigned char OID_X25519[]  = { 0x06, 0x03, 0x2b, 0x65, 0x6e };
static const unsigned char OID_X448[]    = { 0x06, 0x03, 0x2b, 0x65, 0x6f };

/* PrintableString forms used by some tokens (e.g. SoftHSM) */
static const unsigned char STR_ED25519[] = {
	0x13, 0x0C, /* tag + length */
	'e','d','w','a','r','d','s','2','5','5','1','9'
};
static const unsigned char STR_ED448[] = {
	0x13, 0x0A, /* tag + length */
	'e','d','w','a','r','d','s','4','4','8'
};

static const unsigned char STR_X25519[] = {
	0x13, 0x0B, /* tag + length */
	'c','u','r','v','e','2','5','5','1','9'
};

static const unsigned char STR_X448[] = {
	0x13, 0x09, /* tag + length */
	'c','u','r','v','e','4','4','8'
};

#endif /* !defined(OPENSSL_NO_ECX) && OPENSSL_VERSION_NUMBER >= 0x30000000L */

static int pkcs11_find_keys(PKCS11_SLOT_private *, CK_SESSION_HANDLE, unsigned int,
	PKCS11_TEMPLATE *);
static int pkcs11_init_generated_key(PKCS11_SLOT_private *slot,
	CK_SESSION_HANDLE session, CK_OBJECT_HANDLE pub_object,
	CK_OBJECT_HANDLE priv_object, PKCS11_KEY **ret);
static int pkcs11_init_key(PKCS11_SLOT_private *, CK_SESSION_HANDLE session,
	CK_OBJECT_HANDLE o, CK_OBJECT_CLASS type, PKCS11_KEY **);
static int pkcs11_next_key(PKCS11_CTX_private *ctx, PKCS11_SLOT_private *,
	CK_SESSION_HANDLE session, CK_OBJECT_CLASS type);
static int pkcs11_store_key(PKCS11_SLOT_private *, EVP_PKEY *, CK_OBJECT_CLASS,
	char *, unsigned char *, size_t, PKCS11_KEY **);
static void pkcs11_common_pubkey_attr(PKCS11_TEMPLATE *, const char *,
	const unsigned char *, size_t);
static void pkcs11_compact_keys(PKCS11_SLOT_private *, unsigned int);
static void pkcs11_common_privkey_attr(PKCS11_TEMPLATE *, const char *,
	const unsigned char *, size_t, const PKCS11_params *);

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
#if !defined(OPENSSL_NO_ML_DSA) || !defined(OPENSSL_NO_ML_KEM) || \
	!defined(OPENSSL_NO_SLH_DSA)
static void pkcs11_reset_nowrap_key_attrs(PKCS11_TEMPLATE *, PKCS11_TEMPLATE *,
	const char *, const unsigned char *, size_t, const PKCS11_params *);
#endif /* OPENSSL_NO_ML_DSA || OPENSSL_NO_ML_KEM || OPENSSL_NO_SLH_DSA */

#ifndef OPENSSL_NO_ML_DSA
static PKCS11_OBJECT_ops *pkcs11_mldsa_ops_from_param(CK_ULONG param_set);
#endif /* OPENSSL_NO_ML_DSA */

#ifndef OPENSSL_NO_ML_KEM
static PKCS11_OBJECT_ops *pkcs11_mlkem_ops_from_param(CK_ULONG param_set);
#endif /* OPENSSL_NO_ML_KEM */
#ifndef OPENSSL_NO_SLH_DSA
static PKCS11_OBJECT_ops *pkcs11_slhdsa_ops_from_param(CK_ULONG param_set);
#endif /* OPENSSL_NO_SLH_DSA */
#endif /* OPENSSL_VERSION_NUMBER >= 0x30500000L */

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
static EVP_PKEY *pkcs11_dup_raw_public_key(EVP_PKEY *pkey);
static PKCS11_OBJECT_ops *pkcs11_falcon_ops_from_param(CK_ULONG param_set);
#endif /* OPENSSL_VERSION_NUMBER >= 0x30000000L */

#if OPENSSL_VERSION_NUMBER < 0x30000000L
static int EVP_PKEY_is_a(const EVP_PKEY *pkey, const char *name);
#endif /* OPENSSL_VERSION_NUMBER < 0x30000000L */

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
static void pkcs11_set_ex_data_evp_pkey(EVP_PKEY *pkey,
	PKCS11_OBJECT_private *obj);
static PKCS11_OBJECT_private *pkcs11_get_ex_data_evp_pkey(const EVP_PKEY *pkey);
static void alloc_evp_pkey_ex_index(void);
#endif /* OPENSSL_VERSION_NUMBER >= 0x30000000L */

/* Acquire an object handle only if the template matches exactly one object. */
static CK_OBJECT_HANDLE pkcs11_handle_from_template(PKCS11_SLOT_private *slot,
	CK_SESSION_HANDLE session, PKCS11_TEMPLATE *tmpl)
{
	PKCS11_CTX_private *ctx = slot->ctx;
	CK_OBJECT_HANDLE object = CK_INVALID_HANDLE, extra;
	CK_ULONG count = 0;
	CK_RV rv;

	rv = CRYPTOKI_call(ctx,
		C_FindObjectsInit(session, tmpl->attrs, tmpl->nattr));
	if (rv == CKR_OK) {
		rv = CRYPTOKI_call(ctx,
			C_FindObjects(session, &object, 1, &count));
		if (rv == CKR_OK && count == 1) {
			/* A single returned object does not imply a unique match. */
			rv = CRYPTOKI_call(ctx,
				C_FindObjects(session, &extra, 1, &count));
			if (rv == CKR_OK && count != 0) {
				pkcs11_log(ctx, LOG_ERR, "Ambiguous PKCS#11 object lookup\n");
				object = CK_INVALID_HANDLE;
			}
		} else {
			object = CK_INVALID_HANDLE;
		}
		CRYPTOKI_call(ctx, C_FindObjectsFinal(session));
	}
	if (rv == CKR_OK)
		return object;

	return CK_INVALID_HANDLE;
}

/* Get object from a handle */
PKCS11_OBJECT_private *pkcs11_object_from_handle(PKCS11_SLOT_private *slot,
		CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object)
{
	PKCS11_CTX_private *ctx = slot->ctx;
	PKCS11_OBJECT_private *obj;
	PKCS11_OBJECT_ops *ops = NULL;
	CK_OBJECT_CLASS object_class = -1;
	CK_KEY_TYPE key_type = -1;
	CK_CERTIFICATE_TYPE cert_type = -1;
	size_t size;
	unsigned char *data;

	if (pkcs11_getattr_val(ctx, session, object, CKA_CLASS,
			(CK_BYTE *) &object_class, sizeof(object_class))) {
		pkcs11_log(ctx, LOG_DEBUG, "Missing CKA_CLASS attribute\n");
		return NULL;
	}

	switch (object_class) {
	case CKO_PUBLIC_KEY:
	case CKO_PRIVATE_KEY:
		if (pkcs11_getattr_val(ctx, session, object, CKA_KEY_TYPE,
				(CK_BYTE *)&key_type, sizeof(key_type))) {
			pkcs11_log(ctx, LOG_DEBUG, "Missing CKA_KEY_TYPE attribute\n");
			return NULL;
		}
		switch (key_type) {
		case CKK_RSA:
			ops = &pkcs11_rsa_ops;
			break;
#ifndef OPENSSL_NO_EC
		case CKK_EC:
			ops = &pkcs11_ec_ops;
			break;
#endif /* OPENSSL_NO_EC */
#if !defined(OPENSSL_NO_ECX) && OPENSSL_VERSION_NUMBER >= 0x30000000L
		case CKK_EC_EDWARDS:
			/* Read the CKA_EC_PARAMS to distinguish Ed25519 vs Ed448 */
			if (pkcs11_getattr_alloc(ctx, session, object,
				CKA_EC_PARAMS, &data, &size)) {
				pkcs11_log(ctx, LOG_DEBUG, "Missing CKA_EC_PARAMS attribute\n");
				return NULL;
			}
			if ((size == sizeof(OID_ED25519) &&
				!memcmp(data, OID_ED25519, sizeof(OID_ED25519))) ||
				(size == sizeof(STR_ED25519) &&
				!memcmp(data, STR_ED25519, sizeof(STR_ED25519)))) {
				ops = &pkcs11_ed25519_ops;
			} else if ((size == sizeof(OID_ED448) &&
				!memcmp(data, OID_ED448, sizeof(OID_ED448))) ||
				(size == sizeof(STR_ED448) &&
				!memcmp(data, STR_ED448, sizeof(STR_ED448)))) {
				ops = &pkcs11_ed448_ops;
			} else {
				pkcs11_log(ctx, LOG_DEBUG, "Unsupported EdDSA OID\n");
				OPENSSL_free(data);
				return NULL;
			}
			OPENSSL_free(data);
			break;
		case CKK_EC_MONTGOMERY:
			/* Read the CKA_EC_PARAMS to distinguish X25519 vs X448 */
			if (pkcs11_getattr_alloc(ctx, session, object,
				CKA_EC_PARAMS, &data, &size)) {
				pkcs11_log(ctx, LOG_DEBUG, "Missing CKA_EC_PARAMS attribute\n");
				return NULL;
			}
			if ((size == sizeof(OID_X25519) &&
				!memcmp(data, OID_X25519, sizeof(OID_X25519))) ||
				(size == sizeof(STR_X25519) &&
				!memcmp(data, STR_X25519, sizeof(STR_X25519)))) {
				ops = &pkcs11_x25519_ops;
			} else if ((size == sizeof(OID_X448) &&
				!memcmp(data, OID_X448, sizeof(OID_X448))) ||
				(size == sizeof(STR_X448) &&
				!memcmp(data, STR_X448, sizeof(STR_X448)))) {
				ops = &pkcs11_x448_ops;
			} else {
				pkcs11_log(ctx, LOG_DEBUG, "Unsupported XDH OID\n");
				OPENSSL_free(data);
				return NULL;
			}
			OPENSSL_free(data);
			break;
#endif /* !defined(OPENSSL_NO_ECX) && OPENSSL_VERSION_NUMBER >= 0x30000000L */

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
#ifndef OPENSSL_NO_ML_DSA
		case CKK_ML_DSA: {
			CK_ULONG param_set;

			/* Read ML-DSA parameters to distinguish
			 * ML-DSA-44 vs ML-DSA-65 vs ML-DSA-87 */
			if (pkcs11_getattr_alloc(ctx, session, object,
				CKA_PARAMETER_SET, &data, &size)) {
				pkcs11_log(ctx, LOG_DEBUG, "Missing CKA_PARAMETER_SET attribute\n");
				return NULL;
			}
			if (size != sizeof(CK_ULONG)) {
				pkcs11_log(ctx, LOG_DEBUG, "Invalid CKA_PARAMETER_SET size for ML-DSA\n");
				OPENSSL_free(data);
				return NULL;
			}
			memcpy(&param_set, data, sizeof(param_set));
			OPENSSL_free(data);

			ops = pkcs11_mldsa_ops_from_param(param_set);
			if (ops == NULL) {
				pkcs11_log(ctx, LOG_DEBUG, "Unsupported ML-DSA parameter set\n");
				return NULL;
			}
			break;
		}
#endif /* OPENSSL_NO_ML_DSA */

#ifndef OPENSSL_NO_ML_KEM
		case CKK_ML_KEM: {
			CK_ULONG param_set;

			if (pkcs11_getattr_alloc(ctx, session, object,
				CKA_PARAMETER_SET, &data, &size)) {
				pkcs11_log(ctx, LOG_DEBUG,
					"Missing CKA_PARAMETER_SET attribute\n");
				return NULL;
			}
			if (size != sizeof(CK_ULONG)) {
				pkcs11_log(ctx, LOG_DEBUG, "Invalid CKA_PARAMETER_SET size for ML-KEM\n");
				OPENSSL_free(data);
				return NULL;
			}
			memcpy(&param_set, data, sizeof(param_set));
			OPENSSL_free(data);

			ops = pkcs11_mlkem_ops_from_param(param_set);
			if (ops == NULL) {
				pkcs11_log(ctx, LOG_DEBUG, "Unsupported ML-KEM parameter set\n");
				return NULL;
			}
			break;
		}
#endif /* OPENSSL_NO_ML_KEM */

#ifndef OPENSSL_NO_SLH_DSA
		case CKK_SLH_DSA: {
			CK_ULONG param_set;

			/* Read SLH-DSA parameters to distinguish
			 * SHA2/SHAKE and 128/192/256 variants */
			if (pkcs11_getattr_alloc(ctx, session, object,
				CKA_PARAMETER_SET, &data, &size)) {
				pkcs11_log(ctx, LOG_DEBUG, "Missing CKA_PARAMETER_SET attribute\n");
				return NULL;
			}
			if (size != sizeof(CK_ULONG)) {
				pkcs11_log(ctx, LOG_DEBUG, "Invalid CKA_PARAMETER_SET size for SLH-DSA\n");
				OPENSSL_free(data);
				return NULL;
			}
			memcpy(&param_set, data, sizeof(param_set));
			OPENSSL_free(data);

			ops = pkcs11_slhdsa_ops_from_param(param_set);
			if (ops == NULL) {
				pkcs11_log(ctx, LOG_DEBUG, "Unsupported SLH-DSA parameter set\n");
				return NULL;
			}
			break;
		}
#endif /* OPENSSL_NO_SLH_DSA */
#endif /* OPENSSL_VERSION_NUMBER >= 0x30500000L */

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
		case CKK_FALCON: {
			CK_ULONG param_set;

			/* Read PQC FALCON parameters to distinguish
			 * Falcon-512 vs Falcon-1024 */
			if (pkcs11_getattr_alloc(ctx, session, object,
				CKA_PARAMETER_SET, &data, &size)) {
				pkcs11_log(ctx, LOG_DEBUG, "Missing CKA_PARAMETER_SET attribute\n");
				return NULL;
			}
			if (size != sizeof(CK_ULONG)) {
				pkcs11_log(ctx, LOG_DEBUG, "Invalid CKA_PARAMETER_SET size for PQC FALCON\n");
				OPENSSL_free(data);
				return NULL;
			}
			memcpy(&param_set, data, sizeof(param_set));
			OPENSSL_free(data);

			ops = pkcs11_falcon_ops_from_param(param_set);
			if (ops == NULL) {
				pkcs11_log(ctx, LOG_DEBUG, "Unsupported PQC FALCON parameter set\n");
				return NULL;
			}
			break;
		}
#endif /* OPENSSL_VERSION_NUMBER >= 0x30000000L */

		default:
			/* Ignore any keys we don't understand */
			pkcs11_log(ctx, LOG_DEBUG,
				"Unsupported CKA_KEY_TYPE attribute value: %lu\n",
				(unsigned long)key_type);
			return NULL;
		}
		break;
	case CKO_CERTIFICATE:
		if (pkcs11_getattr_val(ctx, session, object, CKA_CERTIFICATE_TYPE,
				(CK_BYTE *)&cert_type, sizeof(cert_type))) {
			pkcs11_log(ctx, LOG_DEBUG, "Missing CKA_CERTIFICATE_TYPE attribute\n");
			return NULL;
		}
		/* Ignore unknown certificate types */
		if (cert_type != CKC_X_509) {
			pkcs11_log(ctx, LOG_DEBUG,
				"Unsupported CKA_CERTIFICATE_TYPE attribute value: %lu\n",
				(unsigned long)cert_type);
			return NULL;
		}
		break;
	default:
		return NULL;
	}

	obj = OPENSSL_malloc(sizeof(*obj));
	if (!obj)
		return NULL;

	memset(obj, 0, sizeof(*obj));
	obj->refcnt = 1;
	pthread_mutex_init(&obj->lock, 0);
	obj->object_class = object_class;
	obj->object = object;
	obj->slot = pkcs11_slot_ref(slot);
	obj->id_len = sizeof(obj->id);
	if (pkcs11_getattr_var(ctx, session, object, CKA_ID, obj->id, &obj->id_len)) {
		pkcs11_log(ctx, LOG_DEBUG, "Missing CKA_ID attribute\n");
		obj->id_len = 0;
	}
	if (pkcs11_getattr_alloc(ctx, session, object, CKA_LABEL, (CK_BYTE **)&obj->label, NULL))
		pkcs11_log(ctx, LOG_DEBUG, "Missing CKA_LABEL attribute\n");
	obj->ops = ops;
	obj->forkid = get_forkid();
	switch (object_class) {
	case CKO_PRIVATE_KEY:
		if (pkcs11_getattr_val(ctx, session, object, CKA_ALWAYS_AUTHENTICATE,
				&obj->always_authenticate, sizeof(CK_BBOOL))) {
			pkcs11_log(ctx, LOG_DEBUG, "Missing CKA_ALWAYS_AUTHENTICATE attribute\n");
		}
		break;
	case CKO_CERTIFICATE:
		if (pkcs11_getattr_alloc(ctx, session, object, CKA_VALUE, &data, &size)) {
			pkcs11_log(ctx, LOG_DEBUG, "Missing CKA_VALUE attribute\n");
		} else {
			const unsigned char *p = data;

			obj->x509 = d2i_X509(NULL, &p, (long)size);
			OPENSSL_free(data);
		}
		break;
	}
	return obj;
}

/* Get object based on template */
PKCS11_OBJECT_private *pkcs11_object_from_template(PKCS11_SLOT_private *slot,
	CK_SESSION_HANDLE session, PKCS11_TEMPLATE *tmpl)
{
	PKCS11_OBJECT_private *obj = NULL;
	CK_OBJECT_HANDLE object_handle;
	int release = 0;

	if (session == CK_INVALID_HANDLE) {
		if (pkcs11_session_pool_acquire(slot, 0, &session))
			return NULL;
		release = 1;
	}

	object_handle = pkcs11_handle_from_template(slot, session, tmpl);
	if (object_handle)
		obj = pkcs11_object_from_handle(slot, session, object_handle);

	if (release)
		pkcs11_session_pool_release(slot, session);

	return obj;
}

PKCS11_OBJECT_private *pkcs11_object_from_object(PKCS11_OBJECT_private *obj,
	CK_SESSION_HANDLE session, CK_OBJECT_CLASS object_class)
{
	PKCS11_TEMPLATE tmpl = {0};
	PKCS11_OBJECT_private *ret = NULL;
	int release = 0;

	if (obj->object_class == CKO_PRIVATE_KEY &&
			object_class == CKO_PUBLIC_KEY &&
			obj->public_object != CK_INVALID_HANDLE) {
		if (session == CK_INVALID_HANDLE) {
			if (!pkcs11_session_pool_acquire(obj->slot, 0, &session))
				release = 1;
		}

		if (session != CK_INVALID_HANDLE)
			ret = pkcs11_object_from_handle(obj->slot, session,
				obj->public_object);

		if (release)
			pkcs11_session_pool_release(obj->slot, session);

		if (ret != NULL)
			return ret;
	}

	pkcs11_addattr_var(&tmpl, CKA_CLASS, object_class);
	pkcs11_addattr(&tmpl, CKA_ID, obj->id, obj->id_len);
	ret = pkcs11_object_from_template(obj->slot, session, &tmpl);
	pkcs11_zap_attrs(&tmpl);
	return ret;
}

void pkcs11_object_free(PKCS11_OBJECT_private *obj)
{
	if (!obj)
		return;

	if (pkcs11_atomic_add(&obj->refcnt, -1, &obj->lock) != 0)
		return;
	pkcs11_slot_unref(obj->slot);
	X509_free(obj->x509);
	OPENSSL_free(obj->label);
	pthread_mutex_destroy(&obj->lock);
	OPENSSL_free(obj);
}

/* Set UI method to allow retrieving CKU_CONTEXT_SPECIFIC PINs interactively */
int pkcs11_set_ui_method(PKCS11_CTX_private *ctx,
		UI_METHOD *ui_method, void *ui_user_data)
{
	if (!ctx)
		return -1;
	ctx->ui_method = ui_method;
	ctx->ui_user_data = ui_user_data;
	return 0;
}

/*
 * Find private key matching a certificate
 */
PKCS11_KEY *pkcs11_find_key(PKCS11_OBJECT_private *cert)
{
	PKCS11_KEY *keys, key_template = {0};
	unsigned int n, count;
	key_template.isPrivate = 1;

	key_template.id = cert->id;
	key_template.id_len = cert->id_len;

	if (pkcs11_enumerate_keys(cert->slot, CKO_PRIVATE_KEY, &key_template, &keys, &count))
		return NULL;
	for (n = 0; n < count; n++) {
		PKCS11_OBJECT_private *kpriv = keys[n]._private;
		if (kpriv && cert->id_len == kpriv->id_len
				&& !memcmp(cert->id, kpriv->id, cert->id_len))
			return &keys[n];
	}
	return NULL;
}

/*
 * Reopens the object by refresing the object handle
 */
int pkcs11_reload_object(PKCS11_OBJECT_private *obj)
{
	PKCS11_SLOT_private *slot = obj->slot;
	CK_SESSION_HANDLE session;
	PKCS11_TEMPLATE tmpl = {0};

	if (pkcs11_session_pool_acquire(slot, 0, &session))
		return -1;

	pkcs11_addattr_var(&tmpl, CKA_CLASS, obj->object_class);
	if (obj->id_len)
		pkcs11_addattr(&tmpl, CKA_ID, obj->id, obj->id_len);
	if (obj->label)
		pkcs11_addattr_s(&tmpl, CKA_LABEL, obj->label);

	obj->object = pkcs11_handle_from_template(slot, session, &tmpl);
	obj->public_object = CK_INVALID_HANDLE;

	pkcs11_zap_attrs(&tmpl);
	pkcs11_session_pool_release(slot, session);

	if (obj->object == CK_INVALID_HANDLE)
		CRYPTOKI_checkerr(CKR_F_PKCS11_RELOAD_KEY, CKR_OBJECT_HANDLE_INVALID);

	return 0;
}


/******************************************************************************/
/* PKCS#11 key generation                                                     */
/******************************************************************************/

/**
 * Generate RSA key pair directly on token
 */
int pkcs11_rsa_keygen(PKCS11_SLOT_private *slot, unsigned int bits,
		const char *label, const unsigned char *id, size_t id_len,
		const PKCS11_params *params, PKCS11_KEY **ret_key)
{
	PKCS11_CTX_private *ctx = slot->ctx;
	CK_SESSION_HANDLE session;
	PKCS11_TEMPLATE pubtmpl = {0}, privtmpl = {0};
	CK_MECHANISM mechanism = {
		CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0
	};
	CK_ULONG num_bits = bits;
	CK_BYTE public_exponent[] = { 0x01, 0x00, 0x01 }; /* 65537 (0x10001) */
	CK_OBJECT_HANDLE pub_key_obj, priv_key_obj;
	CK_RV rv;
	int ret = 0;

	if (pkcs11_session_pool_acquire_keygen(slot, &session))
		return -1;

	/* The following attributes are necessary for RSA encryption and DSA */
	/* pubkey attributes */
	pkcs11_common_pubkey_attr(&pubtmpl, label, id, id_len);
	pkcs11_addattr_bool(&pubtmpl, CKA_VERIFY, TRUE);
	pkcs11_addattr_bool(&pubtmpl, CKA_ENCRYPT, TRUE);
	pkcs11_addattr_var(&pubtmpl, CKA_MODULUS_BITS, num_bits);
	pkcs11_addattr(&pubtmpl, CKA_PUBLIC_EXPONENT,
		public_exponent, sizeof public_exponent);

	/* privkey attributes */
	pkcs11_common_privkey_attr(&privtmpl, label, id, id_len, params);
	pkcs11_addattr_bool(&privtmpl, CKA_SIGN, TRUE);
	pkcs11_addattr_bool(&privtmpl, CKA_DECRYPT, TRUE);

	/* call the pkcs11 module to create the key pair */
	rv = CRYPTOKI_call(ctx, C_GenerateKeyPair(
		session, &mechanism,
		pubtmpl.attrs, pubtmpl.nattr,
		privtmpl.attrs, privtmpl.nattr,
		&pub_key_obj, &priv_key_obj));

	if (rv == CKR_OK && ret_key != NULL &&
		pkcs11_init_generated_key(slot, session,
			pub_key_obj, priv_key_obj, ret_key))
		ret = -1;

	pkcs11_session_pool_release(slot, session);

	/* zap all memory allocated when building the template */
	pkcs11_zap_attrs(&privtmpl);
	pkcs11_zap_attrs(&pubtmpl);

	CRYPTOKI_checkerr(CKR_F_PKCS11_GENERATE_KEY, rv);

	return ret;
}

#ifndef OPENSSL_NO_EC

/**
 * Generate EC key pair directly on token
 */
int pkcs11_ec_keygen(PKCS11_SLOT_private *slot, const char *curve,
		const char *label, const unsigned char *id, size_t id_len,
		const PKCS11_params *params, PKCS11_KEY **ret_key)
{
	PKCS11_CTX_private *ctx = slot->ctx;
	CK_SESSION_HANDLE session;
	PKCS11_TEMPLATE pubtmpl = {0}, privtmpl = {0};
	CK_MECHANISM mechanism = {
		CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0
	};
	CK_OBJECT_HANDLE pub_key_obj, priv_key_obj;
	CK_RV rv;
	int ret = 0;
	unsigned char *ec_params = NULL;
	int ec_params_len = 0;
	unsigned char *tmp = NULL;
	ASN1_OBJECT *curve_obj = NULL;
	int curve_nid = NID_undef;

	if (ret_key != NULL)
		*ret_key = NULL;

	if (pkcs11_session_pool_acquire_keygen(slot, &session))
		return -1;

	curve_nid = EC_curve_nist2nid(curve);
	if (curve_nid == NID_undef)
		curve_nid = OBJ_sn2nid(curve);
	if (curve_nid == NID_undef)
		curve_nid = OBJ_ln2nid(curve);
	if (curve_nid == NID_undef)
		goto error;

	curve_obj = OBJ_nid2obj(curve_nid);
	if (!curve_obj)
		goto error;

	/* convert to DER format and take just the length */
	ec_params_len = i2d_ASN1_OBJECT(curve_obj, NULL);
	if (ec_params_len < 0)
		goto error;

	ec_params = OPENSSL_malloc(ec_params_len);
	if (!ec_params)
		goto error;
	/**
	 * ec_params points to beginning of DER encoded object. Since we need this
	 * location later and OpenSSL changes it in i2d_ASN1_OBJECT to point to 1 byte
	 * after DER encoded object, we assign the pointer to temporary throw-away
	 * pointer tmp
	 */
	tmp = ec_params;
	if (i2d_ASN1_OBJECT(curve_obj, &tmp) < 0)
		goto error;

	/* The following attributes are necessary for ECDSA and ECDH mechanisms */
	/* pubkey attributes */
	pkcs11_common_pubkey_attr(&pubtmpl, label, id, id_len);
	pkcs11_addattr(&pubtmpl, CKA_EC_PARAMS, ec_params, ec_params_len);
	pkcs11_addattr_bool(&pubtmpl, CKA_VERIFY, TRUE);
	pkcs11_addattr_bool(&pubtmpl, CKA_DERIVE, TRUE);

	/* privkey attributes */
	pkcs11_common_privkey_attr(&privtmpl, label, id, id_len, params);
	pkcs11_addattr_bool(&privtmpl, CKA_SIGN, TRUE);
	pkcs11_addattr_bool(&privtmpl, CKA_DERIVE, TRUE);

	/* call the pkcs11 module to create the key pair */
	rv = CRYPTOKI_call(ctx, C_GenerateKeyPair(
		session, &mechanism,
		pubtmpl.attrs, pubtmpl.nattr,
		privtmpl.attrs, privtmpl.nattr,
		&pub_key_obj, &priv_key_obj));

	if (rv == CKR_OK && ret_key != NULL &&
		pkcs11_init_generated_key(slot, session,
			pub_key_obj, priv_key_obj, ret_key))
		ret = -1;

	pkcs11_session_pool_release(slot, session);

	/* zap all memory allocated when building the template */
	pkcs11_zap_attrs(&privtmpl);
	pkcs11_zap_attrs(&pubtmpl);
	memset(ec_params, 0, ec_params_len);
	OPENSSL_free(ec_params);

	CRYPTOKI_checkerr(CKR_F_PKCS11_GENERATE_KEY, rv);
	return ret;

error:
	pkcs11_session_pool_release(slot, session);
	OPENSSL_free(ec_params);
	return -1;
}
#endif /* OPENSSL_NO_EC */

#if !defined(OPENSSL_NO_ECX) && OPENSSL_VERSION_NUMBER >= 0x30000000L
/**
 * Generate EdDSA (Ed25519 / Ed448) key pair directly on token
 */
int pkcs11_eddsa_keygen(PKCS11_SLOT_private *slot,
	int nid, const char *label, const unsigned char *id,
	size_t id_len, const PKCS11_params *params, PKCS11_KEY **ret_key)
{
	PKCS11_CTX_private *ctx = slot->ctx;
	CK_SESSION_HANDLE session;
	PKCS11_TEMPLATE pubtmpl = {0}, privtmpl = {0};
	CK_MECHANISM mechanism = {
		CKM_EC_EDWARDS_KEY_PAIR_GEN, NULL_PTR, 0
	};
	CK_OBJECT_HANDLE pub_key_obj, priv_key_obj;
	CK_RV rv;
	int ret = 0;
	unsigned char *eddsa_params = NULL;
	size_t eddsa_params_len = 0;

	if (pkcs11_session_pool_acquire_keygen(slot, &session))
		return -1;

	if (nid == NID_ED25519) {
		eddsa_params = (unsigned char *)OID_ED25519;
		eddsa_params_len = sizeof(OID_ED25519);
	} else if (nid == NID_ED448) {
		eddsa_params = (unsigned char *)OID_ED448;
		eddsa_params_len = sizeof(OID_ED448);
	} else {
		pkcs11_session_pool_release(slot, session);
		return -1; /* unsupported */
	}

	/* public key attributes */
	pkcs11_common_pubkey_attr(&pubtmpl, label, id, id_len);
	pkcs11_addattr(&pubtmpl, CKA_EC_PARAMS, eddsa_params, eddsa_params_len);
	pkcs11_addattr_bool(&pubtmpl, CKA_VERIFY, TRUE);

	/* private key attributes */
	pkcs11_common_privkey_attr(&privtmpl, label, id, id_len, params);
	pkcs11_addattr_bool(&privtmpl, CKA_SIGN, TRUE);

	/* generate key pair */
	rv = CRYPTOKI_call(ctx, C_GenerateKeyPair(
		session, &mechanism,
		pubtmpl.attrs, pubtmpl.nattr,
		privtmpl.attrs, privtmpl.nattr,
		&pub_key_obj, &priv_key_obj));

	if (rv == CKR_OK && ret_key != NULL &&
		pkcs11_init_generated_key(slot, session,
			pub_key_obj, priv_key_obj, ret_key))
		ret = -1;

	/* cleanup */
	pkcs11_session_pool_release(slot, session);
	pkcs11_zap_attrs(&privtmpl);
	pkcs11_zap_attrs(&pubtmpl);

	CRYPTOKI_checkerr(CKR_F_PKCS11_GENERATE_KEY, rv);
	return ret;
}

/**
 * Generate XDH (X25519 / X448) key pair directly on token
 */
int pkcs11_xdh_keygen(PKCS11_SLOT_private *slot,
	int nid, const char *label, const unsigned char *id,
	size_t id_len, const PKCS11_params *params, PKCS11_KEY **ret_key)
{
	PKCS11_CTX_private *ctx = slot->ctx;
	CK_SESSION_HANDLE session;
	PKCS11_TEMPLATE pubtmpl = {0}, privtmpl = {0};
	CK_MECHANISM mechanism = {
		CKM_EC_MONTGOMERY_KEY_PAIR_GEN, NULL_PTR, 0
	};
	CK_OBJECT_HANDLE pub_key_obj, priv_key_obj;
	CK_RV rv;
	int ret = 0;
	unsigned char *xdh_params = NULL;
	size_t xdh_params_len = 0;

	if (pkcs11_session_pool_acquire_keygen(slot, &session))
		return -1;

	if (nid == NID_X25519) {
		xdh_params = (unsigned char *)OID_X25519;
		xdh_params_len = sizeof(OID_X25519);
	} else if (nid == NID_X448) {
		xdh_params = (unsigned char *)OID_X448;
		xdh_params_len = sizeof(OID_X448);
	} else {
		pkcs11_session_pool_release(slot, session);
		return -1; /* unsupported */
	}

	/* public key attributes */
	pkcs11_common_pubkey_attr(&pubtmpl, label, id, id_len);
	pkcs11_addattr(&pubtmpl, CKA_EC_PARAMS, xdh_params, xdh_params_len);
	pkcs11_addattr_bool(&pubtmpl, CKA_DERIVE, TRUE);

	/* private key attributes */
	pkcs11_common_privkey_attr(&privtmpl, label, id, id_len, params);
	pkcs11_addattr_bool(&privtmpl, CKA_DERIVE, TRUE);

	/* generate key pair */
	rv = CRYPTOKI_call(ctx, C_GenerateKeyPair(
		session, &mechanism,
		pubtmpl.attrs, pubtmpl.nattr,
		privtmpl.attrs, privtmpl.nattr,
		&pub_key_obj, &priv_key_obj));

	if (rv == CKR_OK && ret_key != NULL &&
		pkcs11_init_generated_key(slot, session,
			pub_key_obj, priv_key_obj, ret_key))
		ret = -1;

	/* cleanup */
	pkcs11_session_pool_release(slot, session);
	pkcs11_zap_attrs(&privtmpl);
	pkcs11_zap_attrs(&pubtmpl);

	CRYPTOKI_checkerr(CKR_F_PKCS11_GENERATE_KEY, rv);
	return ret;
}
#endif /* !defined(OPENSSL_NO_ECX) && OPENSSL_VERSION_NUMBER >= 0x30000000L */

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
#ifndef OPENSSL_NO_ML_DSA
/**
 * Generate ML-DSA (ML-DSA-44 / ML-DSA-65 / ML-DSA-87) key pair directly on token
 */
int pkcs11_mldsa_keygen(PKCS11_SLOT_private *slot,
	int nid, const char *label, const unsigned char *id,
	size_t id_len, const PKCS11_params *params, PKCS11_KEY **ret_key)
{
	PKCS11_CTX_private *ctx = slot->ctx;
	CK_SESSION_HANDLE session;
	PKCS11_TEMPLATE pubtmpl = {0}, privtmpl = {0};
	CK_MECHANISM mechanism = {
		CKM_ML_DSA_KEY_PAIR_GEN, NULL_PTR, 0
	};
	CK_ULONG signParamSet = 0;
	CK_OBJECT_HANDLE pub_key_obj, priv_key_obj;
	CK_RV rv;
	int ret = 0;

	if (pkcs11_session_pool_acquire_keygen(slot, &session))
		return -1;

	switch (nid) {
	case NID_ML_DSA_44:
		signParamSet = CKP_ML_DSA_44;
		break;
	case NID_ML_DSA_65:
		signParamSet = CKP_ML_DSA_65;
		break;
	case NID_ML_DSA_87:
		signParamSet = CKP_ML_DSA_87;
		break;
	default:
		pkcs11_session_pool_release(slot, session);
		return -1; /* unsupported */
	}

	/* public key attributes */
	pkcs11_common_pubkey_attr(&pubtmpl, label, id, id_len);
	pkcs11_addattr(&pubtmpl, CKA_PARAMETER_SET,
		&signParamSet, sizeof(signParamSet));
	pkcs11_addattr_bool(&pubtmpl, CKA_VERIFY, TRUE);

	/* private key attributes */
	pkcs11_common_privkey_attr(&privtmpl, label, id, id_len, params);
	pkcs11_addattr_bool(&privtmpl, CKA_SIGN, TRUE);

	/* generate key pair */
	rv = CRYPTOKI_call(ctx, C_GenerateKeyPair(
		session, (CK_MECHANISM_PTR)&mechanism,
		pubtmpl.attrs, pubtmpl.nattr,
		privtmpl.attrs, privtmpl.nattr,
		&pub_key_obj, &priv_key_obj));

	if (rv != CKR_OK) {
		/* Some HSMs do not support CKA_WRAP or CKA_UNWRAP for ML-DSA keys.
		 * Retry without these attributes. */
		pkcs11_reset_nowrap_key_attrs(&pubtmpl, &privtmpl,
			label, id, id_len, params);

		pkcs11_addattr(&pubtmpl, CKA_PARAMETER_SET,
			&signParamSet, sizeof(signParamSet));
		pkcs11_addattr_bool(&pubtmpl, CKA_VERIFY, TRUE);
		pkcs11_addattr_bool(&privtmpl, CKA_SIGN, TRUE);
		pub_key_obj = CK_INVALID_HANDLE;
		priv_key_obj = CK_INVALID_HANDLE;

		rv = CRYPTOKI_call(ctx, C_GenerateKeyPair(
			session, (CK_MECHANISM_PTR)&mechanism,
			pubtmpl.attrs, pubtmpl.nattr,
			privtmpl.attrs, privtmpl.nattr,
			&pub_key_obj, &priv_key_obj));
	}

	if (rv == CKR_OK && ret_key != NULL &&
		pkcs11_init_generated_key(slot, session,
			pub_key_obj, priv_key_obj, ret_key))
		ret = -1;

	/* cleanup */
	pkcs11_session_pool_release(slot, session);
	pkcs11_zap_attrs(&privtmpl);
	pkcs11_zap_attrs(&pubtmpl);

	CRYPTOKI_checkerr(CKR_F_PKCS11_GENERATE_KEY, rv);
	return ret;
}
#endif /* OPENSSL_NO_ML_DSA */

#ifndef OPENSSL_NO_ML_KEM
/**
 * Generate ML-KEM (ML-KEM-512 / ML-KEM-768 / ML-KEM-1024)
 * key pair directly on token.
 */
int pkcs11_mlkem_keygen(PKCS11_SLOT_private *slot, int nid,
	const char *label, const unsigned char *id, size_t id_len,
	const PKCS11_params *params, PKCS11_KEY **ret_key)
{
	PKCS11_CTX_private *ctx = slot->ctx;
	CK_SESSION_HANDLE session;
	PKCS11_TEMPLATE pubtmpl = {0}, privtmpl = {0};
	CK_MECHANISM mechanism = {
		CKM_ML_KEM_KEY_PAIR_GEN, NULL_PTR, 0
	};
	CK_ML_KEM_PARAMETER_SET_TYPE kemParamSet = 0;
	CK_OBJECT_HANDLE pub_key_obj, priv_key_obj;
	CK_RV rv;
	int ret = 0;

	if (pkcs11_session_pool_acquire_keygen(slot, &session))
		return -1;

	switch (nid) {
	case NID_ML_KEM_512:
		kemParamSet = CKP_ML_KEM_512;
		break;
	case NID_ML_KEM_768:
		kemParamSet = CKP_ML_KEM_768;
		break;
	case NID_ML_KEM_1024:
		kemParamSet = CKP_ML_KEM_1024;
		break;
	default:
		pkcs11_session_pool_release(slot, session);
		return -1; /* unsupported */
	}

	/* public key attributes */
	pkcs11_common_pubkey_attr(&pubtmpl, label, id, id_len);
	pkcs11_addattr(&pubtmpl, CKA_PARAMETER_SET,
		&kemParamSet, sizeof(kemParamSet));
	pkcs11_addattr_bool(&pubtmpl, CKA_ENCAPSULATE, TRUE);

	/* private key attributes */
	pkcs11_common_privkey_attr(&privtmpl, label, id, id_len, params);
	pkcs11_addattr_bool(&privtmpl, CKA_DECAPSULATE, TRUE);

	/* generate the key pair */
	rv = CRYPTOKI_call(ctx, C_GenerateKeyPair(
		session, (CK_MECHANISM_PTR)&mechanism,
		pubtmpl.attrs, pubtmpl.nattr,
		privtmpl.attrs, privtmpl.nattr,
		&pub_key_obj, &priv_key_obj));

	if (rv != CKR_OK) {
		/* Some HSMs do not support CKA_WRAP or CKA_UNWRAP for ML-KEM keys.
		 * Retry without these attributes. */
		pkcs11_reset_nowrap_key_attrs(&pubtmpl, &privtmpl,
			label, id, id_len, params);

		pkcs11_addattr(&pubtmpl, CKA_PARAMETER_SET,
			&kemParamSet, sizeof(kemParamSet));
		pkcs11_addattr_bool(&pubtmpl, CKA_ENCAPSULATE, TRUE);
		pkcs11_addattr_bool(&privtmpl, CKA_DECAPSULATE, TRUE);
		pub_key_obj = CK_INVALID_HANDLE;
		priv_key_obj = CK_INVALID_HANDLE;

		rv = CRYPTOKI_call(ctx, C_GenerateKeyPair(
			session, (CK_MECHANISM_PTR)&mechanism,
			pubtmpl.attrs, pubtmpl.nattr,
			privtmpl.attrs, privtmpl.nattr,
			&pub_key_obj, &priv_key_obj));
	}

	if (rv == CKR_OK && ret_key != NULL &&
		pkcs11_init_generated_key(slot, session,
			pub_key_obj, priv_key_obj, ret_key))
		ret = -1;

	/* cleanup */
	pkcs11_session_pool_release(slot, session);
	pkcs11_zap_attrs(&privtmpl);
	pkcs11_zap_attrs(&pubtmpl);

	CRYPTOKI_checkerr(CKR_F_PKCS11_GENERATE_KEY, rv);
	return ret;
}
#endif /* OPENSSL_NO_ML_KEM */

#ifndef OPENSSL_NO_SLH_DSA
/**
 * Generate SLH-DSA key pair directly on token
 */
int pkcs11_slhdsa_keygen(PKCS11_SLOT_private *slot,
	int nid, const char *label, const unsigned char *id,
	size_t id_len, const PKCS11_params *params, PKCS11_KEY **ret_key)
{
	PKCS11_CTX_private *ctx = slot->ctx;
	CK_SESSION_HANDLE session;
	PKCS11_TEMPLATE pubtmpl = {0}, privtmpl = {0};
	CK_MECHANISM mechanism = {
		CKM_SLH_DSA_KEY_PAIR_GEN, NULL_PTR, 0
	};
	CK_ULONG signParamSet = 0;
	CK_OBJECT_HANDLE pub_key_obj, priv_key_obj;
	CK_RV rv;
	int ret = 0;

	if (pkcs11_session_pool_acquire_keygen(slot, &session))
		return -1;

	switch (nid) {
	case NID_SLH_DSA_SHA2_128s:
		signParamSet = CKP_SLH_DSA_SHA2_128S;
		break;
	case NID_SLH_DSA_SHAKE_128s:
		signParamSet = CKP_SLH_DSA_SHAKE_128S;
		break;
	case NID_SLH_DSA_SHA2_128f:
		signParamSet = CKP_SLH_DSA_SHA2_128F;
		break;
	case NID_SLH_DSA_SHAKE_128f:
		signParamSet = CKP_SLH_DSA_SHAKE_128F;
		break;
	case NID_SLH_DSA_SHA2_192s:
		signParamSet = CKP_SLH_DSA_SHA2_192S;
		break;
	case NID_SLH_DSA_SHAKE_192s:
		signParamSet = CKP_SLH_DSA_SHAKE_192S;
		break;
	case NID_SLH_DSA_SHA2_192f:
		signParamSet = CKP_SLH_DSA_SHA2_192F;
		break;
	case NID_SLH_DSA_SHAKE_192f:
		signParamSet = CKP_SLH_DSA_SHAKE_192F;
		break;
	case NID_SLH_DSA_SHA2_256s:
		signParamSet = CKP_SLH_DSA_SHA2_256S;
		break;
	case NID_SLH_DSA_SHAKE_256s:
		signParamSet = CKP_SLH_DSA_SHAKE_256S;
		break;
	case NID_SLH_DSA_SHA2_256f:
		signParamSet = CKP_SLH_DSA_SHA2_256F;
		break;
	case NID_SLH_DSA_SHAKE_256f:
		signParamSet = CKP_SLH_DSA_SHAKE_256F;
		break;
	default:
		pkcs11_session_pool_release(slot, session);
		return -1; /* unsupported */
	}

	/* public key attributes */
	pkcs11_common_pubkey_attr(&pubtmpl, label, id, id_len);
	pkcs11_addattr(&pubtmpl, CKA_PARAMETER_SET,
		&signParamSet, sizeof(signParamSet));
	pkcs11_addattr_bool(&pubtmpl, CKA_VERIFY, TRUE);

	/* private key attributes */
	pkcs11_common_privkey_attr(&privtmpl, label, id, id_len, params);
	pkcs11_addattr_bool(&privtmpl, CKA_SIGN, TRUE);

	/* generate key pair */
	rv = CRYPTOKI_call(ctx, C_GenerateKeyPair(
		session, (CK_MECHANISM_PTR)&mechanism,
		pubtmpl.attrs, pubtmpl.nattr,
		privtmpl.attrs, privtmpl.nattr,
		&pub_key_obj, &priv_key_obj));

	if (rv != CKR_OK) {
		/* Some HSMs do not support CKA_WRAP or CKA_UNWRAP for SLH-DSA keys.
		 * Retry without these attributes. */
		pkcs11_reset_nowrap_key_attrs(&pubtmpl, &privtmpl,
			label, id, id_len, params);

		pkcs11_addattr(&pubtmpl, CKA_PARAMETER_SET,
			&signParamSet, sizeof(signParamSet));
		pkcs11_addattr_bool(&pubtmpl, CKA_VERIFY, TRUE);
		pkcs11_addattr_bool(&privtmpl, CKA_SIGN, TRUE);
		pub_key_obj = CK_INVALID_HANDLE;
		priv_key_obj = CK_INVALID_HANDLE;

		rv = CRYPTOKI_call(ctx, C_GenerateKeyPair(
			session, (CK_MECHANISM_PTR)&mechanism,
			pubtmpl.attrs, pubtmpl.nattr,
			privtmpl.attrs, privtmpl.nattr,
			&pub_key_obj, &priv_key_obj));
	}

	if (rv == CKR_OK && ret_key != NULL &&
		pkcs11_init_generated_key(slot, session,
			pub_key_obj, priv_key_obj, ret_key))
		ret = -1;

	/* cleanup */
	pkcs11_session_pool_release(slot, session);
	pkcs11_zap_attrs(&privtmpl);
	pkcs11_zap_attrs(&pubtmpl);

	CRYPTOKI_checkerr(CKR_F_PKCS11_GENERATE_KEY, rv);
	return ret;
}
#endif /* OPENSSL_NO_SLH_DSA */
#endif /* OPENSSL_VERSION_NUMBER >= 0x30500000L */

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
/**
 * Generate PQC FALCON (FALCON-512 / FALCON-1024) key pair directly on token
 */
int pkcs11_falcon_keygen(PKCS11_SLOT_private *slot,
	int nid, const char *label, const unsigned char *id,
	size_t id_len, const PKCS11_params *params, PKCS11_KEY **ret_key)
{
	PKCS11_CTX_private *ctx = slot->ctx;
	CK_SESSION_HANDLE session;
	PKCS11_TEMPLATE pubtmpl = {0}, privtmpl = {0};
	/* Luna Token documents Falcon key-pair generation with CKM_PQC_FALCON.
	 * TODO: Verify CKM_FALCON_KEY_PAIR_GEN compatibility. */
	CK_MECHANISM mechanism = {
		CKM_PQC_FALCON, NULL_PTR, 0
	};
	CK_ULONG signParamSet = 0;
	CK_OBJECT_HANDLE pub_key_obj, priv_key_obj;
	CK_RV rv;
	int ret = 0;

	if (pkcs11_session_pool_acquire_keygen(slot, &session))
		return -1;

	if (nid == NID_FALCON_512) {
		signParamSet = CKP_FALCON_512;
	} else if (nid == NID_FALCON_1024) {
		signParamSet = CKP_FALCON_1024;
	} else {
		pkcs11_session_pool_release(slot, session);
		return -1; /* unsupported */
	}

	/* public key attributes */
	pkcs11_common_pubkey_attr(&pubtmpl, label, id, id_len);
	pkcs11_addattr(&pubtmpl, CKA_PARAMETER_SET,
		&signParamSet, sizeof(signParamSet));
	pkcs11_addattr_bool(&pubtmpl, CKA_VERIFY, TRUE);

	/* private key attributes */
	pkcs11_common_privkey_attr(&privtmpl, label, id, id_len, params);
	pkcs11_addattr_bool(&privtmpl, CKA_SIGN, TRUE);

	/* generate key pair */
	rv = CRYPTOKI_call(ctx, C_GenerateKeyPair(
		session, (CK_MECHANISM_PTR)&mechanism,
		pubtmpl.attrs, pubtmpl.nattr,
		privtmpl.attrs, privtmpl.nattr,
		&pub_key_obj, &priv_key_obj));

	if (rv == CKR_OK && ret_key != NULL &&
		pkcs11_init_generated_key(slot, session,
			pub_key_obj, priv_key_obj, ret_key))
		ret = -1;

	/* cleanup */
	pkcs11_session_pool_release(slot, session);
	pkcs11_zap_attrs(&privtmpl);
	pkcs11_zap_attrs(&pubtmpl);

	CRYPTOKI_checkerr(CKR_F_PKCS11_GENERATE_KEY, rv);
	return ret;
}
#endif /* OPENSSL_VERSION_NUMBER >= 0x30000000L */


/******************************************************************************/
/* PKCS#11 key storage                                                        */
/******************************************************************************/

/*
 * Store a private key on the token
 */
int pkcs11_store_private_key(PKCS11_SLOT_private *slot, EVP_PKEY *pk,
		char *label, unsigned char *id, size_t id_len)
{
	if (pkcs11_store_key(slot, pk, CKO_PRIVATE_KEY, label, id, id_len, NULL))
		return -1;
	return 0;
}

int pkcs11_store_public_key(PKCS11_SLOT_private *slot, EVP_PKEY *pk,
		char *label, unsigned char *id, size_t id_len)
{
	if (pkcs11_store_key(slot, pk, CKO_PUBLIC_KEY, label, id, id_len, NULL))
		return -1;
	return 0;
}

/*
 * Store private key
 */
static int pkcs11_store_key(PKCS11_SLOT_private *slot, EVP_PKEY *pk,
		CK_OBJECT_CLASS type, char *label, unsigned char *id, size_t id_len,
		PKCS11_KEY **ret_key)
{
	PKCS11_CTX_private *ctx = slot->ctx;
	PKCS11_TEMPLATE tmpl = {0};
	CK_SESSION_HANDLE session;
	CK_OBJECT_HANDLE object;
	CK_KEY_TYPE key_type_rsa = CKK_RSA;
	int rv, r = -1;
	const BIGNUM *rsa_n, *rsa_e, *rsa_d, *rsa_p, *rsa_q, *rsa_dmp1, *rsa_dmq1, *rsa_iqmp;

	/* Now build the key attrs */
	pkcs11_addattr_var(&tmpl, CKA_CLASS, type);
	if (label)
		pkcs11_addattr_s(&tmpl, CKA_LABEL, label);
	if (id && id_len)
		pkcs11_addattr(&tmpl, CKA_ID, id, id_len);
	pkcs11_addattr_bool(&tmpl, CKA_TOKEN, TRUE);
	if (type == CKO_PRIVATE_KEY) {
		pkcs11_addattr_bool(&tmpl, CKA_PRIVATE, TRUE);
		pkcs11_addattr_bool(&tmpl, CKA_SENSITIVE, TRUE);
		pkcs11_addattr_bool(&tmpl, CKA_DECRYPT, TRUE);
		pkcs11_addattr_bool(&tmpl, CKA_SIGN, TRUE);
		pkcs11_addattr_bool(&tmpl, CKA_UNWRAP, TRUE);
	} else { /* CKO_PUBLIC_KEY */
		pkcs11_addattr_bool(&tmpl, CKA_ENCRYPT, TRUE);
		pkcs11_addattr_bool(&tmpl, CKA_VERIFY, TRUE);
		pkcs11_addattr_bool(&tmpl, CKA_WRAP, TRUE);
	}
#if OPENSSL_VERSION_NUMBER >= 0x10100003L || ( defined(LIBRESSL_VERSION_NUMBER) && LIBRESSL_VERSION_NUMBER >= 0x3050000fL )
	if (EVP_PKEY_is_a(pk, "RSA") || EVP_PKEY_is_a(pk, "RSA-PSS")) {
		RSA *rsa = EVP_PKEY_get1_RSA(pk);
		RSA_get0_key(rsa, &rsa_n, &rsa_e, &rsa_d);
		RSA_get0_factors(rsa, &rsa_p, &rsa_q);
		RSA_get0_crt_params(rsa, &rsa_dmp1, &rsa_dmq1, &rsa_iqmp);
		RSA_free(rsa);
#else
	if (pk->type == EVP_PKEY_RSA) {
		RSA *rsa = pk->pkey.rsa;
		rsa_n = rsa->n;
		rsa_e = rsa->e;
		rsa_d = rsa->d;
		rsa_p = rsa->p;
		rsa_q = rsa->q;
		rsa_dmp1 = rsa->dmp1;
		rsa_dmq1 = rsa->dmq1;
		rsa_iqmp = rsa->iqmp;
#endif
		pkcs11_addattr_var(&tmpl, CKA_KEY_TYPE, key_type_rsa);
		pkcs11_addattr_bn(&tmpl, CKA_MODULUS, rsa_n);
		pkcs11_addattr_bn(&tmpl, CKA_PUBLIC_EXPONENT, rsa_e);
		if (type == CKO_PRIVATE_KEY) {
			pkcs11_addattr_bn(&tmpl, CKA_PRIVATE_EXPONENT, rsa_d);
			pkcs11_addattr_bn(&tmpl, CKA_PRIME_1, rsa_p);
			pkcs11_addattr_bn(&tmpl, CKA_PRIME_2, rsa_q);
			if (rsa_dmp1)
				pkcs11_addattr_bn(&tmpl, CKA_EXPONENT_1, rsa_dmp1);
			if (rsa_dmq1)
				pkcs11_addattr_bn(&tmpl, CKA_EXPONENT_2, rsa_dmq1);
			if (rsa_iqmp)
				pkcs11_addattr_bn(&tmpl, CKA_COEFFICIENT, rsa_iqmp);
		}
	} else {
		pkcs11_zap_attrs(&tmpl);
		P11err(P11_F_PKCS11_STORE_KEY, P11_R_NOT_SUPPORTED);
		return -1;
	}

	if (pkcs11_session_pool_acquire(slot, 1, &session)) {
		pkcs11_zap_attrs(&tmpl);
		return -1;
	}

	/* Now call the pkcs11 module to create the object */
	rv = CRYPTOKI_call(ctx, C_CreateObject(session, tmpl.attrs, tmpl.nattr, &object));

	/* Zap all memory allocated when building the template */
	pkcs11_zap_attrs(&tmpl);

	if (rv == CKR_OK) {
		/* Gobble the key object */
		r = pkcs11_init_key(slot, session, object, type, ret_key);
	}
	pkcs11_session_pool_release(slot, session);

	CRYPTOKI_checkerr(CKR_F_PKCS11_STORE_KEY, rv);
	return r;

}


/******************************************************************************/
/* EVP_PKEY construction and PKCS#11 object association                       */
/******************************************************************************/

/*
 * Get the key type
 */
int pkcs11_get_key_type(PKCS11_OBJECT_private *key)
{
	if (key->ops)
		return key->ops->pkey_type;
	return EVP_PKEY_NONE;
}

static int pkcs11_evp_pkey_up_ref(EVP_PKEY *pkey)
{
#if OPENSSL_VERSION_NUMBER >= 0x10100000L || ( defined(LIBRESSL_VERSION_NUMBER) && LIBRESSL_VERSION_NUMBER >= 0x3050000fL )
	return EVP_PKEY_up_ref(pkey);
#else
	CRYPTO_add(&pkey->references, 1, CRYPTO_LOCK_EVP_PKEY);
	return 1;
#endif
}

/* Return a separate wrapper so callers cannot modify the cached EVP_PKEY. */
static EVP_PKEY *pkcs11_dup_cached_key(EVP_PKEY *pkey)
{
	EVP_PKEY *ret;

	if (EVP_PKEY_is_a(pkey, "RSA") || EVP_PKEY_is_a(pkey, "RSA-PSS")) {
		/* Share the RSA object; duplicating a foreign RSA key is unsafe. */
		RSA *rsa = EVP_PKEY_get1_RSA(pkey);

		if (!rsa)
			return NULL;
		ret = EVP_PKEY_new();
		if (ret && EVP_PKEY_assign_RSA(ret, rsa))
			return ret;
		RSA_free(rsa);
		EVP_PKEY_free(ret);
		return NULL;
	}
	if (EVP_PKEY_is_a(pkey, "EC")) {
#if OPENSSL_VERSION_NUMBER < 0x30000000L || defined(LIBRESSL_VERSION_NUMBER)
		EC_KEY *ec = EVP_PKEY_get1_EC_KEY(pkey);

		if (!ec)
			return NULL;
		ret = EVP_PKEY_new();
		if (ret && EVP_PKEY_assign_EC_KEY(ret, ec))
			return ret;
		EC_KEY_free(ec);
		EVP_PKEY_free(ret);
		return NULL;
#else
		return EVP_PKEY_dup(pkey);
#endif
	}
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	return pkcs11_dup_raw_public_key(pkey);
#else
	return NULL;
#endif
}

static EVP_PKEY *pkcs11_get_key_cached(PKCS11_OBJECT_private *key)
{
	EVP_PKEY *cached, *ret;

	/* Pin the wrapper before allowing eviction to drop the cache's ref. */
	pkcs11_key_cache_lock();
	cached = key->evp_key;
	if (cached && !pkcs11_evp_pkey_up_ref(cached))
		cached = NULL;
	pkcs11_key_cache_unlock();

	if (!cached) {
		/* Session acquisition can re-enter cache eviction. */
		ret = key->ops->get_evp_key(key);
		if (!ret)
			return NULL;

		pkcs11_key_cache_lock();
		/* Never repopulate an evicted or temporary object: there would
		 * be no cache entry left to break the reference cycle. */
		if (key->in_key_cache && !key->evp_key && pkcs11_evp_pkey_up_ref(ret))
			cached = key->evp_key = ret;
		pkcs11_key_cache_unlock();
		if (!cached)
			return ret;
	}

	ret = pkcs11_dup_cached_key(cached);
	EVP_PKEY_free(cached);
	return ret;
}

/*
 * Create an EVP_PKEY OpenSSL object for a given key
 * Returns the key type specified in object_class.
 */
EVP_PKEY *pkcs11_get_key(PKCS11_OBJECT_private *key0, CK_OBJECT_CLASS object_class)
{
	PKCS11_OBJECT_private *key = pkcs11_object_ref(key0);
	EVP_PKEY *ret = NULL;

	/* The token object is gone; its handle may have been reused. */
	if (key->removed) {
		pkcs11_object_free(key);
		return NULL;
	}

	/* Key construction can invalidate the slot cache when opening a session. */
	if (key->object_class != object_class) {
		key = pkcs11_object_from_object(key0, CK_INVALID_HANDLE, object_class);
		pkcs11_object_free(key0);
	}
	if (key && key->ops) {
		ret = pkcs11_get_key_cached(key);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
		/* Also associate public keys for FALCON token-side verify. */
		if (ret) {
			alloc_evp_pkey_ex_index();
			pkcs11_set_ex_data_evp_pkey(ret, key);
		}
#endif /* OPENSSL_VERSION_NUMBER >= 0x30000000L */
	}
	pkcs11_object_free(key);
	return ret;
}

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
/* Return the borrowed PKCS#11 object associated with the EVP_PKEY */
PKCS11_OBJECT_private *pkcs11_get_ex_data_object(const EVP_PKEY *pk)
{
	return pkcs11_get_ex_data_evp_pkey(pk);
}
#endif /* OPENSSL_VERSION_NUMBER >= 0x30000000L */

/*
 * Authenticate a private the key operation if needed
 * This function *only* handles CKU_CONTEXT_SPECIFIC logins.
 */
int pkcs11_authenticate(PKCS11_OBJECT_private *key, CK_SESSION_HANDLE session)
{
	PKCS11_SLOT_private *slot = key->slot;
	PKCS11_CTX_private *ctx = slot->ctx;
	char pin[MAX_PIN_LENGTH+1];
	char *prompt;
	UI *ui;
	int rv;

	/* Handle CKF_PROTECTED_AUTHENTICATION_PATH */
	if (slot->secure_login) {
		rv = CRYPTOKI_call(ctx,
			C_Login(session, CKU_CONTEXT_SPECIFIC, NULL, 0));
		return rv == CKR_USER_ALREADY_LOGGED_IN ? 0 : rv;
	}

	/* Call UI to ask for a PIN */
	ui = UI_new_method(ctx->ui_method);
	if (!ui)
		return P11_R_UI_FAILED;
	if (ctx->ui_user_data)
		UI_add_user_data(ui, ctx->ui_user_data);
	memset(pin, 0, MAX_PIN_LENGTH+1);
	prompt = UI_construct_prompt(ui, "PKCS#11 key PIN", key->label);
	if (!prompt) {
		return P11_R_UI_FAILED;
	}
	if (UI_dup_input_string(ui, prompt,
			UI_INPUT_FLAG_DEFAULT_PWD, pin, 4, MAX_PIN_LENGTH) <= 0) {
		UI_free(ui);
		OPENSSL_free(prompt);
		return P11_R_UI_FAILED;
	}
	OPENSSL_free(prompt);

	if (UI_process(ui)) {
		UI_free(ui);
		return P11_R_UI_FAILED;
	}
	UI_free(ui);

	/* Login with the PIN */
	rv = CRYPTOKI_call(ctx,
		C_Login(session, CKU_CONTEXT_SPECIFIC,
			(CK_UTF8CHAR *)pin, (CK_ULONG)strlen(pin)));
	OPENSSL_cleanse(pin, MAX_PIN_LENGTH+1);
	return rv == CKR_USER_ALREADY_LOGGED_IN ? 0 : rv;
}

/*
 * Return keys of a given type (public or private) matching the key_template
 * Use the cached values if available
 */
int pkcs11_enumerate_keys(PKCS11_SLOT_private *slot, unsigned int type, const PKCS11_KEY *key_template,
		PKCS11_KEY **keyp, unsigned int *countp)
{
	PKCS11_keys *keys = (type == CKO_PRIVATE_KEY) ? &slot->prv : &slot->pub;
	PKCS11_TEMPLATE tmpl = {0};
	CK_SESSION_HANDLE session;
	CK_OBJECT_CLASS object_class = type;
	int rv;

	pkcs11_addattr_var(&tmpl, CKA_CLASS, object_class);
	if (key_template) {
		if (key_template->id_len)
			pkcs11_addattr(&tmpl, CKA_ID, key_template->id, key_template->id_len);

		if (key_template->label)
			pkcs11_addattr_s(&tmpl, CKA_LABEL, key_template->label);
	}
	if (pkcs11_session_pool_acquire(slot, 0, &session)) {
		pkcs11_zap_attrs(&tmpl);
		return -1;
	}

	/* Compact tombstones left by removed objects.  This is the
	 * point where pointers returned by an earlier enumeration of
	 * this class may stop referring to the same object; removal
	 * itself never moves the remaining entries.  Compacting while
	 * a session is checked out also keeps the session pool from
	 * wiping the cache arrays concurrently (see
	 * pkcs11_remove_object()). */
	pkcs11_compact_keys(slot, type);

	rv = pkcs11_find_keys(slot, session, type, &tmpl);

	pkcs11_zap_attrs(&tmpl);
	pkcs11_session_pool_release(slot, session);
	if (rv < 0) {
		pkcs11_destroy_keys(slot, type);
		return -1;
	}
	if (keyp)
		*keyp = keys->keys;
	if (countp)
		*countp = keys->num;
	return 0;
}

/* Break the EVP_PKEY reference cycle of a cached key object.
 * The caller keeps the cache's reference to obj itself. */
static void pkcs11_uncache_key(PKCS11_OBJECT_private *obj)
{
	EVP_PKEY *pkey;

	pkcs11_key_cache_lock();
	obj->in_key_cache = 0;
	pkey = obj->evp_key;
	obj->evp_key = NULL;
	pkcs11_key_cache_unlock();

	/* Free outside the lock: OpenSSL cleanup may unref obj. */
	EVP_PKEY_free(pkey);
}

/* Drop the cache's reference to a key object, breaking the
 * EVP_PKEY reference cycle. */
static void pkcs11_evict_cached_key(PKCS11_OBJECT_private *obj)
{
	if (!obj)
		return;
	pkcs11_uncache_key(obj);
	pkcs11_object_free(obj);
}

/*
 * Mark a destroyed object in the slot cache, so that later
 * enumeration does not return it again.  Matching is by handle:
 * the cached wrapper is not necessarily the one the caller passed.
 *
 * The entry is left in place as a tombstone and only compacted
 * away by the next enumeration of the same class.  Compacting
 * here would move the remaining entries, so a PKCS11_KEY or
 * PKCS11_CERT pointer returned by an earlier enumeration would
 * silently start referring to a different object.  The cache
 * keeps its reference to the object until compaction, so the
 * label and ID reachable through such a pointer stay valid.
 * For keys the cached EVP_PKEY is released right away, breaking
 * the reference cycle while the object is still referenced.
 */
static void pkcs11_mark_removed_object(PKCS11_SLOT_private *slot,
		CK_OBJECT_CLASS object_class, CK_OBJECT_HANDLE object)
{
	int i;

	if (object_class == CKO_CERTIFICATE) {
		for (i = 0; i < slot->ncerts; i++) {
			PKCS11_OBJECT_private *obj = slot->certs[i]._private;

			if (obj && obj->object == object)
				obj->removed = 1;
		}
		return;
	}
	if (object_class == CKO_PRIVATE_KEY ||
			object_class == CKO_PUBLIC_KEY) {
		PKCS11_keys *keys = (object_class == CKO_PRIVATE_KEY) ?
			&slot->prv : &slot->pub;

		for (i = 0; i < keys->num; i++) {
			PKCS11_OBJECT_private *obj = keys->keys[i]._private;

			if (!obj || obj->object != object || obj->removed)
				continue;
			obj->removed = 1;
			pkcs11_uncache_key(obj);
		}
	}
}

/*
 * Drop tombstone entries left by pkcs11_mark_removed_object().
 * Called at the start of enumeration, while a session is checked
 * out; this is where pointers from an earlier enumeration of the
 * same class may stop referring to the same object.
 */
static void pkcs11_compact_keys(PKCS11_SLOT_private *slot, unsigned int type)
{
	PKCS11_keys *keys = (type == CKO_PRIVATE_KEY) ? &slot->prv : &slot->pub;
	int i, kept = 0;

	for (i = 0; i < keys->num; i++) {
		PKCS11_OBJECT_private *obj = keys->keys[i]._private;

		if (obj && obj->removed) {
			pkcs11_evict_cached_key(obj);
			continue;
		}
		if (kept != i)
			keys->keys[kept] = keys->keys[i];
		kept++;
	}
	keys->num = kept;
}

/**
 * Remove an object from the associated token
 */
int pkcs11_remove_object(PKCS11_OBJECT_private *obj)
{
	PKCS11_SLOT_private *slot = obj->slot;
	PKCS11_CTX_private *ctx = slot->ctx;
	CK_OBJECT_CLASS object_class = obj->object_class;
	CK_OBJECT_HANDLE object = obj->object;
	CK_SESSION_HANDLE session;
	int rv;

	/* Already destroyed through libp11: fail without touching the
	 * token, as the handle may have been reused by a new object. */
	if (obj->removed)
		return -1;

	/* Session acquisition can drop the cache's reference; keep
	 * obj alive until we are done.  Holding a reference also
	 * keeps the slot itself alive while marking the cache. */
	pkcs11_object_ref(obj);
	if (pkcs11_session_pool_acquire(slot, 1, &session)) {
		pkcs11_object_free(obj);
		return -1;
	}

	rv = CRYPTOKI_call(ctx, C_DestroyObject(session, object));
	if (rv == CKR_OK) {
		/* Mark the cache entry before releasing the session.
		 * While a session is checked out, the session pool
		 * cannot discard its last valid session and wipe the
		 * cache arrays (num_sessions cannot reach zero), and
		 * a mode transition waits for sessions_in_use to drain,
		 * so marking is synchronized with session-pool cache
		 * invalidation.  The object reference alone would not
		 * protect the arrays.  Only mark after a successful
		 * destroy: on failure the object may still exist on
		 * the token and must stay enumerated. */
		pkcs11_mark_removed_object(slot, object_class, object);
		/* The caller's wrapper is not necessarily the cached
		 * one matched by handle above. */
		obj->removed = 1;
	}
	pkcs11_session_pool_release(slot, session);
	pkcs11_object_free(obj);
	if (rv != CKR_OK)
		CRYPTOKI_checkerr(CKR_F_PKCS11_REMOVE_KEY, rv);
	return 0;
}

/*
 * Find all keys of a given type (public or private) matching template
 */
static int pkcs11_find_keys(PKCS11_SLOT_private *slot, CK_SESSION_HANDLE session, unsigned int type, PKCS11_TEMPLATE *tmpl)
{
	PKCS11_CTX_private *ctx = slot->ctx;
	int rv, res = -1;

	/* Tell the PKCS11 lib to enumerate all matching objects */
	rv = CRYPTOKI_call(ctx,
		C_FindObjectsInit(session, tmpl->attrs, tmpl->nattr));
	CRYPTOKI_checkerr(CKR_F_PKCS11_FIND_KEYS, rv);

	do {
		res = pkcs11_next_key(ctx, slot, session, type);
	} while (res == 0);

	CRYPTOKI_call(ctx, C_FindObjectsFinal(session));

	return (res < 0) ? -1 : 0;
}

static int pkcs11_next_key(PKCS11_CTX_private *ctx, PKCS11_SLOT_private *slot,
		CK_SESSION_HANDLE session, CK_OBJECT_CLASS type)
{
	CK_OBJECT_HANDLE obj;
	CK_ULONG count;
	int rv;

	/* Get the next matching object */
	rv = CRYPTOKI_call(ctx, C_FindObjects(session, &obj, 1, &count));
	CRYPTOKI_checkerr(CKR_F_PKCS11_NEXT_KEY, rv);

	if (count == 0)
		return 1;

	if (pkcs11_init_key(slot, session, obj, type, NULL))
		return -1;

	return 0;
}

PKCS11_OBJECT_private *pkcs11_object_ref(PKCS11_OBJECT_private *obj)
{
	pkcs11_atomic_add(&obj->refcnt, 1, &obj->lock);
	return obj;
}

static int pkcs11_init_generated_key(PKCS11_SLOT_private *slot,
	CK_SESSION_HANDLE session, CK_OBJECT_HANDLE pub_object,
	CK_OBJECT_HANDLE priv_object, PKCS11_KEY **ret)
{
	PKCS11_KEY *priv = NULL;

	if (ret == NULL)
		return 0;

	if (pkcs11_init_key(slot, session, priv_object,
			CKO_PRIVATE_KEY, &priv))
		return -1;

	priv->_private->public_object = pub_object;

	*ret = priv;
	return 0;
}

static int pkcs11_init_key(PKCS11_SLOT_private *slot, CK_SESSION_HANDLE session,
	CK_OBJECT_HANDLE object, CK_OBJECT_CLASS type, PKCS11_KEY **ret)
{
	PKCS11_keys *keys = (type == CKO_PRIVATE_KEY) ? &slot->prv : &slot->pub;
	PKCS11_OBJECT_private *kpriv;
	PKCS11_KEY *key, *tmp;
	int i;

	/* Prevent re-adding existing PKCS#11 object handles */
	/* TODO: Rewrite the O(n) algorithm as O(log n),
	 * or it may be too slow with a large number of keys */
	for (i = 0; i < keys->num; ++i) {
		/* Skip tombstones: a destroyed object's handle may
		 * have been reused by the object being added. */
		if (!keys->keys[i]._private->removed &&
				keys->keys[i]._private->object == object) {
			if (ret)
				*ret = &keys->keys[i];
			return 0;
		}
	}

	kpriv = pkcs11_object_from_handle(slot, session, object);
	if (!kpriv)
		return -1;

	/* Allocate memory */
	tmp = OPENSSL_realloc(keys->keys, (keys->num + 1) * sizeof(PKCS11_KEY));
	if (!tmp) {
		pkcs11_object_free(kpriv);
		return -1;
	}
	keys->keys = tmp;
	key = keys->keys + keys->num++;
	memset(key, 0, sizeof(PKCS11_KEY));

	/* Set before publishing the key for lookup. */
	kpriv->in_key_cache = 1;
	/* Fill public properties */
	key->_private = kpriv;
	key->id = kpriv->id;
	key->id_len = kpriv->id_len;
	key->label = kpriv->label;
	key->isPrivate = (type == CKO_PRIVATE_KEY);

	if (ret)
		*ret = key;
	return 0;
}

/* Convert an OpenSSL digest (EVP_MD) to the corresponding PKCS#11 hash mechanism */
CK_MECHANISM_TYPE pkcs11_md2ckm(const EVP_MD *md)
{
	switch (EVP_MD_type(md)) {
	case NID_sha1:
		return CKM_SHA_1;
	case NID_sha224:
		return CKM_SHA224;
	case NID_sha256:
		return CKM_SHA256;
	case NID_sha512:
		return CKM_SHA512;
	case NID_sha384:
		return CKM_SHA384;
#if OPENSSL_VERSION_NUMBER >= 0x10101000L && !defined(LIBRESSL_VERSION_NUMBER)
	case NID_sha3_224:
		return CKM_SHA3_224;
	case NID_sha3_256:
		return CKM_SHA3_256;
	case NID_sha3_384:
		return CKM_SHA3_384;
	case NID_sha3_512:
		return CKM_SHA3_512;
#endif
	default:
		return 0;
	}
}

/* Convert an OpenSSL digest (EVP_MD) to the corresponding PKCS#11 MGF1 identifier */
CK_RSA_PKCS_MGF_TYPE pkcs11_md2ckg(const EVP_MD *md)
{
	switch (EVP_MD_type(md)) {
	case NID_sha1:
		return CKG_MGF1_SHA1;
	case NID_sha224:
		return CKG_MGF1_SHA224;
	case NID_sha256:
		return CKG_MGF1_SHA256;
	case NID_sha512:
		return CKG_MGF1_SHA512;
	case NID_sha384:
		return CKG_MGF1_SHA384;
#if OPENSSL_VERSION_NUMBER >= 0x10101000L && !defined(LIBRESSL_VERSION_NUMBER)
	case NID_sha3_224:
		return CKG_MGF1_SHA3_224;
	case NID_sha3_256:
		return CKG_MGF1_SHA3_256;
	case NID_sha3_384:
		return CKG_MGF1_SHA3_384;
	case NID_sha3_512:
		return CKG_MGF1_SHA3_512;
#endif
	default:
		return 0;
	}
}

static void pkcs11_common_pubkey_attr(PKCS11_TEMPLATE *pubtmpl,
		const char *label, const unsigned char *id, size_t id_len)
{
	/* Common pubkey attributes */
	pkcs11_addattr(pubtmpl, CKA_ID, (void *)id, id_len);
	if (label)
		pkcs11_addattr_s(pubtmpl, CKA_LABEL, label);
	pkcs11_addattr_bool(pubtmpl, CKA_TOKEN, TRUE);
	pkcs11_addattr_bool(pubtmpl, CKA_WRAP, TRUE);
}

static void pkcs11_common_privkey_attr(PKCS11_TEMPLATE *privtmpl,
		const char *label, const unsigned char *id, size_t id_len,
		const PKCS11_params *params)
{
	/* Common privkey attributes */
	pkcs11_addattr(privtmpl, CKA_ID, (void *)id, id_len);
	if (label)
		pkcs11_addattr_s(privtmpl, CKA_LABEL, label);
	pkcs11_addattr_bool(privtmpl, CKA_PRIVATE, TRUE);
	pkcs11_addattr_bool(privtmpl, CKA_TOKEN, TRUE);
	pkcs11_addattr_bool(privtmpl, CKA_SENSITIVE, params->sensitive);
	pkcs11_addattr_bool(privtmpl, CKA_EXTRACTABLE, params->extractable);
	pkcs11_addattr_bool(privtmpl, CKA_UNWRAP, TRUE);
}

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
#if !defined(OPENSSL_NO_ML_DSA) || !defined(OPENSSL_NO_ML_KEM) || \
	!defined(OPENSSL_NO_SLH_DSA)

/*
 * Reset key templates and add the common attributes without CKA_WRAP
 * and CKA_UNWRAP.
 *
 * Used as a fallback for HSMs that reject these attributes for some
 * post-quantum key types. Known examples include Thales Luna and
 * Entrust nShield HSMs.
 */
static void pkcs11_reset_nowrap_key_attrs(PKCS11_TEMPLATE *pubtmpl,
		PKCS11_TEMPLATE *privtmpl, const char *label,
		const unsigned char *id, size_t id_len,
		const PKCS11_params *params)
{
	pkcs11_zap_attrs(privtmpl);
	pkcs11_zap_attrs(pubtmpl);
	memset(privtmpl, 0, sizeof(*privtmpl));
	memset(pubtmpl, 0, sizeof(*pubtmpl));

	pkcs11_addattr(pubtmpl, CKA_ID, (void *)id, id_len);
	if (label)
		pkcs11_addattr_s(pubtmpl, CKA_LABEL, label);
	pkcs11_addattr_bool(pubtmpl, CKA_TOKEN, TRUE);

	pkcs11_addattr(privtmpl, CKA_ID, (void *)id, id_len);
	if (label)
		pkcs11_addattr_s(privtmpl, CKA_LABEL, label);
	pkcs11_addattr_bool(privtmpl, CKA_PRIVATE, TRUE);
	pkcs11_addattr_bool(privtmpl, CKA_TOKEN, TRUE);
	pkcs11_addattr_bool(privtmpl, CKA_SENSITIVE, params->sensitive);
	pkcs11_addattr_bool(privtmpl, CKA_EXTRACTABLE, params->extractable);
}

#endif /* OPENSSL_NO_ML_DSA || OPENSSL_NO_ML_KEM || OPENSSL_NO_SLH_DSA */

#ifndef OPENSSL_NO_ML_DSA
static PKCS11_OBJECT_ops *pkcs11_mldsa_ops_from_param(CK_ULONG param_set)
{
	switch (param_set) {
	case CKP_ML_DSA_44:
		return &pkcs11_mldsa44_ops;
	case CKP_ML_DSA_65:
		return &pkcs11_mldsa65_ops;
	case CKP_ML_DSA_87:
		return &pkcs11_mldsa87_ops;
	default:
		return NULL;
	}
}
#endif /* OPENSSL_NO_ML_DSA */

#ifndef OPENSSL_NO_ML_KEM
static PKCS11_OBJECT_ops *pkcs11_mlkem_ops_from_param(CK_ULONG param_set)
{
	switch (param_set) {
	case CKP_ML_KEM_512:
		return &pkcs11_mlkem512_ops;
	case CKP_ML_KEM_768:
		return &pkcs11_mlkem768_ops;
	case CKP_ML_KEM_1024:
		return &pkcs11_mlkem1024_ops;
	default:
		return NULL;
	}
}
#endif /* OPENSSL_NO_ML_KEM */

#ifndef OPENSSL_NO_SLH_DSA
static PKCS11_OBJECT_ops *pkcs11_slhdsa_ops_from_param(CK_ULONG param_set)
{
	switch (param_set) {
	case CKP_SLH_DSA_SHA2_128S:
		return &pkcs11_slhdsa_sha2_128s_ops;
	case CKP_SLH_DSA_SHAKE_128S:
		return &pkcs11_slhdsa_shake_128s_ops;
	case CKP_SLH_DSA_SHA2_128F:
		return &pkcs11_slhdsa_sha2_128f_ops;
	case CKP_SLH_DSA_SHAKE_128F:
		return &pkcs11_slhdsa_shake_128f_ops;
	case CKP_SLH_DSA_SHA2_192S:
		return &pkcs11_slhdsa_sha2_192s_ops;
	case CKP_SLH_DSA_SHAKE_192S:
		return &pkcs11_slhdsa_shake_192s_ops;
	case CKP_SLH_DSA_SHA2_192F:
		return &pkcs11_slhdsa_sha2_192f_ops;
	case CKP_SLH_DSA_SHAKE_192F:
		return &pkcs11_slhdsa_shake_192f_ops;
	case CKP_SLH_DSA_SHA2_256S:
		return &pkcs11_slhdsa_sha2_256s_ops;
	case CKP_SLH_DSA_SHAKE_256S:
		return &pkcs11_slhdsa_shake_256s_ops;
	case CKP_SLH_DSA_SHA2_256F:
		return &pkcs11_slhdsa_sha2_256f_ops;
	case CKP_SLH_DSA_SHAKE_256F:
		return &pkcs11_slhdsa_shake_256f_ops;
	default:
		return NULL;
	}
}
#endif /* OPENSSL_NO_SLH_DSA */
#endif /* OPENSSL_VERSION_NUMBER >= 0x30500000L */

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
/* Recreate a raw public key without reading the token again. */
static EVP_PKEY *pkcs11_dup_raw_public_key(EVP_PKEY *pkey)
{
	const char *name;
	const char *properties = NULL;
	unsigned char *pub = NULL;
	size_t publen = 0;
	EVP_PKEY *ret = NULL;

	if (pkey == NULL)
		return NULL;

	name = EVP_PKEY_get0_type_name(pkey);
	if (name == NULL)
		return NULL;

	if (!strcmp(name, "FALCON-512") || !strcmp(name, "FALCON-1024"))
		properties = "provider=pkcs11prov";

	if (!EVP_PKEY_get_raw_public_key(pkey, NULL, &publen) ||
			publen == 0)
		return NULL;

	pub = OPENSSL_malloc(publen);
	if (pub == NULL)
		return NULL;

	if (!EVP_PKEY_get_raw_public_key(pkey, pub, &publen))
		goto end;

	ret = EVP_PKEY_new_raw_public_key_ex(NULL, name, properties, pub, publen);

end:
	OPENSSL_free(pub);
	return ret;
}

static PKCS11_OBJECT_ops *pkcs11_falcon_ops_from_param(CK_ULONG param_set)
{
	switch (param_set) {
	case CKP_FALCON_512:
		return &pkcs11_falcon512_ops;
	case CKP_FALCON_1024:
		return &pkcs11_falcon1024_ops;
	default:
		return NULL;
	}
}
#endif /* OPENSSL_VERSION_NUMBER >= 0x30000000L */

#if OPENSSL_VERSION_NUMBER < 0x30000000L
static int EVP_PKEY_is_a(const EVP_PKEY *pkey, const char *name)

{
	if (pkey == NULL || name == NULL)
		return 0;

	switch (EVP_PKEY_base_id(pkey)) {
	case EVP_PKEY_RSA:
		return strcmp(name, "RSA") == 0;
#ifdef EVP_PKEY_RSA_PSS
	case EVP_PKEY_RSA_PSS:
		return strcmp(name, "RSA-PSS") == 0;
#endif /* EVP_PKEY_RSA_PSS */
	case EVP_PKEY_EC:
		return strcmp(name, "EC") == 0;
#ifndef OPENSSL_NO_ECX
#ifdef EVP_PKEY_ED25519
	case EVP_PKEY_ED25519:
		return strcmp(name, "ED25519") == 0;
#endif /* EVP_PKEY_ED25519 */
#ifdef EVP_PKEY_ED448
	case EVP_PKEY_ED448:
		return strcmp(name, "ED448") == 0;
#endif /* EVP_PKEY_ED448 */
#endif /* OPENSSL_NO_ECX */
	default:
		return 0;
    }
}
#endif /* OPENSSL_VERSION_NUMBER < 0x30000000L */

/*
 * Destroy all keys of a given type (public or private)
 */
void pkcs11_destroy_keys(PKCS11_SLOT_private *slot, unsigned int type)
{
	PKCS11_keys *keys = (type == CKO_PRIVATE_KEY) ? &slot->prv : &slot->pub;

	while (keys->num > 0)
		pkcs11_evict_cached_key(keys->keys[--keys->num]._private);
	if (keys->keys)
		OPENSSL_free(keys->keys);
	keys->keys = NULL;
	keys->num = 0;
}

/******************************************************************************/
/* EVP_PKEY ex_data used by provider/native key handling                      */
/******************************************************************************/

/*
 * EVP_PKEY ex_data used by provider/native key handling.
 */
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
static void pkcs11_set_ex_data_evp_pkey(EVP_PKEY *pkey,
		PKCS11_OBJECT_private *obj)
{
	PKCS11_OBJECT_private *obj_ref;

	if (pkey == NULL || obj == NULL)
		return;

	obj_ref = pkcs11_object_ref(obj);
	if (obj_ref == NULL)
		return;

	if (!EVP_PKEY_set_ex_data(pkey, evp_pkey_ex_index, obj_ref))
		pkcs11_object_free(obj_ref);
}

static int pkcs11_dup_ex_data_evp_pkey(CRYPTO_EX_DATA *to,
		const CRYPTO_EX_DATA *from, void **from_d,
		int idx, long argl, void *argp)
{
	PKCS11_OBJECT_private *obj = *from_d;

	(void)to;
	(void)from;
	(void)idx;
	(void)argl;
	(void)argp;

	if (obj != NULL)
		*from_d = pkcs11_object_ref(obj);

	return 1;
}

static void pkcs11_free_ex_data_evp_pkey(void *parent, void *ptr,
		CRYPTO_EX_DATA *ad, int idx, long argl, void *argp)
{
	(void)parent;
	(void)ad;
	(void)idx;
	(void)argl;
	(void)argp;

	pkcs11_object_free(ptr);
}

static PKCS11_OBJECT_private *pkcs11_get_ex_data_evp_pkey(const EVP_PKEY *pkey)
{
	return EVP_PKEY_get_ex_data(pkey, evp_pkey_ex_index);
}

static void alloc_evp_pkey_ex_index(void)
{
	if (evp_pkey_ex_index == 0) {
		while (evp_pkey_ex_index == 0) /* Workaround for OpenSSL RT3710 */
			evp_pkey_ex_index = EVP_PKEY_get_ex_new_index(0,
				"libp11 EVP_PKEY", NULL,
				pkcs11_dup_ex_data_evp_pkey,
				pkcs11_free_ex_data_evp_pkey);
		if (evp_pkey_ex_index < 0)
			evp_pkey_ex_index = 0; /* Fallback to app_data */
	}
}

void free_evp_pkey_ex_index(void)
{
	if (evp_pkey_ex_index > 0) {
		CRYPTO_free_ex_index(CRYPTO_EX_INDEX_EVP_PKEY, evp_pkey_ex_index);
		evp_pkey_ex_index = 0;
	}
}
#endif /* OPENSSL_VERSION_NUMBER >= 0x30000000L */

/* vim: set noexpandtab: */
