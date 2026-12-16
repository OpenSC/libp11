/* Test TLS client authentication with a PKCS#11 certificate and key.
 * In-memory BIOs avoid network and timing dependencies.
 *
 * The certificate and private key are loaded through pkcs11prov's STORE
 * and configured explicitly, as applications such as stunnel do.
 * Test successful mutual authentication, peer verification failures,
 * and recovery using the same SSL contexts.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/store.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#define SERVER_NAME "server.example.test"

enum handshake_case {
    AUTH_SUCCESS,
    AUTH_REJECT_CLIENT,
    AUTH_WRONG_HOST,
    AUTH_UNTRUSTED_CLIENT,
    AUTH_NO_CLIENT_CERT
};

#define REQUIRE(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #expr); \
        ERR_print_errors_fp(stderr); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static int rejected;

/* Log completed TLS handshakes and alerts for both client and server. */
static void tls_info(const SSL *ssl, int where, int ret)
{
    const char *side = SSL_is_server(ssl) ? "server" : "client";

    if (where & SSL_CB_HANDSHAKE_DONE) {
        printf("TLS %s: handshake complete (%s, %s)\n",
            side, SSL_get_version(ssl), SSL_get_cipher_name(ssl));
    } else if (where & SSL_CB_ALERT) {
        printf("TLS %s alert: %s: %s\n", side,
            SSL_alert_type_string_long(ret), SSL_alert_desc_string_long(ret));
    }
}

/* Load a certificate or private key from the PKCS#11 STORE. */
static void *store_object(OSSL_LIB_CTX *libctx, const char *uri, int type)
{
    /* Work around missing STORE KEYMGMT fallback (OpenSSL PR #17554) */
    OSSL_STORE_CTX *store = OSSL_STORE_open_ex(uri, libctx, "?provider=pkcs11prov",
        NULL, NULL, NULL, NULL, NULL);
    void *object = NULL;

    REQUIRE(store != NULL);
    REQUIRE(OSSL_STORE_expect(store, type));

    while (!OSSL_STORE_eof(store)) {
        OSSL_STORE_INFO *info = OSSL_STORE_load(store);

        if (info == NULL)
            break;
        if (OSSL_STORE_INFO_get_type(info) == type) {
            if (type == OSSL_STORE_INFO_CERT)
                object = OSSL_STORE_INFO_get1_CERT(info);
            else if (type == OSSL_STORE_INFO_PKEY)
                object = OSSL_STORE_INFO_get1_PKEY(info);
        }
        OSSL_STORE_INFO_free(info);
        if (object != NULL)
            break;
    }

    REQUIRE(OSSL_STORE_close(store));
    REQUIRE(object != NULL);
    return object;
}

/* Intentionally reject the otherwise valid client certificate. */
static int reject_client(int valid, X509_STORE_CTX *store)
{
    if (!valid || X509_STORE_CTX_get_error_depth(store) != 0)
        return valid;
    ++rejected;
    X509_STORE_CTX_set_error(store, X509_V_ERR_APPLICATION_VERIFICATION);
    return 0;
}

/* Generate an independent self-signed TLS server identity in memory. */
static X509 *new_server_certificate(OSSL_LIB_CTX *libctx, EVP_PKEY **key)
{
    EVP_PKEY_CTX *gen = EVP_PKEY_CTX_new_from_name(libctx, "RSA",
        "provider=default");
    X509 *cert = X509_new_ex(libctx, NULL);
    EVP_MD *md;
    X509_NAME *name;
    X509_EXTENSION *san;

    REQUIRE(gen != NULL && cert != NULL);
    REQUIRE(EVP_PKEY_keygen_init(gen) > 0);
    REQUIRE(EVP_PKEY_CTX_set_rsa_keygen_bits(gen, 2048) > 0);
    REQUIRE(EVP_PKEY_generate(gen, key) > 0);
    EVP_PKEY_CTX_free(gen);
    REQUIRE(X509_set_version(cert, 2));
    REQUIRE(ASN1_INTEGER_set(X509_get_serialNumber(cert), 1));
    REQUIRE(X509_gmtime_adj(X509_getm_notBefore(cert), -60) != NULL);
    REQUIRE(X509_gmtime_adj(X509_getm_notAfter(cert), 3600) != NULL);
    REQUIRE(X509_set_pubkey(cert, *key));
    name = X509_NAME_new();
    REQUIRE(name != NULL);
    REQUIRE(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
        (const unsigned char *)"PKCS11 regression server", -1, -1, 0));
    REQUIRE(X509_set_subject_name(cert, name));
    REQUIRE(X509_set_issuer_name(cert, name));
    X509_NAME_free(name);
    san = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name,
        "DNS:" SERVER_NAME);
    REQUIRE(san != NULL);
    REQUIRE(X509_add_ext(cert, san, -1));
    X509_EXTENSION_free(san);
    md = EVP_MD_fetch(libctx, "SHA256", "provider=default");
    REQUIRE(md != NULL);
    REQUIRE(X509_sign(cert, *key, md) > 0);
    EVP_MD_free(md);
    return cert;
}

/* Advance the TLS handshake: complete, retry, or failure. */
static int step(SSL *ssl)
{
    int ret, error;

    if (SSL_is_init_finished(ssl))
        return 1;
    REQUIRE(ERR_peek_error() == 0);
    ret = SSL_do_handshake(ssl);
    if (ret == 1) {
        REQUIRE(ERR_peek_error() == 0);
        return 1;
    }
    error = SSL_get_error(ssl, ret);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
        REQUIRE(ERR_peek_error() == 0);
        return 0;
    }
    return -1;
}

/* Verify mutual authentication or the expected verification failure. */
static void handshake(SSL_CTX *client_ctx, SSL_CTX *server_ctx,
    X509 *expected, enum handshake_case scenario, int version,
    int expected_group)
{
    SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
    BIO *a = NULL, *b = NULL;
    X509 *peer;
    const X509 *own;
    unsigned int iteration;
    SSL *failed = NULL;
    int done = 0;
    char data[8];

    REQUIRE(client != NULL && server != NULL);
    REQUIRE(BIO_new_bio_pair(&a, 0, &b, 0));
    SSL_set_bio(client, a, a);
    SSL_set_bio(server, b, b);
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);
    if (scenario == AUTH_NO_CLIENT_CERT)
        SSL_certs_clear(client);
    SSL_set_hostflags(client, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
#if OPENSSL_VERSION_MAJOR >= 4
    REQUIRE(SSL_set1_dnsname(client, scenario == AUTH_WRONG_HOST ?
        "other.example.test" : SERVER_NAME));
#else
    REQUIRE(SSL_set1_host(client, scenario == AUTH_WRONG_HOST ?
        "other.example.test" : SERVER_NAME));
#endif
    SSL_set_verify(server, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
        scenario == AUTH_REJECT_CLIENT ? reject_client : NULL);
    if (scenario == AUTH_UNTRUSTED_CLIENT) {
        /* Keep the issuer advertisement, but don't trust the CA for this connection. */
        X509_STORE *empty = X509_STORE_new();

        REQUIRE(empty != NULL);
        REQUIRE(SSL_set1_verify_cert_store(server, empty));
        X509_STORE_free(empty);
    }
    rejected = 0;

    for (iteration = 0; iteration < 1000; ++iteration) {
        int c = step(client), s;

        if (c < 0) {
            failed = client;
            break;
        }
        s = step(server);
        if (s < 0) {
            failed = server;
            break;
        }
        if (c == 1 && s == 1) {
            done = 1;
            break;
        }
    }

    if (scenario == AUTH_REJECT_CLIENT) {
        REQUIRE(failed == server && !done && rejected > 0);
        REQUIRE(SSL_get_verify_result(server) ==
            X509_V_ERR_APPLICATION_VERIFICATION);
        ERR_clear_error();
    } else if (scenario == AUTH_WRONG_HOST) {
        REQUIRE(failed == client && !done);
        REQUIRE(SSL_get_verify_result(client) == X509_V_ERR_HOSTNAME_MISMATCH);
        ERR_clear_error();
    } else if (scenario == AUTH_UNTRUSTED_CLIENT) {
        REQUIRE(failed == server && !done);
        REQUIRE(SSL_get_verify_result(server) ==
            X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
        ERR_clear_error();
    } else if (scenario == AUTH_NO_CLIENT_CERT) {
        unsigned long error = ERR_peek_last_error();

        REQUIRE(failed == server && !done);
        REQUIRE(ERR_GET_LIB(error) == ERR_LIB_SSL);
        REQUIRE(ERR_GET_REASON(error) == SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE);
        ERR_clear_error();
    } else {
        REQUIRE(done && failed == NULL);
        REQUIRE(!SSL_session_reused(client));
        REQUIRE(!SSL_session_reused(server));
        REQUIRE(SSL_version(client) == version);
        REQUIRE(SSL_version(server) == version);
        if (expected_group) {
            REQUIRE(SSL_get_negotiated_group(client) == expected_group);
            REQUIRE(SSL_get_negotiated_group(server) == expected_group);
        }
        REQUIRE(SSL_get_verify_result(client) == X509_V_OK);
        REQUIRE(SSL_get_verify_result(server) == X509_V_OK);
        peer = SSL_get1_peer_certificate(server);
        REQUIRE(peer != NULL && X509_cmp(peer, expected) == 0);
        X509_free(peer);
        own = SSL_get_certificate(client);
        REQUIRE(own != NULL && X509_cmp(own, expected) == 0);
        REQUIRE(SSL_write(client, "request", 7) == 7);
        REQUIRE(SSL_read(server, data, sizeof(data)) == 7);
        REQUIRE(memcmp(data, "request", 7) == 0);
        REQUIRE(SSL_write(server, "reply", 5) == 5);
        REQUIRE(SSL_read(client, data, sizeof(data)) == 5);
        REQUIRE(memcmp(data, "reply", 5) == 0);
    }
    SSL_free(client);
    SSL_free(server);
    REQUIRE(ERR_peek_error() == 0);
}

int main(int argc, char **argv)
{
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *def, *pkcs11;
    const OSSL_PROVIDER *key_provider;
    SSL_CTX *client, *server;
    EVP_PKEY *software = NULL, *key;
    X509 *certificate, *server_cert;
    const char *sigalgs = "DEFAULT", *groups = "DEFAULT", *ca_file = NULL;
    int version = TLS1_3_VERSION, expected_group = 0;

    if (argc < 3 || argc > 8) {
        fprintf(stderr, "Usage: %s cert-uri key-uri "
            "[default|isolated [sigalgs|DEFAULT [X25519|P-256|DEFAULT "
            "[1.2|1.3 [client-ca.pem]]]]]\n",
            argv[0]);
        return EXIT_FAILURE;
    }
    if (argc >= 4) {
        REQUIRE(strcmp(argv[3], "default") == 0 ||
            strcmp(argv[3], "isolated") == 0);
        if (strcmp(argv[3], "isolated") == 0) {
            libctx = OSSL_LIB_CTX_new();
            REQUIRE(libctx != NULL);
        }
    }
    if (argc >= 5)
        sigalgs = argv[4];
    if (argc >= 6)
        groups = argv[5];
    if (argc >= 7) {
        REQUIRE(strcmp(argv[6], "1.2") == 0 || strcmp(argv[6], "1.3") == 0);
        if (strcmp(argv[6], "1.2") == 0)
            version = TLS1_2_VERSION;
    }
#ifdef OPENSSL_NO_TLS1_2
    if (version == TLS1_2_VERSION) {
        puts("Skipping test: OpenSSL was built without TLS 1.2.");
        return 77;
    }
#endif
#ifdef OPENSSL_NO_TLS1_3
    if (version == TLS1_3_VERSION) {
        puts("Skipping test: OpenSSL was built without TLS 1.3.");
        return 77;
    }
#endif
    if (argc >= 8)
        ca_file = argv[7];
    REQUIRE(strcmp(groups, "DEFAULT") == 0 ||
        strcmp(groups, "X25519") == 0 || strcmp(groups, "P-256") == 0);
    if (strcmp(groups, "X25519") == 0)
        expected_group = NID_X25519;
    else if (strcmp(groups, "P-256") == 0)
        expected_group = NID_X9_62_prime256v1;

    def = OSSL_PROVIDER_load(libctx, "default");
    pkcs11 = OSSL_PROVIDER_load(libctx, "pkcs11prov");
    REQUIRE(def != NULL && pkcs11 != NULL);

    server_cert = new_server_certificate(libctx, &software);
    client = SSL_CTX_new_ex(libctx, NULL, TLS_client_method());
    server = SSL_CTX_new_ex(libctx, NULL, TLS_server_method());
    REQUIRE(client != NULL && server != NULL);
    SSL_CTX_set_info_callback(client, tls_info);
    SSL_CTX_set_info_callback(server, tls_info);
    REQUIRE(SSL_CTX_use_certificate(server, server_cert));
    REQUIRE(SSL_CTX_use_PrivateKey(server, software));
    REQUIRE(X509_STORE_add_cert(SSL_CTX_get_cert_store(client), server_cert));
    SSL_CTX_set_verify(client, SSL_VERIFY_PEER, NULL);
    REQUIRE(SSL_CTX_set_min_proto_version(client, version));
    REQUIRE(SSL_CTX_set_max_proto_version(client, version));
    REQUIRE(SSL_CTX_set_min_proto_version(server, version));
    REQUIRE(SSL_CTX_set_max_proto_version(server, version));
    if (version == TLS1_2_VERSION) {
        /* Keep ephemeral key exchange, so the negotiated group is exercised. */
        REQUIRE(SSL_CTX_set_cipher_list(client, "ECDHE-RSA-AES128-GCM-SHA256"));
        REQUIRE(SSL_CTX_set_cipher_list(server, "ECDHE-RSA-AES128-GCM-SHA256"));
    }
    if (strcmp(sigalgs, "DEFAULT") != 0)
        REQUIRE(SSL_CTX_set1_client_sigalgs_list(server, sigalgs));
    if (expected_group) {
        REQUIRE(SSL_CTX_set1_groups_list(client, groups));
        REQUIRE(SSL_CTX_set1_groups_list(server, groups));
    }

    certificate = store_object(libctx, argv[1], OSSL_STORE_INFO_CERT);
    key = store_object(libctx, argv[2], OSSL_STORE_INFO_PKEY);
    key_provider = EVP_PKEY_get0_provider(key);
    REQUIRE(key_provider != NULL);
    REQUIRE(strcmp(OSSL_PROVIDER_get0_name(key_provider), "pkcs11prov") == 0);
    REQUIRE(SSL_CTX_use_certificate(client, certificate));
    REQUIRE(SSL_CTX_use_PrivateKey(client, key));
    REQUIRE(SSL_CTX_check_private_key(client));
    /* SSL_CTX must retain its own reference after STORE and key cleanup. */
    EVP_PKEY_free(key);
    if (ca_file != NULL) {
        STACK_OF(X509_NAME) *ca_names;

        REQUIRE(SSL_CTX_load_verify_file(server, ca_file));
        ca_names = SSL_load_client_CA_file_ex(ca_file, libctx, NULL);
        REQUIRE(ca_names != NULL && sk_X509_NAME_num(ca_names) > 0);
        SSL_CTX_set_client_CA_list(server, ca_names);
    } else {
        /* Without a CA file, allow a directly trusted client leaf. */
        REQUIRE(X509_STORE_add_cert(SSL_CTX_get_cert_store(server), certificate));
        REQUIRE(X509_STORE_set_flags(SSL_CTX_get_cert_store(server),
            X509_V_FLAG_PARTIAL_CHAIN));
        REQUIRE(SSL_CTX_add_client_CA(server, certificate));
    }
    REQUIRE(ERR_peek_error() == 0);

    printf("TLS %s: library context: %s, client signature algorithms: %s, groups: %s\n",
        version == TLS1_2_VERSION ? "1.2" : "1.3",
        libctx != NULL ? "isolated" : "default", sigalgs, groups);
    printf("\nTLS: Valid certificates - expect successful handshake\n");
    handshake(client, server, certificate, AUTH_SUCCESS, version, expected_group);
    printf("\nTLS: Server rejects client certificate - expect handshake failure\n");
    handshake(client, server, certificate, AUTH_REJECT_CLIENT, version, expected_group);
    printf("\nTLS: Incorrect server hostname - expect handshake failure\n");
    handshake(client, server, certificate, AUTH_WRONG_HOST, version, expected_group);
    if (ca_file != NULL) {
        printf("\nTLS: Client CA is not trusted - expect handshake failure\n");
        handshake(client, server, certificate, AUTH_UNTRUSTED_CLIENT, version, expected_group);
    }
    printf("\nTLS: No client certificate - expect handshake failure\n");
    handshake(client, server, certificate, AUTH_NO_CLIENT_CERT, version, expected_group);
    printf("\nTLS: Retry after rejection - expect successful handshake\n");
    handshake(client, server, certificate, AUTH_SUCCESS, version, expected_group);

    SSL_CTX_free(client);
    SSL_CTX_free(server);
    X509_free(certificate);
    X509_free(server_cert);
    EVP_PKEY_free(software);
    OSSL_PROVIDER_unload(pkcs11);
    OSSL_PROVIDER_unload(def);
    OSSL_LIB_CTX_free(libctx);
    printf("\nPKCS#11 TLS client authentication passed\n");
    return EXIT_SUCCESS;
}
