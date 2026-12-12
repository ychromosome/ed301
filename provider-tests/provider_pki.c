/*
 * Acceptance section 4 (PKI): CSR generation and verification, self-signed
 * certificate, CA-signed leaf chain, corrupted-signature rejection, all
 * through public OpenSSL interfaces with the project-assigned,
 * parameterless AlgorithmIdentifier.  The providers are loaded into
 * one private library context, including context-bound X509/CSR/CRL
 * allocations and DER/PEM reparsing. No v2 provider is loaded globally.
 */

#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <time.h>

#include "harness_common.h"
#include "pki_fixtures.h"
#include "strict_pki.h"
#include "vectors.h"

static OSSL_LIB_CTX *pki_libctx;

static X509_NAME *make_name(const char *common_name)
{
    X509_NAME *name = X509_NAME_new();

    if (name == NULL
            || X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
                (const unsigned char *)"Ed301-EdDSA-v2 experiment "
                    "(test-only)", -1, -1, 0) != 1
            || X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                (const unsigned char *)common_name, -1, -1, 0) != 1) {
        X509_NAME_free(name);
        return NULL;
    }
    return name;
}

static X509 *make_cert_with_digest(
    const char *subject_cn,
    X509 *issuer,
    EVP_PKEY *subject_key,
    EVP_PKEY *issuer_key,
    int is_ca,
    long serial,
    const char *ca_constraints,
    const EVP_MD *digest)
{
    X509 *cert = X509_new_ex(pki_libctx, NULL);
    X509_NAME *subject = make_name(subject_cn);
    int ok = 0;

    if (cert == NULL || subject == NULL)
        goto done;
    if (X509_set_version(cert, X509_VERSION_3) != 1
            || ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) != 1
            || X509_gmtime_adj(X509_getm_notBefore(cert), 0) == NULL
            || X509_gmtime_adj(X509_getm_notAfter(cert), 3600) == NULL
            || X509_set_subject_name(cert, subject) != 1
            || X509_set_issuer_name(cert,
                issuer != NULL ? X509_get_subject_name(issuer) : subject) != 1
            || X509_set_pubkey(cert, subject_key) != 1)
        goto done;
    if (is_ca) {
        if (!fixture_extension(cert, issuer, NID_basic_constraints,
                ca_constraints != NULL
                    ? ca_constraints : "critical,CA:TRUE")
                || !fixture_extension(cert, issuer, NID_key_usage,
                    "critical,keyCertSign,cRLSign"))
            goto done;
    } else {
        if (!fixture_extension(cert, issuer, NID_basic_constraints,
                "critical,CA:FALSE")
                || !fixture_extension(cert, issuer, NID_key_usage,
                    "critical,digitalSignature"))
            goto done;
    }
    if (!fixture_key_ids(cert, issuer) || X509_sign(cert, issuer_key, digest) <= 0)
        goto done;
    ok = 1;

done:
    X509_NAME_free(subject);
    if (!ok) {
        X509_free(cert);
        return NULL;
    }
    return cert;
}

static X509 *make_cert(
    const char *subject_cn,
    X509 *issuer,
    EVP_PKEY *subject_key,
    EVP_PKEY *issuer_key,
    int is_ca,
    long serial)
{
    return make_cert_with_digest(subject_cn, issuer, subject_key,
        issuer_key, is_ca, serial, NULL, NULL);
}

static int algor_negative_controls(void)
{
    X509_ALGOR *wrong = X509_ALGOR_new();
    X509_ALGOR *with_null = X509_ALGOR_new();
    X509_ALGOR *missing = X509_ALGOR_new();
    ASN1_OBJECT *target = OBJ_txt2obj(ED301V2_OID_TEXT, 1);
    ASN1_OBJECT *foreign = OBJ_txt2obj("1.3.101.112", 1);
    int ok = wrong != NULL && with_null != NULL && missing != NULL
        && target != NULL && foreign != NULL;

    if (ok) {
        X509_ALGOR_set0(wrong, foreign, V_ASN1_UNDEF, NULL);
        foreign = NULL;
        X509_ALGOR_set0(with_null, target, V_ASN1_NULL, NULL);
        target = NULL;
        ok = !ed301v2_pki_algorithm_is_exact(wrong)
            && !ed301v2_pki_algorithm_is_exact(with_null)
            && !ed301v2_pki_algorithm_is_exact(missing);
    }
    ASN1_OBJECT_free(target);
    ASN1_OBJECT_free(foreign);
    X509_ALGOR_free(wrong);
    X509_ALGOR_free(with_null);
    X509_ALGOR_free(missing);
    return ok;
}

static X509_REQ *reparse_request_der(const X509_REQ *request)
{
    unsigned char *der = NULL;
    const unsigned char *cursor;
    X509_REQ *parsed = NULL;
    int length = request == NULL ? -1 : i2d_X509_REQ(request, &der);

    if (length > 0 && der != NULL) {
        cursor = der;
        parsed = X509_REQ_new_ex(pki_libctx, NULL);
        if (parsed == NULL || d2i_X509_REQ(&parsed, &cursor, length) == NULL
                || cursor != der + length) {
            X509_REQ_free(parsed);
            parsed = NULL;
        }
    }
    OPENSSL_free(der);
    return parsed;
}

static X509_REQ *reparse_request_pem(const X509_REQ *request)
{
    BIO *bio = BIO_new(BIO_s_mem());
    X509_REQ *parsed = NULL;

    if (bio != NULL && request != NULL
            && PEM_write_bio_X509_REQ(bio, request) == 1) {
        parsed = X509_REQ_new_ex(pki_libctx, NULL);
        if (parsed != NULL
                && PEM_read_bio_X509_REQ(bio, &parsed, NULL, NULL) == NULL) {
            X509_REQ_free(parsed);
            parsed = NULL;
        }
    }
    BIO_free(bio);
    return parsed;
}

static X509 *reparse_certificate_der(const X509 *certificate)
{
    unsigned char *der = NULL;
    const unsigned char *cursor;
    X509 *parsed = NULL;
    int length = certificate == NULL ? -1 : i2d_X509(certificate, &der);

    if (length > 0 && der != NULL) {
        cursor = der;
        parsed = X509_new_ex(pki_libctx, NULL);
        if (parsed == NULL || d2i_X509(&parsed, &cursor, length) == NULL
                || cursor != der + length) {
            X509_free(parsed);
            parsed = NULL;
        }
    }
    OPENSSL_free(der);
    return parsed;
}

static X509 *reparse_certificate_pem(const X509 *certificate)
{
    BIO *bio = BIO_new(BIO_s_mem());
    X509 *parsed = NULL;

    if (bio != NULL && certificate != NULL
            && PEM_write_bio_X509(bio, certificate) == 1) {
        parsed = X509_new_ex(pki_libctx, NULL);
        if (parsed != NULL
                && PEM_read_bio_X509(bio, &parsed, NULL, NULL) == NULL) {
            X509_free(parsed);
            parsed = NULL;
        }
    }
    BIO_free(bio);
    return parsed;
}

static EVP_PKEY *make_ec_key(void)
{
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_name(
        pki_libctx, "EC", "provider=default");
    EVP_PKEY *key = NULL;

    if (context == NULL || EVP_PKEY_keygen_init(context) != 1
            || EVP_PKEY_CTX_set_group_name(context, "prime256v1") != 1
            || EVP_PKEY_generate(context, &key) != 1) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(context);
    return key;
}

static int verify_direct_chain(X509 *trust_anchor, X509 *leaf)
{
    X509_STORE *store = X509_STORE_new();
    X509_STORE_CTX *context = X509_STORE_CTX_new_ex(pki_libctx, NULL);
    int ok = store != NULL && context != NULL
        && X509_STORE_add_cert(store, trust_anchor) == 1
        && X509_STORE_CTX_init(context, store, leaf, NULL) == 1
        && X509_verify_cert(context) == 1;

    X509_STORE_CTX_free(context);
    X509_STORE_free(store);
    ERR_clear_error();
    return ok;
}

/* This fixture issues exactly one CRL per fresh intermediate. */
static int add_crl_extensions(X509_CRL *crl, X509 *issuer)
{
    X509V3_CTX ctx;
    ASN1_INTEGER *number = ASN1_INTEGER_new();
    X509_EXTENSION *aki;
    int ok;

    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, NULL, NULL, crl, 0);
    aki = X509V3_EXT_nconf_nid(NULL, &ctx, NID_authority_key_identifier, "keyid:always");
    ok = aki != NULL && X509_CRL_add_ext(crl, aki, -1) == 1
        && number != NULL && ASN1_INTEGER_set(number, 1) == 1
        && X509_CRL_add1_ext_i2d(crl, NID_crl_number, number, 0, X509V3_ADD_DEFAULT) == 1;
    X509_EXTENSION_free(aki);
    ASN1_INTEGER_free(number);
    return ok;
}

static int valid_crl_issuer(X509 *issuer)
{
    /* RFC 10007 §4: for v3, absence of keyUsage is not permission. */
    return issuer != NULL && X509_get_version(issuer) == X509_VERSION_3
        && X509_get_ext_by_NID(issuer, NID_key_usage, -1) >= 0
        && (X509_get_key_usage(issuer) & KU_CRL_SIGN) != 0;
}

static int crl_ids_match(X509_CRL *crl, X509 *issuer)
{
    AUTHORITY_KEYID *aki = X509_CRL_get_ext_d2i(crl, NID_authority_key_identifier, NULL, NULL);
    ASN1_INTEGER *number = X509_CRL_get_ext_d2i(crl, NID_crl_number, NULL, NULL);
    const ASN1_OCTET_STRING *ski = X509_get0_subject_key_id(issuer);
    int ok = aki != NULL && aki->keyid != NULL && ski != NULL
        && ASN1_OCTET_STRING_cmp(aki->keyid, ski) == 0
        && number != NULL && ASN1_INTEGER_get(number) == 1;

    AUTHORITY_KEYID_free(aki);
    ASN1_INTEGER_free(number);
    return ok;
}

static X509_CRL *make_crl(
    X509 *issuer,
    EVP_PKEY *issuer_key,
    X509 *revoked_certificate)
{
    X509_CRL *crl = X509_CRL_new_ex(pki_libctx, NULL);
    X509_REVOKED *revoked = X509_REVOKED_new();
    ASN1_INTEGER *serial = revoked_certificate == NULL ? NULL
        : ASN1_INTEGER_dup(X509_get0_serialNumber(revoked_certificate));
    ASN1_TIME *last_update = ASN1_TIME_adj(NULL, time(NULL), 0, -60);
    ASN1_TIME *next_update = ASN1_TIME_adj(NULL, time(NULL), 0, 3600);
    ASN1_TIME *revocation_time = ASN1_TIME_adj(NULL, time(NULL), 0, -30);
    int ok = crl != NULL && revoked != NULL && serial != NULL
        && last_update != NULL && next_update != NULL
        && revocation_time != NULL;

    if (ok)
        ok = X509_CRL_set_version(crl, X509_CRL_VERSION_2) == 1
            && X509_CRL_set_issuer_name(
                crl, X509_get_subject_name(issuer)) == 1
            && X509_CRL_set1_lastUpdate(crl, last_update) == 1
            && X509_CRL_set1_nextUpdate(crl, next_update) == 1
            && X509_REVOKED_set_serialNumber(revoked, serial) == 1
            && X509_REVOKED_set_revocationDate(
                revoked, revocation_time) == 1
            && X509_CRL_add0_revoked(crl, revoked) == 1;
    if (ok) {
        revoked = NULL;
        ok = add_crl_extensions(crl, issuer)
            && X509_CRL_sort(crl) == 1
            && X509_CRL_sign(crl, issuer_key, NULL) > 0;
    }
    ASN1_TIME_free(revocation_time);
    ASN1_TIME_free(next_update);
    ASN1_TIME_free(last_update);
    ASN1_INTEGER_free(serial);
    X509_REVOKED_free(revoked);
    if (!ok) {
        X509_CRL_free(crl);
        crl = NULL;
    }
    return crl;
}

static int verify_intermediate_chain(
    X509 *root,
    X509 *intermediate,
    X509 *leaf,
    X509_CRL *crl,
    int expect_revoked)
{
    X509_STORE *store = X509_STORE_new();
    X509_STORE_CTX *context = X509_STORE_CTX_new_ex(pki_libctx, NULL);
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    int verify_result = -1;
    int verify_error = X509_V_OK;
    int ok = store != NULL && context != NULL && untrusted != NULL
        && sk_X509_push(untrusted, intermediate) > 0
        && X509_STORE_add_cert(store, root) == 1
        && X509_STORE_set_flags(store, X509_V_FLAG_X509_STRICT) == 1;

    if (ok && crl != NULL)
        ok = valid_crl_issuer(intermediate)
            && X509_STORE_add_crl(store, crl) == 1
            && X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK) == 1;
    if (ok && X509_STORE_CTX_init(
            context, store, leaf, untrusted) == 1) {
        verify_result = X509_verify_cert(context);
        verify_error = X509_STORE_CTX_get_error(context);
    } else {
        ok = 0;
    }
    if (ok) {
        ok = expect_revoked
            ? verify_result == 0 && verify_error == X509_V_ERR_CERT_REVOKED
            : verify_result == 1;
    }
    sk_X509_free(untrusted);
    X509_STORE_CTX_free(context);
    X509_STORE_free(store);
    ERR_clear_error();
    return ok;
}

int main(void)
{
    ED301V2_REQUIRE_RUNTIME_BINDING();
    pki_libctx = OSSL_LIB_CTX_new();
    if (pki_libctx == NULL)
        return 1;
    OSSL_PROVIDER *deflt = NULL;
    OSSL_PROVIDER *v1;
    ed301v2_property = ED301V2_PKI_PROP;
    v1 = ed301v2_load_named(pki_libctx, &deflt, ED301V2_PKI_PROVIDER);
    EVP_PKEY *ca_key = ed301v2_keygen(pki_libctx);
    EVP_PKEY *intermediate_key = ed301v2_keygen(pki_libctx);
    EVP_PKEY *leaf_key = ed301v2_keygen(pki_libctx);

    ED301V2_CHECK(deflt != NULL && v1 != NULL,
        "providers in the private context");
    ED301V2_CHECK(ca_key != NULL && intermediate_key != NULL
            && leaf_key != NULL, "test keys");
    if (ca_key == NULL || intermediate_key == NULL || leaf_key == NULL)
        goto cleanup;

    /*
     * D5 (project OID registry and provider PKI contract): the numeric OID
     * resolves byte-exactly to its no-digest signature identifier.
     */
    {
        int nid = OBJ_txt2nid(ED301V2_OID_TEXT);
        int signature_nid = NID_undef;
        char oid_text[96] = { 0 };

        ED301V2_CHECK(nid != NID_undef
                && OBJ_obj2txt(oid_text, sizeof(oid_text),
                    OBJ_nid2obj(nid), 1) == (int)strlen(ED301V2_OID_TEXT)
                && strcmp(oid_text, ED301V2_OID_TEXT) == 0,
            "D5 project OID is registered byte-exactly");
        ED301V2_CHECK(OBJ_find_sigid_by_algs(&signature_nid, NID_undef,
                nid) == 1 && signature_nid == nid,
            "sigid maps the algorithm to itself with no digest");
        ED301V2_CHECK(algor_negative_controls(),
            "wrong, NULL-parameter and missing AlgorithmIdentifiers fail "
            "the application precheck");
    }

    /*
     * P5 (provider PKI contract; OpenSSL test/x509_req_test.c pattern):
     * create, verify, DER/PEM reparse and negatively mutate an Ed301 CSR.
     */
    {
        X509_REQ *req = X509_REQ_new_ex(pki_libctx, NULL);
        X509_NAME *subject = make_name("Ed301-EdDSA-v2 CSR (test-only)");

        ED301V2_CHECK(req != NULL && subject != NULL
                && X509_REQ_set_version(req, 0) == 1
                && X509_REQ_set_subject_name(req, subject) == 1
                && X509_REQ_set_pubkey(req, leaf_key) == 1
                && X509_REQ_sign(req, leaf_key, NULL) > 0,
            "CSR creation and signing");
        ED301V2_CHECK(req != NULL && ed301v2_pki_verify_request(req, leaf_key),
            "strict CSR wrapper enforces identifiers and verifies");

        if (req != NULL) {
            X509_REQ *der_copy = reparse_request_der(req);
            X509_REQ *pem_copy = reparse_request_pem(req);

            ED301V2_CHECK(der_copy != NULL
                    && ed301v2_pki_verify_request(der_copy, leaf_key),
                "CSR DER reparse round trip preserves the exact profile");
            ED301V2_CHECK(pem_copy != NULL
                    && ed301v2_pki_verify_request(pem_copy, leaf_key),
                "CSR PEM reparse round trip preserves the exact profile");
            X509_REQ_free(der_copy);
            X509_REQ_free(pem_copy);
        }

        if (req != NULL) {
            const ASN1_BIT_STRING *signature = NULL;
            const X509_ALGOR *algorithm = NULL;

            X509_REQ_get0_signature(req, &signature, &algorithm);
            ED301V2_CHECK(signature != NULL
                    && ed301v2_bit_string_length(signature) == ED301V2_SIG_BYTES,
                "CSR carries exactly one profile-sized signature");
            if (algorithm != NULL) {
                char oid_text[96] = { 0 };

                OBJ_obj2txt(oid_text, sizeof(oid_text),
                    algorithm->algorithm, 1);
                ED301V2_CHECK(strcmp(oid_text, ED301V2_OID_TEXT) == 0,
                    "CSR AlgorithmIdentifier is the ephemeral test OID "
                    "(%s)", oid_text);
                ED301V2_CHECK(algorithm->parameter == NULL,
                    "CSR AlgorithmIdentifier is parameterless");
            }
            if (signature != NULL
                    && ed301v2_bit_string_length(signature) > 0) {
                /* Corrupt one signature byte in place. */
                unsigned char *bytes =
                    (unsigned char *)ASN1_STRING_get0_data(signature);

                bytes[0] ^= 1;
                ED301V2_CHECK(!ed301v2_pki_verify_request(req, leaf_key),
                    "strict CSR wrapper rejects a corrupted signature");
                ERR_clear_error();
                bytes[0] ^= 1;
            }

            /*
             * X.509 AlgorithmIdentifier parameters are parsed by libcrypto
             * and are not passed to the signature provider.  A strict
             * application therefore checks them before ordinary verify.
             */
            {
                X509_REQ *mutated = reparse_request_der(req);
                const ASN1_BIT_STRING *mutated_signature = NULL;
                const X509_ALGOR *mutated_outer = NULL;
                int ordinary_verify = -1;

                if (mutated != NULL) {
                    X509_REQ_get0_signature(mutated, &mutated_signature,
                        &mutated_outer);
                    if (mutated_outer != NULL)
                        X509_ALGOR_set0((X509_ALGOR *)mutated_outer,
                            OBJ_txt2obj(ED301V2_OID_TEXT, 1),
                            V_ASN1_NULL, NULL);
                    ordinary_verify = X509_REQ_verify(mutated, leaf_key);
                }
                ED301V2_CHECK(mutated != NULL
                        && !ed301v2_pki_verify_request(mutated, leaf_key),
                    "strict CSR wrapper rejects NULL parameters");
                printf("ordinary CSR verify without precheck: %d "
                    "(outside provider enforcement)\n", ordinary_verify);
                ERR_clear_error();
                X509_REQ_free(mutated);
            }

            /* Public API mutations of the signature and embedded SPKI. */
            {
                X509_REQ *mutated = reparse_request_der(req);
                const ASN1_BIT_STRING *mutated_signature = NULL;
                unsigned char shortened[ED301V2_SIG_BYTES - 1];
                int set_ok = 0;

                if (mutated != NULL) {
                    X509_REQ_get0_signature(
                        mutated, &mutated_signature, NULL);
                    if (mutated_signature != NULL
                            && ed301v2_bit_string_length(mutated_signature)
                                == ED301V2_SIG_BYTES) {
                        memcpy(shortened,
                            ASN1_STRING_get0_data(mutated_signature),
                            sizeof(shortened));
                        set_ok = ed301v2_bit_string_set(
                            (ASN1_BIT_STRING *)mutated_signature,
                            shortened, sizeof(shortened));
                    }
                }
                ED301V2_CHECK(mutated != NULL && set_ok == 1
                        && !ed301v2_pki_verify_request(mutated, leaf_key),
                    "strict CSR wrapper rejects a 75-byte signature BIT "
                    "STRING");
                ERR_clear_error();
                X509_REQ_free(mutated);
            }

            {
                X509_REQ *mutated = reparse_request_der(req);
                X509_PUBKEY *public_key = mutated == NULL ? NULL
                    : X509_REQ_get_X509_PUBKEY(mutated);
                ASN1_OBJECT *object = NULL;
                const unsigned char *key_bytes = NULL;
                int key_length = 0;
                X509_ALGOR *algorithm = NULL;
                int set_ok = public_key != NULL
                    && X509_PUBKEY_get0_param(&object, &key_bytes,
                        &key_length, &algorithm, public_key) == 1
                    && algorithm != NULL
                    && X509_ALGOR_set0(algorithm,
                        OBJ_txt2obj("1.3.101.112", 1),
                        V_ASN1_UNDEF, NULL) == 1;

                ED301V2_CHECK(mutated != NULL && set_ok
                        && !ed301v2_pki_verify_request(mutated, leaf_key),
                    "strict CSR wrapper rejects a foreign embedded SPKI "
                    "algorithm");
                ERR_clear_error();
                X509_REQ_free(mutated);
            }

            {
                X509_REQ *mutated = reparse_request_der(req);
                X509_PUBKEY *public_key = mutated == NULL ? NULL
                    : X509_REQ_get_X509_PUBKEY(mutated);
                ASN1_OBJECT *object = NULL;
                const unsigned char *key_bytes = NULL;
                int key_length = 0;
                X509_ALGOR *algorithm = NULL;
                unsigned char *short_key = NULL;
                ASN1_OBJECT *target = NULL;
                int set_ok = 0;

                if (public_key != NULL
                        && X509_PUBKEY_get0_param(&object, &key_bytes,
                            &key_length, &algorithm, public_key) == 1
                        && key_bytes != NULL
                        && key_length == (int)ED301V2_PUB_BYTES) {
                    short_key = OPENSSL_memdup(
                        key_bytes, ED301V2_PUB_BYTES - 1);
                    target = OBJ_txt2obj(ED301V2_OID_TEXT, 1);
                    if (short_key != NULL && target != NULL
                            && X509_PUBKEY_set0_param(public_key, target,
                                V_ASN1_UNDEF, NULL, short_key,
                                (int)ED301V2_PUB_BYTES - 1) == 1) {
                        target = NULL;
                        short_key = NULL;
                        set_ok = 1;
                    }
                }
                ED301V2_CHECK(mutated != NULL && set_ok
                        && !ed301v2_pki_verify_request(mutated, leaf_key),
                    "strict CSR wrapper rejects a 37-byte SPKI key");
                ASN1_OBJECT_free(target);
                OPENSSL_free(short_key);
                ERR_clear_error();
                X509_REQ_free(mutated);
            }
        }
        X509_NAME_free(subject);
        X509_REQ_free(req);
    }

    /*
     * P1/P2 (provider PKI contract; OpenSSL test/x509_test.c and
     * test/verify_extra_test.c patterns):
     * self-signed DER round trip and direct Ed301 CA -> Ed301 leaf chain.
     */
    {
        X509 *ca_cert = make_cert("Ed301-EdDSA-v2 test CA", NULL, ca_key,
            ca_key, 1, 1);
        X509 *leaf_cert = NULL;

        ED301V2_CHECK(ca_cert != NULL, "self-signed CA certificate");
        ED301V2_CHECK(ca_cert != NULL
                && ed301v2_pki_verify_certificate(ca_cert, ca_key),
            "strict certificate wrapper verifies the self-signed CA");
        if (ca_cert != NULL) {
            X509 *der_copy = reparse_certificate_der(ca_cert);

            ED301V2_CHECK(der_copy != NULL
                    && ed301v2_pki_verify_certificate(der_copy, ca_key),
                "P1 self-signed Ed301 certificate DER round trip verifies");
            X509_free(der_copy);
        }

        if (ca_cert != NULL) {
            leaf_cert = make_cert("Ed301-EdDSA-v2 test leaf",
                ca_cert, leaf_key, ca_key, 0, 2);
            ED301V2_CHECK(leaf_cert != NULL, "CA-signed leaf certificate");
            ED301V2_CHECK(ed301v2_pki_certificate_is_exact(leaf_cert),
                "leaf identifiers are exact before chain validation");
            if (leaf_cert != NULL) {
                X509 *der_copy = reparse_certificate_der(leaf_cert);
                X509 *pem_copy = reparse_certificate_pem(leaf_cert);

                ED301V2_CHECK(der_copy != NULL
                        && ed301v2_pki_verify_certificate(der_copy, ca_key),
                    "certificate DER reparse round trip preserves the "
                    "exact profile");
                ED301V2_CHECK(pem_copy != NULL
                        && ed301v2_pki_verify_certificate(pem_copy, ca_key),
                    "certificate PEM reparse round trip preserves the "
                    "exact profile");
                X509_free(der_copy);
                X509_free(pem_copy);
            }
        }

        if (ca_cert != NULL && leaf_cert != NULL) {
            X509_STORE *store = X509_STORE_new();
            X509_STORE_CTX *store_ctx = X509_STORE_CTX_new_ex(pki_libctx, NULL);

            ED301V2_CHECK(store != NULL && store_ctx != NULL
                    && X509_STORE_add_cert(store, ca_cert) == 1
                    && X509_STORE_CTX_init(store_ctx, store, leaf_cert,
                        NULL) == 1
                    && ed301v2_pki_verify_two_certificate_chain(
                        store_ctx, leaf_cert, ca_cert),
                "P2 strict Ed301 CA-to-Ed301 leaf store verification");
            X509_STORE_CTX_free(store_ctx);

            /* Corrupt the leaf signature: chain must fail. */
            {
                const ASN1_BIT_STRING *signature = NULL;
                const X509_ALGOR *algorithm = NULL;
                X509_STORE_CTX *bad_ctx = X509_STORE_CTX_new_ex(pki_libctx, NULL);

                X509_get0_signature(&signature, &algorithm, leaf_cert);
                if (signature != NULL
                        && ed301v2_bit_string_length(signature) > 10) {
                    unsigned char *bytes = (unsigned char *)
                        ASN1_STRING_get0_data(signature);

                    bytes[10] ^= 1;
                    ED301V2_CHECK(bad_ctx != NULL
                            && X509_STORE_CTX_init(bad_ctx, store,
                                leaf_cert, NULL) == 1
                            && !ed301v2_pki_verify_two_certificate_chain(
                                bad_ctx, leaf_cert, ca_cert),
                        "strict chain wrapper rejects a corrupted leaf");
                    ERR_clear_error();
                    bytes[10] ^= 1;
                }
                X509_STORE_CTX_free(bad_ctx);
            }

            /* Wrong-key verification fails. */
            ED301V2_CHECK(!ed301v2_pki_verify_certificate(leaf_cert, leaf_key),
                "strict certificate wrapper rejects the wrong key");
            ERR_clear_error();

            /*
             * P4 (X.509 signed-TBS contract; OpenSSL test/x509_test.c
             * verification pattern):
             * mutate a semantic TBS field through its public setter while
             * leaving the signature untouched.
             */
            {
                X509 *mutated = reparse_certificate_der(leaf_cert);
                ASN1_INTEGER *serial = ASN1_INTEGER_new();
                unsigned char *tbs = NULL;
                int set_ok = serial != NULL
                    && ASN1_INTEGER_set(serial, 999) == 1
                    && mutated != NULL
                    && X509_set_serialNumber(mutated, serial) == 1
                    && i2d_re_X509_tbs(mutated, &tbs) > 0;

                ED301V2_CHECK(set_ok
                        && !ed301v2_pki_verify_certificate(mutated, ca_key),
                    "P4 TBS serial mutation invalidates certificate "
                    "verification");
                ASN1_INTEGER_free(serial);
                OPENSSL_free(tbs);
                ERR_clear_error();
                X509_free(mutated);
            }

            {
                X509 *mutated = reparse_certificate_der(leaf_cert);
                const X509_ALGOR *inner = mutated == NULL ? NULL
                    : X509_get0_tbs_sigalg(mutated);
                int set_ok = inner != NULL
                    && X509_ALGOR_set0((X509_ALGOR *)inner,
                        OBJ_txt2obj("1.3.101.112", 1),
                        V_ASN1_UNDEF, NULL) == 1;

                ED301V2_CHECK(mutated != NULL && set_ok
                        && !ed301v2_pki_verify_certificate(mutated, ca_key),
                    "strict certificate wrapper rejects an inner/outer "
                    "signature-algorithm mismatch");
                ERR_clear_error();
                X509_free(mutated);
            }

            {
                X509 *mutated = reparse_certificate_der(leaf_cert);
                const ASN1_BIT_STRING *mutated_signature = NULL;
                const X509_ALGOR *mutated_outer = NULL;
                int ordinary_verify = -1;

                if (mutated != NULL) {
                    X509_get0_signature(&mutated_signature,
                        &mutated_outer, mutated);
                    if (mutated_outer != NULL)
                        X509_ALGOR_set0((X509_ALGOR *)mutated_outer,
                            OBJ_txt2obj(ED301V2_OID_TEXT, 1),
                            V_ASN1_NULL, NULL);
                    ordinary_verify = X509_verify(mutated, ca_key);
                }
                ED301V2_CHECK(mutated != NULL
                        && !ed301v2_pki_verify_certificate(mutated, ca_key),
                    "strict certificate wrapper rejects NULL parameters");
                printf("ordinary X509 verify without precheck: %d "
                    "(outside provider enforcement)\n", ordinary_verify);
                ERR_clear_error();
                X509_free(mutated);
            }

            X509_STORE_free(store);
        }

        /*
         * P3 (provider interoperability contract; OpenSSL
         * test/verify_extra_test.c store pattern): both direct
         * cross-algorithm chains use generic X509 validation.  They are
         * intentionally outside the all-Ed301 strict profile predicate.
         */
        if (ca_cert != NULL) {
            EVP_PKEY *ec_ca_key = make_ec_key();
            EVP_PKEY *ec_leaf_key = make_ec_key();
            X509 *ec_ca_cert = ec_ca_key == NULL ? NULL
                : make_cert_with_digest("classic ECDSA test CA", NULL,
                    ec_ca_key, ec_ca_key, 1, 101, NULL, EVP_sha256());
            X509 *ecdsa_to_ed_leaf = ec_ca_cert == NULL ? NULL
                : make_cert_with_digest("Ed301 under ECDSA",
                    ec_ca_cert, leaf_key,
                    ec_ca_key, 0, 102, NULL, EVP_sha256());
            X509 *ed_to_ecdsa_leaf = ec_leaf_key == NULL ? NULL
                : make_cert("ECDSA under Ed301",
                    ca_cert, ec_leaf_key,
                    ca_key, 0, 103);

            ED301V2_CHECK(ec_ca_cert != NULL && ecdsa_to_ed_leaf != NULL
                    && ed301v2_pki_public_key_is_exact(
                        X509_get_X509_PUBKEY(ecdsa_to_ed_leaf))
                    && !ed301v2_pki_certificate_is_exact(ecdsa_to_ed_leaf)
                    && verify_direct_chain(ec_ca_cert, ecdsa_to_ed_leaf),
                "P3 classic ECDSA CA-to-Ed301 leaf verifies generically");
            ED301V2_CHECK(ed_to_ecdsa_leaf != NULL
                    && !ed301v2_pki_public_key_is_exact(
                        X509_get_X509_PUBKEY(ed_to_ecdsa_leaf))
                    && !ed301v2_pki_certificate_is_exact(ed_to_ecdsa_leaf)
                    && verify_direct_chain(ca_cert, ed_to_ecdsa_leaf),
                "P3 Ed301 CA-to-classic ECDSA leaf verifies generically");

            X509_free(ed_to_ecdsa_leaf);
            X509_free(ecdsa_to_ed_leaf);
            X509_free(ec_ca_cert);
            EVP_PKEY_free(ec_leaf_key);
            EVP_PKEY_free(ec_ca_key);
        }
        X509_free(leaf_cert);
        X509_free(ca_cert);
    }

    /* Root -> intermediate -> leaf, plus the RFC 5280 CRL boundary. */
    {
        X509 *root = make_cert_with_digest("Ed301 root CA", NULL, ca_key,
            ca_key, 1, 201, "critical,CA:TRUE,pathlen:1", NULL);
        X509 *intermediate = root == NULL ? NULL
            : make_cert_with_digest("Ed301 intermediate CA",
                root, intermediate_key, ca_key,
                1, 202, "critical,CA:TRUE,pathlen:0", NULL);
        X509 *revoked_leaf = intermediate == NULL ? NULL
            : make_cert("Ed301 revoked leaf",
                intermediate, leaf_key,
                intermediate_key, 0, 203);
        X509 *valid_leaf = intermediate == NULL ? NULL
            : make_cert("Ed301 valid leaf",
                intermediate, leaf_key,
                intermediate_key, 0, 204);
        X509_CRL *crl = revoked_leaf == NULL ? NULL
            : make_crl(intermediate, intermediate_key, revoked_leaf);
        X509 *bad_intermediate = intermediate == NULL ? NULL
            : reparse_certificate_der(intermediate);
        X509_CRL *bad_crl = NULL;

        /* Keep the negative control bound to the private context. A
         * generic duplicate may otherwise lose its provider association. */
        if (crl != NULL) {
            unsigned char *der = NULL;
            int length = i2d_X509_CRL(crl, &der);
            const unsigned char *cursor = der;

            bad_crl = X509_CRL_new_ex(pki_libctx, NULL);
            if (length <= 0 || bad_crl == NULL
                    || d2i_X509_CRL(&bad_crl, &cursor, length) == NULL
                    || cursor != der + length) {
                X509_CRL_free(bad_crl);
                bad_crl = NULL;
            }
            OPENSSL_free(der);
        }

        ED301V2_CHECK(root != NULL && intermediate != NULL && valid_leaf != NULL
                && X509_get0_subject_key_id(root) != NULL
                && X509_get0_subject_key_id(intermediate) != NULL
                && X509_get0_authority_key_id(intermediate) != NULL
                && X509_get0_authority_key_id(valid_leaf) != NULL
                && ASN1_OCTET_STRING_cmp(X509_get0_subject_key_id(root),
                    X509_get0_authority_key_id(intermediate)) == 0
                && ASN1_OCTET_STRING_cmp(X509_get0_subject_key_id(intermediate),
                    X509_get0_authority_key_id(valid_leaf)) == 0,
            "RFC 5280 issuer identifiers match both links");
        ED301V2_CHECK(root != NULL && intermediate != NULL
                && revoked_leaf != NULL && valid_leaf != NULL
                && ed301v2_pki_certificate_is_exact(root)
                && ed301v2_pki_certificate_is_exact(intermediate)
                && ed301v2_pki_certificate_is_exact(revoked_leaf)
                && verify_intermediate_chain(
                    root, intermediate, revoked_leaf, NULL, 0),
            "three-level Ed301 root/intermediate/leaf chain verifies");
        ED301V2_CHECK(root != NULL && revoked_leaf != NULL
                && !verify_direct_chain(root, revoked_leaf),
            "three-level chain rejects a missing intermediate");
        ED301V2_CHECK(root != NULL && revoked_leaf != NULL
                && !verify_intermediate_chain(
                    root, root, revoked_leaf, NULL, 0),
            "three-level chain rejects the wrong intermediate");

        if (bad_intermediate != NULL) {
            const ASN1_BIT_STRING *signature = NULL;
            const X509_ALGOR *algorithm = NULL;

            X509_get0_signature(
                &signature, &algorithm, bad_intermediate);
            if (signature != NULL
                    && ed301v2_bit_string_length(signature) > 10)
                ((unsigned char *)ASN1_STRING_get0_data(signature))[10] ^= 1;
        }
        ED301V2_CHECK(root != NULL && bad_intermediate != NULL
                && revoked_leaf != NULL
                && !verify_intermediate_chain(
                    root, bad_intermediate, revoked_leaf, NULL, 0),
            "three-level chain rejects a corrupted intermediate");

        X509 *no_usage = X509_new_ex(pki_libctx, NULL);
        ED301V2_CHECK(no_usage != NULL && X509_set_version(no_usage, X509_VERSION_3) == 1
                && !valid_crl_issuer(no_usage) && valid_leaf != NULL
                && !valid_crl_issuer(valid_leaf) && valid_crl_issuer(intermediate),
            "v3 CRL issuer requires keyUsage with cRLSign");
        X509_free(no_usage);
        ED301V2_CHECK(bad_crl != NULL && intermediate != NULL
                && crl_ids_match(bad_crl, intermediate),
            "reparsed CRL carries its issuer key identifier and number");
        ED301V2_CHECK(crl != NULL && intermediate != NULL
                && ed301v2_pki_crl_is_exact(crl)
                && X509_CRL_verify(crl, intermediate_key) == 1,
            "Ed301 intermediate CRL has exact identifiers and verifies");
        ED301V2_CHECK(root != NULL && intermediate != NULL
                && valid_leaf != NULL && crl != NULL
                && verify_intermediate_chain(
                    root, intermediate, valid_leaf, crl, 0),
            "non-revoked Ed301 leaf passes CRL checking");
        ED301V2_CHECK(root != NULL && intermediate != NULL
                && revoked_leaf != NULL && crl != NULL
                && verify_intermediate_chain(
                    root, intermediate, revoked_leaf, crl, 1),
            "revoked Ed301 leaf fails with CERT_REVOKED");

        ED301V2_CHECK(bad_crl != NULL
                && ed301v2_pki_crl_is_exact(bad_crl)
                && X509_CRL_verify(bad_crl, intermediate_key) == 1,
            "private-context reparsed CRL verifies before signature corruption");
        if (bad_crl != NULL) {
            const ASN1_BIT_STRING *signature = NULL;
            const X509_ALGOR *algorithm = NULL;

            X509_CRL_get0_signature(bad_crl, &signature, &algorithm);
            if (signature != NULL
                    && ed301v2_bit_string_length(signature) > 10)
                ((unsigned char *)ASN1_STRING_get0_data(signature))[10] ^= 1;
        }
        ED301V2_CHECK(bad_crl != NULL
                && X509_CRL_verify(bad_crl, intermediate_key) != 1,
            "corrupted Ed301 CRL signature is rejected");
        ERR_clear_error();

        X509_CRL_free(bad_crl);
        X509_free(bad_intermediate);
        X509_CRL_free(crl);
        X509_free(valid_leaf);
        X509_free(revoked_leaf);
        X509_free(intermediate);
        X509_free(root);
    }

cleanup:
    ED301V2_CHECK(OSSL_PROVIDER_available(NULL, ED301V2_PKI_PROVIDER) == 0,
        "v2 PKI provider was never loaded into the default context");
    EVP_PKEY_free(ca_key);
    EVP_PKEY_free(intermediate_key);
    EVP_PKEY_free(leaf_key);
    OSSL_PROVIDER_unload(v1);
    OSSL_PROVIDER_unload(deflt);
    OSSL_LIB_CTX_free(pki_libctx);
    pki_libctx = NULL;
    return ed301v2_summary("provider_pki");
}
