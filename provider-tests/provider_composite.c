/* SPDX-License-Identifier: Apache-2.0
 * Application-level conformance checks, using ephemeral composite keys only.
 * Exercise EVP plus the same strict file boundary as the standalone profiles.
 */
#include <openssl/encoder.h>
#include <openssl/ssl.h>

#include "harness_common.h"
#include "parallel_key.h"
#include "reinit_contract.h"
#include "strict_pki.h"
#include "v2_file_boundary.h"

static const unsigned char message[] = { 'E', 0x00, 0xff, '3', '0', '1' };

static void test_usage(void)
{
    static const char *const values[] = {
        "digitalSignature", "nonRepudiation", "keyCertSign,cRLSign",
        "keyAgreement", "digitalSignature,keyEncipherment", "dataEncipherment",
        "digitalSignature,encipherOnly", "digitalSignature,decipherOnly"
    };
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        X509 *cert = X509_new();
        X509_EXTENSION *usage = X509V3_EXT_conf_nid(NULL, NULL, NID_key_usage, values[i]);
        int ok = cert != NULL && ed301_composite_key_usage_ok(cert)
            && usage != NULL && X509_add_ext(cert, usage, -1) == 1;
        ED301V2_CHECK(ok && ed301_composite_key_usage_ok(cert) == (i < 3),
            "RFC 10073 keyUsage: %s", values[i]);
        if (i == 0)
            ED301V2_CHECK(ok && X509_add_ext(cert, usage, -1) == 1
                    && !ed301_composite_key_usage_ok(cert), "duplicate keyUsage rejected");
        X509_EXTENSION_free(usage);
        X509_free(cert);
    }
}

static void test_codec(OSSL_LIB_CTX *libctx, EVP_PKEY *key, int pub, const char *format)
{
    OSSL_ENCODER_CTX *encoder = OSSL_ENCODER_CTX_new_for_pkey(key,
        pub ? EVP_PKEY_PUBLIC_KEY : EVP_PKEY_KEYPAIR, format,
        pub ? "SubjectPublicKeyInfo" : "PrivateKeyInfo", ED301V2_PROP);
    unsigned char *encoded = NULL;
    size_t n = 0;
    EVP_PKEY *decoded = NULL;
    int ok = encoder != NULL && OSSL_ENCODER_to_data(encoder, &encoded, &n) == 1
        && n != 0 && (strcmp(format, "DER") != 0
            || n == (pub ? ED301V2_SPKI_DER_BYTES : ED301V2_PKCS8_DER_BYTES));
    if (ok)
        decoded = ed301v2_keyfile_decode(libctx, encoded, n, format, pub, NULL, 0);
    ED301V2_CHECK(decoded != NULL && EVP_PKEY_eq(decoded, key) == 1,
        "%s %s complete file round-trip", format, pub ? "public" : "private");
    if (ok) {
        unsigned char *extra = OPENSSL_zalloc(n + 1);
        if (extra != NULL)
            memcpy(extra, encoded, n);
        ED301V2_CHECK(extra != NULL
                && !ed301v2_keyfile_preflight(libctx, extra, n + 1, format, pub, NULL, 0),
            "trailing byte rejected by file policy");
        OPENSSL_clear_free(extra, n + 1);
        if (strcmp(format, "DER") == 0) {
            ED301V2_CHECK(!ed301v2_keyfile_preflight(libctx, encoded, n - 1, format, pub, NULL, 0),
                "DER missing final byte rejected");
            encoded[pub ? 18 : 19] ^= 1;
            ED301V2_CHECK(!ed301v2_keyfile_preflight(libctx, encoded, n, format, pub, NULL, 0),
                "foreign OID rejected");
        }
    }
    ERR_clear_error();
    OPENSSL_clear_free(encoded, n);
    OSSL_ENCODER_CTX_free(encoder);
    EVP_PKEY_free(decoded);
}

static int with_context(OSSL_LIB_CTX *libctx, EVP_PKEY *key, unsigned char *context,
    size_t ctxlen, unsigned char *signature, int signing)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, ctxlen),
        OSSL_PARAM_END
    };
    size_t n = ED301V2_SIG_BYTES;
    int ok;

    if (signing)
        ok = ctx != NULL && EVP_DigestSignInit_ex(ctx, NULL, NULL, libctx, ED301V2_PROP, key, params) == 1
            && EVP_DigestSign(ctx, signature, &n, message, sizeof(message)) == 1
            && n == ED301V2_SIG_BYTES;
    else
        ok = ctx != NULL && EVP_DigestVerifyInit_ex(ctx, NULL, NULL, libctx, ED301V2_PROP, key, params) == 1
            && EVP_DigestVerify(ctx, signature, n, message, sizeof(message)) == 1;
    EVP_MD_CTX_free(ctx);
    ERR_clear_error();
    return ok;
}

static void test_components(OSSL_LIB_CTX *libctx, EVP_PKEY *key, EVP_PKEY *other)
{
    unsigned char priv[ED301V2_SEED_BYTES] = { 0 };
    unsigned char pub[ED301V2_PUB_BYTES] = { 0 }, alt[ED301V2_PUB_BYTES] = { 0 };
    unsigned char sig[ED301V2_SIG_BYTES + 1] = { 0 }, ctx[256];
    const size_t positions[] = { 0, 4626, 4627, 4702 };
    size_t privlen = sizeof(priv), publen = sizeof(pub), altlen = sizeof(alt);
    EVP_PKEY *vk = NULL, *copy = EVP_PKEY_dup(key), *restored = NULL;
    EVP_PKEY_CTX *check = EVP_PKEY_CTX_new_from_pkey(libctx, key, ED301V2_PROP);
    int ok = EVP_PKEY_get_raw_private_key(key, priv, &privlen) == 1
        && privlen == sizeof(priv)
        && EVP_PKEY_get_raw_public_key(key, pub, &publen) == 1 && publen == sizeof(pub)
        && EVP_PKEY_get_raw_public_key(other, alt, &altlen) == 1 && altlen == sizeof(alt);
    ED301V2_CHECK(ok && EVP_PKEY_get_size(key) == (int)ED301V2_SIG_BYTES
            && memcmp(pub, alt, 2592) != 0 && memcmp(pub + 2592, alt + 2592, 38) != 0,
        "distinct composite key generation, exact widths");
    ED301V2_CHECK(check != NULL && EVP_PKEY_check(check) == 1
            && EVP_PKEY_public_check(check) == 1 && EVP_PKEY_pairwise_check(check) == 1,
        "EVP key checks");
    if (!ok)
        goto done;
    vk = ed301v2_key_from_public(libctx, pub, sizeof(pub));
    restored = ed301v2_key_from_seed(libctx, priv);
    ED301V2_CHECK(copy != NULL && restored != NULL && vk != NULL
            && EVP_PKEY_eq(copy, vk) == 1 && EVP_PKEY_eq(restored, key) == 1
            && EVP_PKEY_eq(other, key) == 0, "selection, duplication and seed derivation");
    if (copy == NULL || restored == NULL || vk == NULL)
        goto done;
    for (size_t i = 0; i < 2; ++i) {
        size_t off = i ? 2592 : 0, len = i ? 38 : 2592;
        unsigned char mixed[ED301V2_PUB_BYTES];
        EVP_PKEY *inconsistent, *different;

        memcpy(mixed, pub, sizeof(mixed));
        memcpy(mixed + off, alt + off, len);
        inconsistent = ed301v2_key_from_params(libctx, EVP_PKEY_KEYPAIR,
            priv, sizeof(priv), mixed, sizeof(mixed));
        different = ed301v2_key_from_public(libctx, mixed, sizeof(mixed));
        ED301V2_CHECK(inconsistent == NULL && different != NULL
                && EVP_PKEY_eq(different, key) == 0,
            "both public components must match the private pair (%zu)", i);
        ED301V2_CHECK(EVP_PKEY_set1_encoded_public_key(copy, mixed, sizeof(mixed)) != 1
                && EVP_PKEY_eq(copy, key) == 1, "failed update preserves both halves");
        EVP_PKEY_free(inconsistent);
        EVP_PKEY_free(different);
        ERR_clear_error();
    }
    ED301V2_CHECK(!ed301v2_digest_sign(libctx, vk, message, sizeof(message), sig),
        "public-only snapshot cannot sign");
    ERR_clear_error();
    ok = ed301v2_digest_sign(libctx, restored, message, sizeof(message), sig);
    ED301V2_CHECK(ok && ed301v2_digest_verify(libctx, vk, message, sizeof(message),
            sig, ED301V2_SIG_BYTES), "two-component one-shot verification");
    if (!ok)
        goto done;
    {
        unsigned char reversed[ED301V2_SIG_BYTES];
        memcpy(reversed, sig + 4627, 76);
        memcpy(reversed + 76, sig, 4627);
        ED301V2_CHECK(!ed301v2_digest_verify(libctx, vk, message,
                sizeof(message), reversed, sizeof(reversed)),
            "reversed component order is not a composite signature");
        ERR_clear_error();
    }
    for (size_t i = 0; i < sizeof(positions) / sizeof(positions[0]); ++i) {
        sig[positions[i]] ^= 1;
        ED301V2_CHECK(!ed301v2_digest_verify(libctx, vk, message, sizeof(message),
                sig, ED301V2_SIG_BYTES), "component byte %zu is bound", positions[i]);
        sig[positions[i]] ^= 1;
        ERR_clear_error();
    }
    ED301V2_CHECK(!ed301v2_digest_verify(libctx, vk, message, sizeof(message), sig, 4627)
            && !ed301v2_digest_verify(libctx, vk, message, sizeof(message), sig + 4627, 76)
            && !ed301v2_digest_verify(libctx, vk, message, sizeof(message), sig, sizeof(sig) - 2)
            && !ed301v2_digest_verify(libctx, vk, message, sizeof(message), sig, sizeof(sig)),
        "no partial signature, truncation or trailing data");
    ERR_clear_error();
    for (size_t i = 0; i < sizeof(ctx); ++i)
        ctx[i] = (unsigned char)i;
    ED301V2_CHECK(with_context(libctx, copy, ctx, 255, sig, 1)
            && with_context(libctx, vk, ctx, 255, sig, 0)
            && !with_context(libctx, vk, ctx, 254, sig, 0)
            && !with_context(libctx, vk, ctx, 256, sig, 0)
            && !with_context(libctx, copy, ctx, 256, sig, 1), "binary outer context 255/256");
done:
    OPENSSL_cleanse(priv, sizeof(priv));
    EVP_PKEY_CTX_free(check);
    EVP_PKEY_free(copy);
    EVP_PKEY_free(vk);
    EVP_PKEY_free(restored);
}

static void test_evp(OSSL_LIB_CTX *libctx, EVP_PKEY *key)
{
    unsigned char context[] = { 0, 'c', 255 }, recovered[sizeof(context)] = { 0 };
    OSSL_PARAM set[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, sizeof(context)),
        OSSL_PARAM_END
    };
    OSSL_PARAM get[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, recovered, sizeof(recovered)),
        OSSL_PARAM_END
    };
    unsigned char sig[ED301V2_SIG_BYTES], saved[sizeof(sig)];
    EVP_PKEY_CTX *sign = EVP_PKEY_CTX_new_from_pkey(libctx, key, ED301V2_PROP);
    EVP_PKEY_CTX *verify = EVP_PKEY_CTX_new_from_pkey(libctx, key, ED301V2_PROP);
    EVP_PKEY_CTX *copy = NULL;
    size_t n = 0;
    int ok = sign != NULL && verify != NULL
        && ed301v2_sign_message_init(libctx, sign, set)
        && ed301v2_verify_message_init(libctx, verify, set)
        && EVP_PKEY_sign(sign, NULL, &n, message, 0) == 1 && n == sizeof(sig);
    ED301V2_CHECK(ok, "EVP message init and exact size query");
    if (!ok)
        goto done;
    copy = EVP_PKEY_CTX_dup(sign);
    EVP_PKEY_CTX_free(sign);
    sign = NULL;
    ok = copy != NULL && EVP_PKEY_CTX_get_params(copy, get) == 1
        && get[0].return_size == sizeof(context)
        && CRYPTO_memcmp(context, recovered, sizeof(context)) == 0;
    ED301V2_CHECK(ok, "duplicated operation preserves the binary application context");
    if (!ok)
        goto done;
    memset(sig, 0xa5, sizeof(sig));
    memcpy(saved, sig, sizeof(sig));
    n = sizeof(sig);
    ED301V2_CHECK(EVP_PKEY_sign(verify, sig, &n, message, sizeof(message)) != 1
            && CRYPTO_memcmp(sig, saved, sizeof(sig)) == 0,
        "verification context cannot emit any signature bytes");
    ERR_clear_error();
    n = sizeof(sig) - 1;
    ED301V2_CHECK(EVP_PKEY_sign(copy, sig, &n, message, 0) != 1
            && CRYPTO_memcmp(sig, saved, sizeof(sig)) == 0,
        "short output publishes neither component");
    ERR_clear_error();
    n = sizeof(sig);
    ED301V2_CHECK(EVP_PKEY_sign(copy, sig, &n, message, 0) == 1 && n == sizeof(sig)
            && EVP_PKEY_verify(verify, sig, n, message, 0) == 1,
        "empty message and signing snapshot after original context free");
    static const char *const forbidden[] = {
        OSSL_SIGNATURE_PARAM_DETERMINISTIC, OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING,
        OSSL_SIGNATURE_PARAM_MU, OSSL_SIGNATURE_PARAM_TEST_ENTROPY
    };
    for (size_t i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); ++i) {
        int value = 1;
        OSSL_PARAM override[] = {
            OSSL_PARAM_int(forbidden[i], &value), OSSL_PARAM_END
        };
        ED301V2_CHECK(EVP_PKEY_CTX_set_params(copy, override) != 1,
            "component controls cannot be set on the composite: %s", forbidden[i]);
        ERR_clear_error();
    }
done:
    EVP_PKEY_CTX_free(sign);
    EVP_PKEY_CTX_free(copy);
    EVP_PKEY_CTX_free(verify);
}

static void test_tls_context(OSSL_LIB_CTX *libctx, EVP_PKEY *key)
{
    unsigned char byte = 0x7f;
    int version = TLS1_3_VERSION;
    OSSL_PARAM tls[] = {
        OSSL_PARAM_int("tls-version", &version), OSSL_PARAM_END
    };
    OSSL_PARAM outer[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, &byte, 1),
        OSSL_PARAM_END
    };
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, ED301V2_PROP);
    int ready = ctx != NULL && ed301v2_sign_message_init(libctx, ctx, NULL);
    ERR_clear_error();
#if OPENSSL_VERSION_MAJOR >= 4
    ED301V2_CHECK(ready && EVP_PKEY_CTX_set_params(ctx, tls) == 1,
        "TLS 1.3 metadata selects an empty outer context");
    ERR_clear_error();
    int rejected = ready && EVP_PKEY_CTX_set_params(ctx, outer) != 1;
    const char *why = NULL;
    unsigned long code = ERR_get_error_all(NULL, NULL, NULL, &why, NULL);
    ED301V2_CHECK(rejected && code != 0 && why != NULL
            && strstr(why, "empty outer context") != NULL,
        "nonempty TLS context has a specific provider diagnostic");
#else
    ED301V2_CHECK(ready && EVP_PKEY_CTX_set_params(ctx, tls) != 1,
        "OpenSSL 3 has no provider TLS version metadata contract");
    ED301V2_CHECK(ready && EVP_PKEY_CTX_set_params(ctx, outer) == 1,
        "ordinary OpenSSL 3 signing still allows an application context");
#endif
    ERR_clear_error();
    EVP_PKEY_CTX_free(ctx);
}

/* Each worker owns its operation contexts. Only the fifth worker duplicates
 * the signing key, uses the duplicate, and drops it on every round. */
static int composite_parallel_round(const LIFECYCLE_WORKER *worker, int round)
{
    unsigned char input[] = { 'H', 0, (unsigned char)worker->index, (unsigned char)round };
    unsigned char sig[ED301V2_SIG_BYTES];
    EVP_PKEY *copy = NULL, *signing = worker->shared_key;
    int ok;

    if (worker->index == LIFECYCLE_SIGNERS) {
        copy = EVP_PKEY_dup(signing);
        signing = copy;
    }
    ok = signing != NULL
        && ed301v2_digest_sign(worker->libctx, signing, input, sizeof(input), sig)
        && ed301v2_digest_verify(worker->libctx, worker->public_key,
            input, sizeof(input), sig, sizeof(sig));
    EVP_PKEY_free(copy);
    return ok;
}

/* A rejected update is atomic, unlike a failed operation reinitialization. */
static int retains_context(EVP_PKEY_CTX *ctx)
{
    unsigned char a[] = { 'A', 0x00, 0xff }, invalid[256] = { 0 };
    unsigned char readback[sizeof(a)] = { 0 };
    OSSL_PARAM set[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, a, sizeof(a)),
        OSSL_PARAM_END
    };
    OSSL_PARAM rejected[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, invalid, sizeof(invalid)),
        OSSL_PARAM_END
    };
    OSSL_PARAM get[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, readback, sizeof(readback)),
        OSSL_PARAM_END
    };

    if (EVP_PKEY_CTX_set_params(ctx, set) != 1
            || EVP_PKEY_CTX_set_params(ctx, rejected) != 0)
        return 0;
    ERR_clear_error();
    return EVP_PKEY_CTX_get_params(ctx, get) == 1
        && get[0].return_size == sizeof(a) && memcmp(a, readback, sizeof(a)) == 0;
}

static void test_context_update(OSSL_LIB_CTX *libctx, EVP_PKEY *key)
{
    unsigned char pub[ED301V2_PUB_BYTES], sig[ED301V2_SIG_BYTES];
    size_t publen = sizeof(pub), siglen = sizeof(sig);
    EVP_PKEY_CTX *s = EVP_PKEY_CTX_new_from_pkey(libctx, key, ED301V2_PROP);
    EVP_PKEY_CTX *v = EVP_PKEY_CTX_new_from_pkey(libctx, key, ED301V2_PROP);
    int ok = s != NULL && ed301v2_sign_message_init(libctx, s, NULL)
        && retains_context(s)
        && EVP_PKEY_sign(s, sig, &siglen, message, sizeof(message)) == 1
        && siglen == sizeof(sig);
    ED301V2_CHECK(ok, "signing retains the original context after a rejected update");
    ok = ok && v != NULL && ed301v2_verify_message_init(libctx, v, NULL)
        && retains_context(v)
        && EVP_PKEY_verify(v, sig, siglen, message, sizeof(message)) == 1;
    ED301V2_CHECK(ok, "verification retains the original context after a rejected update");
    if (ok && getenv("ED301_TEST_EXPORT_CONTEXT") != NULL
            && EVP_PKEY_get_raw_public_key(key, pub, &publen) == 1 && publen == sizeof(pub)) {
        fputs("COMPOSITE_CONTEXT ", stdout);
        ed301v2_print_hex(stdout, pub, publen);
        fputc(' ', stdout);
        ed301v2_print_hex(stdout, message, sizeof(message));
        fputc(' ', stdout);
        ed301v2_print_hex(stdout, sig, siglen);
        fputc('\n', stdout);
    }
    EVP_PKEY_CTX_free(v);
    EVP_PKEY_CTX_free(s);
}

static void test_key_ownership(OSSL_LIB_CTX *libctx)
{
    unsigned char pub[ED301V2_PUB_BYTES], sig[ED301V2_SIG_BYTES];
    size_t publen = sizeof(pub), siglen = sizeof(sig);
    EVP_PKEY *key = ed301v2_keygen(libctx);
    EVP_PKEY *copy = key != NULL ? EVP_PKEY_dup(key) : NULL;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new(), *snapshot = NULL;
    int ok = key != NULL && copy != NULL && ctx != NULL
        && EVP_PKEY_get_raw_public_key(key, pub, &publen) == 1 && publen == sizeof(pub)
        && EVP_DigestSignInit_ex(ctx, NULL, NULL, libctx, ED301V2_PROP, key, NULL) == 1
        && (snapshot = EVP_MD_CTX_dup(ctx)) != NULL;
    EVP_PKEY *verify = ok ? ed301v2_key_from_public(libctx, pub, publen) : NULL;

    ED301V2_CHECK(verify != NULL && lifecycle_parallel_shared_key(
            libctx, key, verify, composite_parallel_round),
        "%d shared signers and one duplicate owner, %d rounds with public verification",
        LIFECYCLE_SIGNERS, LIFECYCLE_THREAD_ROUNDS);
    EVP_PKEY_free(verify);
    EVP_PKEY_free(key);
    EVP_MD_CTX_free(ctx);
    ED301V2_CHECK(ok && ed301v2_digest_sign(libctx, copy, message, sizeof(message), sig)
            && ed301v2_triple_accepts(libctx, pub, publen, message, sizeof(message),
                sig, sizeof(sig)), "private duplicate survives freeing the original");
    EVP_PKEY_free(copy);
    ED301V2_CHECK(ok && EVP_DigestSign(snapshot, sig, &siglen, message, sizeof(message)) == 1
            && siglen == sizeof(sig)
            && ed301v2_triple_accepts(libctx, pub, publen, message, sizeof(message),
                sig, siglen), "operation snapshot retains both components");
    EVP_MD_CTX_free(snapshot);
}

static void test_nested_selection(OSSL_LIB_CTX *libctx, EVP_PKEY *source)
{
    unsigned char pub[ED301V2_PUB_BYTES];
    unsigned char sig[ED301V2_SIG_BYTES];
    size_t siglen = sizeof(sig);
    size_t publen = sizeof(pub);
    EVP_PKEY *blocked = NULL, *restored = NULL;
    EVP_PKEY_CTX *outer = NULL, *ml = NULL;
    EVP_MD_CTX *sign = EVP_MD_CTX_new();
    EVP_MD *shake = NULL;

    /* No global property change. Exclude the nested provider only in this
     * private test libctx, then require a fresh import after restoring it. */
    int ready = sign != NULL
        && EVP_DigestSignInit_ex(sign, NULL, NULL, libctx, ED301V2_PROP, source, NULL) == 1
        && EVP_PKEY_get_raw_public_key(source, pub, &publen) == 1
        && publen == sizeof(pub) && EVP_set_default_properties(libctx, ED301V2_PROP) == 1;
    if (ready) {
        outer = EVP_PKEY_CTX_new_from_name(libctx, ED301V2_ALG, NULL);
        ml = EVP_PKEY_CTX_new_from_name(libctx, "ML-DSA-87", NULL);
        blocked = ed301v2_key_from_public(libctx, pub, publen);
        shake = EVP_MD_fetch(libctx, "SHAKE256", NULL);
    }
    ED301V2_CHECK(ready && outer != NULL && ml == NULL && blocked == NULL,
        "nested ML-DSA import respects mirrored provider selection");
    ERR_clear_error();
    /* A pre-bound key does not pin the representative's SHAKE256 fetch. */
    ED301V2_CHECK(ready && shake == NULL
            && EVP_DigestSign(sign, sig, &siglen, message, sizeof(message)) == 0
            && siglen == 0 && ERR_peek_error() != 0,
        "signing cannot continue with the nested algorithms excluded");
    ERR_clear_error();
    if (EVP_set_default_properties(libctx, NULL) == 1 && ready)
        restored = ed301v2_key_from_public(libctx, pub, publen);
    ED301V2_CHECK(restored != NULL && EVP_PKEY_eq(source, restored) == 1
            && ed301v2_digest_sign(libctx, source, message, sizeof(message), sig)
            && ed301v2_digest_verify(libctx, restored, message, sizeof(message), sig, sizeof(sig)),
        "new operations succeed after restoring the private context");
    EVP_MD_free(shake);
    EVP_MD_CTX_free(sign);
    EVP_PKEY_CTX_free(ml);
    EVP_PKEY_CTX_free(outer);
    EVP_PKEY_free(blocked);
    EVP_PKEY_free(restored);
}

int main(void)
{
    ED301V2_REQUIRE_RUNTIME_BINDING();
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    OSSL_PROVIDER *deflt = NULL;
    OSSL_PROVIDER *mod = libctx == NULL ? NULL : ed301v2_load(libctx, &deflt);
    EVP_PKEY *key = mod == NULL ? NULL : ed301v2_keygen(libctx);
    EVP_PKEY *other = mod == NULL ? NULL : ed301v2_keygen(libctx);
    ED301V2_CHECK(key != NULL && other != NULL, "composite EVP keys");
    if (key != NULL && other != NULL) {
        test_usage();
        test_components(libctx, key, other);
        test_evp(libctx, key);
        test_tls_context(libctx, key);
        check_reinit_contract(libctx, key);
        test_context_update(libctx, key);
        test_key_ownership(libctx);
        test_nested_selection(libctx, key);
        for (int pub = 0; pub <= 1; pub++) {
            test_codec(libctx, key, pub, "DER");
            test_codec(libctx, key, pub, "PEM");
        }
    }
    EVP_PKEY_free(key);
    EVP_PKEY_free(other);
    OSSL_PROVIDER_unload(mod);
    OSSL_PROVIDER_unload(deflt);
    OSSL_LIB_CTX_free(libctx);
    return ed301v2_summary("provider_composite");
}
