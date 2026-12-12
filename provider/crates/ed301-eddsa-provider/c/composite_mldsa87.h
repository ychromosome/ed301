/* SPDX-License-Identifier: Apache-2.0
 * Private Ed301-v2 instantiation of the RFC 10073 combiner. The wire format
 * is not one of that RFC's registered algorithms. Included by the Ed shim
 * for the dedicated composite module only. Never fetch Ed301 recursively.
 */
#ifndef ED301_COMPOSITE_MLDSA87_H
#define ED301_COMPOSITE_MLDSA87_H

#ifdef ED301V2_COMPOSITE_SEED_TAINT_TEST
# include <stdlib.h>
# include <valgrind/memcheck.h>
#endif

#define ML87_NAME "ML-DSA-87"
#define ML87_LABEL "COMPSIG-MLDSA87-Ed301-SHAKE256"
#define ML87_PREFIX "CompositeAlgorithmSignatures2025"
#define ML87_HASH_BYTES 64
#define ML87_FIXED_BYTES (sizeof(ML87_PREFIX ML87_LABEL) - 1)
#define ML87_REP_BYTES (ML87_FIXED_BYTES + 1 + ED301V2_MAX_CONTEXT_BYTES + ML87_HASH_BYTES)

_Static_assert(sizeof(ML87_PREFIX) - 1 == 32 && sizeof(ML87_LABEL) - 1 <= 255,
    "invalid composite domain size");

/* Import ONE component in the provider child libctx. Keep its mirrored
 * properties. Never borrow the outer provider=ed301_mldsa87 query or use
 * the global context. ML-DSA seed import derives the public key. */
static EVP_PKEY *ml87_import(OSSL_LIB_CTX *libctx,
    const unsigned char *bytes, int private_part)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, ML87_NAME, NULL);
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_octet_string(
        private_part ? OSSL_PKEY_PARAM_ML_DSA_SEED : OSSL_PKEY_PARAM_PUB_KEY,
        (void *)bytes, private_part ? ML87_SEED_BYTES : ML87_PUBLIC_BYTES);
    params[1] = OSSL_PARAM_construct_end();
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1
            || EVP_PKEY_fromdata(ctx, &key, private_part
                ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params) != 1
            || !EVP_PKEY_is_a(key, ML87_NAME)
            || EVP_PKEY_get_size(key) != (int)ML87_SIGNATURE_BYTES) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static int ml87_public(EVP_PKEY *key, unsigned char *out)
{
    size_t written = 0;

    return key != NULL && EVP_PKEY_get_octet_string_param(key,
            OSSL_PKEY_PARAM_PUB_KEY, out, ML87_PUBLIC_BYTES, &written) == 1
        && written == ML87_PUBLIC_BYTES;
}

/* The caller has checked the exact outer widths. Construct and check the
 * ML half before the atomic Rust import. No fallible work follows it. */
static int composite_import(ED301V2_KEY *key, const unsigned char *priv,
    const unsigned char *pub, int set_encoded)
{
    const ED301V2_SIGNATURE_RUST_API *rust = key->provider->rust;
    unsigned char derived[ML87_PUBLIC_BYTES];
    int has_private = rust->key_has(key->inner, 1, 0) == 1;
    int has_public = rust->key_has(key->inner, 0, 1) == 1;
    const unsigned char *seed = priv != NULL ? priv : has_private ? key->ml_seed : NULL;
    EVP_PKEY *candidate;
    int ok;

    if ((priv == NULL && pub == NULL) || (set_encoded && (priv != NULL || pub == NULL)))
        return 0;
    candidate = ml87_import(key->provider->libctx, seed != NULL ? seed : pub, seed != NULL);
    ok = ml87_public(candidate, derived);
    if (!ok || (pub != NULL && CRYPTO_memcmp(derived, pub, sizeof(derived)) != 0)
            || (set_encoded && has_public
                && CRYPTO_memcmp(key->ml_public, derived, sizeof(derived)) != 0))
        goto failed;

    if (set_encoded) {
        if (rust->key_set_encoded_public(key->inner, pub + ML87_PUBLIC_BYTES,
                ED301_COMPONENT_PUBLIC) != 1)
            goto failed;
    } else if (rust->key_import(key->inner,
                   priv != NULL ? priv + ML87_SEED_BYTES : NULL,
                   priv != NULL ? ED301_COMPONENT_SEED : 0,
                   pub != NULL ? pub + ML87_PUBLIC_BYTES : NULL,
                   pub != NULL ? ED301_COMPONENT_PUBLIC : 0) != 1) {
        goto failed;
    }
    if (priv != NULL) {
        EVP_PKEY_free(key->ml_private);
        key->ml_private = candidate;
        candidate = NULL;
        memcpy(key->ml_seed, priv, ML87_SEED_BYTES);
#ifdef ED301V2_COMPOSITE_SEED_TAINT_TEST
        /* Focused O-5 test only. Mark the retained copy after native import. */
        if (getenv("ED301_TEST_TAINT_ML_SEED") != NULL)
            (void)VALGRIND_MAKE_MEM_UNDEFINED(key->ml_seed, ML87_SEED_BYTES);
#endif
    }
    EVP_PKEY_free(candidate);
    memcpy(key->ml_public, derived, sizeof(derived));
    return 1;
failed:
    EVP_PKEY_free(candidate);
    return 0;
}

static int composite_validate(const ED301V2_KEY *key, int priv, int pub)
{
    EVP_PKEY *component;
    unsigned char derived[ML87_PUBLIC_BYTES];
    int ok;

    if (!priv && !pub)
        return 1;
    component = ml87_import(key->provider->libctx,
        priv ? key->ml_seed : key->ml_public, priv);
    ok = ml87_public(component, derived)
        && (!pub || CRYPTO_memcmp(derived, key->ml_public, sizeof(derived)) == 0);
    EVP_PKEY_free(component);
    return ok;
}

/* A signature operation holds a snapshot, not an alias of mutable KEYMGMT
 * state. Verification imports public bytes only. */
static int composite_bind(ED301V2_SIGNATURE_CONTEXT *sig,
    const ED301V2_KEY *key, int signing)
{
    if (signing) {
        if (key->ml_private == NULL || EVP_PKEY_up_ref(key->ml_private) != 1)
            return 0;
        sig->ml_key = key->ml_private;
    } else {
        sig->ml_key = ml87_import(sig->provider->libctx, key->ml_public, 0);
    }
    return sig->ml_key != NULL;
}

static int composite_representative(const ED301V2_SIGNATURE_CONTEXT *sig,
    const unsigned char *msg, size_t length, unsigned char *out, size_t *written)
{
    EVP_MD *hash;
    EVP_MD_CTX *ctx;
    size_t off = ML87_FIXED_BYTES;
    int ok;

    if ((msg == NULL && length != 0) || length > (size_t)INTPTR_MAX
            || sig->application_length > ED301V2_MAX_CONTEXT_BYTES
            || (sig->tls && sig->application_length != 0))
        return 0;
    memcpy(out, ML87_PREFIX ML87_LABEL, off);
    out[off++] = (unsigned char)sig->application_length;
    memcpy(out + off, sig->application_context, sig->application_length);
    off += sig->application_length;
    hash = EVP_MD_fetch(sig->provider->libctx, "SHAKE256", NULL);
    ctx = EVP_MD_CTX_new();
    ok = ctx != NULL && hash != NULL
        && EVP_DigestInit_ex2(ctx, hash, NULL) == 1
        && (length == 0 || EVP_DigestUpdate(ctx, msg, length) == 1)
        && EVP_DigestFinalXOF(ctx, out + off, ML87_HASH_BYTES) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(hash);
    if (ok)
        *written = off + ML87_HASH_BYTES;
    return ok;
}

/* Application context belongs to M' only. The pure ML-DSA component
 * receives the profile label; the Ed301 operation keeps the empty context.
 * No external digest, randomized-mode override or provider switch. */
static int composite_operation(const ED301V2_SIGNATURE_CONTEXT *sig,
    const unsigned char *msg, size_t length, unsigned char *sign_out,
    const unsigned char *verify_in)
{
    unsigned char rep[ML87_REP_BYTES];
    unsigned char staged[ED301V2_SIGNATURE_BYTES];
    size_t rep_len = 0, ml_len = ML87_SIGNATURE_BYTES;
    EVP_MD_CTX *ctx = NULL;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
            (void *)ML87_LABEL, sizeof(ML87_LABEL) - 1),
        OSSL_PARAM_END
    };
    int result = -1;

    if (sig->ml_key == NULL
            || !composite_representative(sig, msg, length, rep, &rep_len)
            || (ctx = EVP_MD_CTX_new()) == NULL)
        goto done;
    if (sign_out != NULL) {
        if (EVP_DigestSignInit_ex(ctx, NULL, NULL, sig->provider->libctx,
                NULL, sig->ml_key, params) != 1
                || EVP_DigestSign(ctx, staged, &ml_len, rep, rep_len) != 1
                || ml_len != ML87_SIGNATURE_BYTES
                || sig->provider->rust->signature_sign(sig->inner, rep, rep_len,
                    staged + ML87_SIGNATURE_BYTES, ED301_COMPONENT_SIGNATURE) != 1)
            goto done;
        memcpy(sign_out, staged, sizeof(staged));
        result = 1;
    } else if (verify_in != NULL
            && EVP_DigestVerifyInit_ex(ctx, NULL, NULL, sig->provider->libctx,
                NULL, sig->ml_key, params) == 1) {
        result = EVP_DigestVerify(ctx, verify_in, ML87_SIGNATURE_BYTES, rep, rep_len);
        if (result == 1)
            result = sig->provider->rust->signature_verify(sig->inner, rep, rep_len,
                verify_in + ML87_SIGNATURE_BYTES, ED301_COMPONENT_SIGNATURE);
    }
done:
    EVP_MD_CTX_free(ctx);
    OPENSSL_cleanse(staged, sizeof(staged));
    OPENSSL_cleanse(rep, sizeof(rep));
    return result;
}
#endif
