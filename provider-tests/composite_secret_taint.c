/* SPDX-License-Identifier: Apache-2.0
 * Focused Memcheck lane for the C-owned composite ML-DSA seed. Test keys only.
 * The provider's test-only build marks its retained 32-byte seed AFTER the
 * nested OpenSSL key import, keeping that implementation outside this lane.
 */
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/encoder.h>
#include <openssl/pem.h>
#include <openssl/provider.h>

#include <valgrind/memcheck.h>
#include <valgrind/valgrind.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static int expected_vbits(const unsigned char *value, size_t length, int tainted)
{
    unsigned char bits[70] = { 0 };
    size_t index;

    if (length != sizeof(bits) || VALGRIND_GET_VBITS(value, bits, length) != 1)
        return 0;
    for (index = 0; index < length; index++) {
        unsigned char expected = tainted && index < 32 ? 0xff : 0;
        if (bits[index] != expected)
            return 0;
    }
    return 1;
}

static int all_defined(const unsigned char *value, size_t length)
{
    unsigned char bits[4703] = { 0 };
    size_t index;

    if (length > sizeof(bits) || VALGRIND_GET_VBITS(value, bits, length) != 1)
        return 0;
    for (index = 0; index < length; index++)
        if (bits[index] != 0)
            return 0;
    return 1;
}

static int sign_and_verify(OSSL_LIB_CTX *libctx, EVP_PKEY *private_key,
    EVP_PKEY *public_key, unsigned char variant)
{
    static const unsigned char message_prefix[] = "Composite O5 taint fixture";
    unsigned char message[sizeof(message_prefix) + 1];
    unsigned char signature[4703];
    size_t written = sizeof(signature);
    EVP_MD_CTX *signing = EVP_MD_CTX_new();
    EVP_MD_CTX *verifying = EVP_MD_CTX_new();
    int ok;

    memcpy(message, message_prefix, sizeof(message_prefix));
    message[sizeof(message_prefix)] = variant;
    ok = signing != NULL && verifying != NULL
        && EVP_DigestSignInit_ex(signing, NULL, NULL, libctx,
            "provider=ed301_mldsa87", private_key, NULL) == 1
        && EVP_DigestSign(signing, signature, &written, message,
            sizeof(message)) == 1
        && written == sizeof(signature)
        && all_defined(signature, written)
        && EVP_DigestVerifyInit_ex(verifying, NULL, NULL, libctx,
            "provider=ed301_mldsa87", public_key, NULL) == 1
        && EVP_DigestVerify(verifying, signature, written, message,
            sizeof(message)) == 1;
    EVP_MD_CTX_free(verifying);
    EVP_MD_CTX_free(signing);
    OPENSSL_cleanse(signature, sizeof(signature));
    return ok;
}

static int matches_taint(const unsigned char *data, size_t length, int tainted)
{
    unsigned char *bits = OPENSSL_malloc(length);
    int marked = 0;
    int ok = bits != NULL && VALGRIND_GET_VBITS(data, bits, length) == 1;

    if (ok)
        for (size_t i = 0; i < length; i++)
            marked |= bits[i] != 0;
    OPENSSL_free(bits);
    return ok && marked == tainted;
}

static int staged_pem(const unsigned char *der, size_t length, int tainted)
{
    const unsigned char *cursor = der, *ciphertext;
    const X509_ALGOR *algorithm;
    const ASN1_OCTET_STRING *payload;
    X509_SIG *encrypted;
    BIO *pem = NULL;
    int size, ok = 0;

    if (length > LONG_MAX || !matches_taint(der, length, tainted))
        return 0;
    encrypted = d2i_X509_SIG(NULL, &cursor, (long)length);
    if (encrypted == NULL || cursor != der + length)
        goto done;
    X509_SIG_get0(encrypted, &algorithm, &payload);
    if (OBJ_obj2nid(algorithm->algorithm) != NID_pbes2)
        goto done;
    size = ASN1_STRING_length(payload);
    ciphertext = ASN1_STRING_get0_data(payload);
    if (size <= 0 || ciphertext == NULL || !matches_taint(ciphertext, size, tainted))
        goto done;

    /* Test-only boundary on the decoded ciphertext copy. Leave the DER,
     * metadata, key and direct provider PEM path untouched. */
    VALGRIND_MAKE_MEM_DEFINED(ciphertext, size);
    pem = BIO_new(BIO_s_mem());
    ok = pem != NULL && PEM_write_bio_PKCS8(pem, encrypted) == 1
        && BIO_ctrl_pending(pem) > length;
done:
    BIO_free(pem);
    X509_SIG_free(encrypted);
    return ok;
}

static int encrypted_export(EVP_PKEY *key, const char *format, int tainted)
{
    int pem = strcmp(format, "pem") == 0;
    static const unsigned char pass[] = "O5 synthetic test only";
    static const char header[] = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
    unsigned char *out = NULL;
    size_t written = 0;
    OSSL_ENCODER_CTX *enc = OSSL_ENCODER_CTX_new_for_pkey(key,
        EVP_PKEY_KEYPAIR, pem ? "PEM" : "DER", "PrivateKeyInfo",
        "provider=ed301_mldsa87");
    int ok = enc != NULL
        && OSSL_ENCODER_CTX_set_cipher(enc, "AES-256-CBC", NULL) == 1
        && OSSL_ENCODER_CTX_set_passphrase(enc, pass, sizeof(pass) - 1) == 1
        && OSSL_ENCODER_to_data(enc, &out, &written) == 1
        && out != NULL && written > sizeof(header)
        && (!pem || memcmp(out, header, sizeof(header) - 1) == 0)
        && (strcmp(format, "staged-pem") != 0 || staged_pem(out, written, tainted));

    OPENSSL_clear_free(out, written);
    OSSL_ENCODER_CTX_free(enc);
    return ok;
}

int main(int argc, char **argv)
{
    OSSL_LIB_CTX *libctx;
    OSSL_PROVIDER *deflt, *mod;
    EVP_PKEY_CTX *generation;
    EVP_PKEY *key = NULL, *copy, *public_key;
    unsigned char private_bytes[70], public_bytes[2630];
    size_t private_length, public_length;
    int tainted;

    CHECK((argc == 2 || argc == 3) && (strcmp(argv[1], "defined") == 0
        || strcmp(argv[1], "tainted") == 0));
    tainted = strcmp(argv[1], "tainted") == 0;
    CHECK(RUNNING_ON_VALGRIND > 0);
    CHECK((getenv("ED301_TEST_TAINT_ML_SEED") != NULL) == tainted);
    libctx = OSSL_LIB_CTX_new();
    CHECK(libctx != NULL);
    deflt = OSSL_PROVIDER_load(libctx, "default");
    mod = OSSL_PROVIDER_load(libctx, "ed301_mldsa87");
    CHECK(deflt != NULL && mod != NULL);
    generation = EVP_PKEY_CTX_new_from_name(
        libctx, "MLDSA87-Ed301-SHAKE256", "provider=ed301_mldsa87");
    CHECK(generation != NULL && EVP_PKEY_keygen_init(generation) == 1
        && EVP_PKEY_keygen(generation, &key) == 1 && key != NULL);
    EVP_PKEY_CTX_free(generation);

    private_length = sizeof(private_bytes);
    public_length = sizeof(public_bytes);
    CHECK(EVP_PKEY_get_raw_private_key(key, private_bytes, &private_length) == 1
        && private_length == sizeof(private_bytes)
        && expected_vbits(private_bytes, private_length, tainted));
    if (argc == 3) {
        CHECK(strcmp(argv[2], "pem") == 0 || strcmp(argv[2], "der") == 0
            || strcmp(argv[2], "staged-pem") == 0);
        CHECK(encrypted_export(key, argv[2], tainted));
        goto done;
    }
    CHECK(EVP_PKEY_get_raw_public_key(key, public_bytes, &public_length) == 1
        && public_length == sizeof(public_bytes)
        && all_defined(public_bytes, public_length));
    public_key = EVP_PKEY_new_raw_public_key_ex(libctx,
        "MLDSA87-Ed301-SHAKE256", "provider=ed301_mldsa87",
        public_bytes, public_length);
    CHECK(public_key != NULL);

    copy = EVP_PKEY_dup(key);
    CHECK(copy != NULL);
    private_length = sizeof(private_bytes);
    CHECK(EVP_PKEY_get_raw_private_key(copy, private_bytes, &private_length) == 1
        && private_length == sizeof(private_bytes)
        && expected_vbits(private_bytes, private_length, tainted));
    CHECK(sign_and_verify(libctx, key, public_key, 0)
        && sign_and_verify(libctx, copy, public_key, 1));
    EVP_PKEY_free(copy);
    EVP_PKEY_free(public_key);
done:
    EVP_PKEY_free(key);
    OSSL_PROVIDER_unload(mod);
    OSSL_PROVIDER_unload(deflt);
    OSSL_LIB_CTX_free(libctx);
    OPENSSL_cleanse(private_bytes, sizeof(private_bytes));
    puts(tainted ? "PASS composite retained-seed tainted"
        : "PASS composite retained-seed defined");
    return 0;
}
