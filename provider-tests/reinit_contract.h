/* SPDX-License-Identifier: Apache-2.0
 * Shared Ed301 and composite lifecycle checks. An update via set_params
 * and a failed reinitialization are deliberately distinct operations. */
#ifndef ED301_REINIT_CONTRACT_H
#define ED301_REINIT_CONTRACT_H
#include "harness_common.h"

static void check_reinit_contract(OSSL_LIB_CTX *libctx, EVP_PKEY *key)
{
    static const unsigned char message[] = "reinit control";
    unsigned char context[] = { 0x00, 0x42, 0xff };
    unsigned char invalid[256] = { 0 };
    unsigned char out[ED301V2_SIG_BYTES], saved[sizeof(out)], good[sizeof(out)];
    OSSL_PARAM ordinary[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, sizeof(context)),
        OSSL_PARAM_END
    };
    OSSL_PARAM bad[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, invalid, sizeof(invalid)),
        OSSL_PARAM_END
    };
    for (int digest = 0; digest < 2; ++digest) {
        EVP_MD_CTX *s = EVP_MD_CTX_new(), *v = EVP_MD_CTX_new();
        const char *md = digest ? "SHA256" : NULL;
        const OSSL_PARAM *params = digest ? NULL : bad;
        size_t n = sizeof(good);
        int ready = key && s && v
            && EVP_DigestSignInit_ex(s, NULL, NULL, libctx, ED301V2_PROP, key, ordinary) == 1
            && EVP_DigestSignInit_ex(s, NULL, NULL, libctx, ED301V2_PROP, NULL, NULL) == 1
            && EVP_DigestSign(s, good, &n, message, sizeof(message)) == 1 && n == sizeof(good)
            && EVP_DigestVerifyInit_ex(v, NULL, NULL, libctx, ED301V2_PROP, key, ordinary) == 1
            && EVP_DigestVerifyInit_ex(v, NULL, NULL, libctx, ED301V2_PROP, NULL, NULL) == 1
            && EVP_DigestVerify(v, good, n, message, sizeof(message)) == 1;
        ED301V2_CHECK(ready, "valid NULL-key reinit preserves the operation and binary context");
        memset(out, 0xa5, sizeof(out));
        memcpy(saved, out, sizeof(out));
        n = sizeof(out);
        ED301V2_CHECK(ready
                && EVP_DigestSignInit_ex(s, NULL, md, libctx, ED301V2_PROP, NULL, params) != 1
                && EVP_DigestSign(s, out, &n, message, sizeof(message)) != 1
                && CRYPTO_memcmp(saved, out, sizeof(saved)) == 0,
            "rejected NULL-key sign init (%s) leaves no usable signing operation",
            digest ? "digest" : "context");
        ERR_clear_error();
        ED301V2_CHECK(ready
                && EVP_DigestVerifyInit_ex(v, NULL, md, libctx, ED301V2_PROP, NULL, params) != 1
                && EVP_DigestVerify(v, good, sizeof(good), message, sizeof(message)) != 1,
            "rejected NULL-key verify init (%s) leaves no usable verification operation",
            digest ? "digest" : "context");
        ERR_clear_error();
        EVP_MD_CTX_free(v);
        EVP_MD_CTX_free(s);
    }
}
#endif
