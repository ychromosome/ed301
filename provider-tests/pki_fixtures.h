/* SPDX-License-Identifier: Apache-2.0 */
#ifndef CURVE301_PKI_FIXTURES_H
#define CURVE301_PKI_FIXTURES_H

#include <openssl/x509v3.h>

static inline int fixture_extension(X509 *cert, X509 *issuer, int nid,
    const char *value)
{
    X509V3_CTX ctx;
    X509_EXTENSION *ext;
    int ok;

    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer == NULL ? cert : issuer, cert, NULL, NULL, 0);
    ext = X509V3_EXT_nconf_nid(NULL, &ctx, nid, value);
    ok = ext != NULL && X509_add_ext(cert, ext, -1) == 1;
    X509_EXTENSION_free(ext);
    return ok;
}

/* RFC 5280 §§4.2.1.1–2. Include an SKI on leaves too; self-signed
 * certificates need no authority key identifier. */
static inline int fixture_key_ids(X509 *cert, X509 *issuer)
{
    return fixture_extension(cert, issuer, NID_subject_key_identifier, "hash")
        && (issuer == NULL
            || fixture_extension(cert, issuer, NID_authority_key_identifier, "keyid:always"));
}

#endif
