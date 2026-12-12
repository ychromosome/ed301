/* SPDX-License-Identifier: Apache-2.0
 * Application policy, not a change to OpenSSL defaults. Load default,
 * ed301_mldsa87 and x301_v2_tls before creating a fresh SSL_CTX.
 */
#ifndef ED301_COMPOSITE_H
#define ED301_COMPOSITE_H
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#define ED301_COMPOSITE_ALGORITHM "MLDSA87-Ed301-SHAKE256"
#define ED301_COMPOSITE_MODULE "ed301_mldsa87"
#define ED301_COMPOSITE_SIGALGS "mldsa87_ed301_shake256"
#define ED301_COMPOSITE_GROUPS "X301MLKEM1024"

/* Configure BOTH peers. On any failure discard the partially configured
 * context. Certificate/key installation and peer trust are caller-owned. */
static inline int ed301_composite_tls13(SSL_CTX *ctx)
{
    return ctx != NULL
        && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) == 1
        && SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1
        && SSL_CTX_set1_groups_list(ctx, ED301_COMPOSITE_GROUPS) == 1
        && SSL_CTX_set1_sigalgs_list(ctx, ED301_COMPOSITE_SIGALGS) == 1
        && SSL_CTX_set1_client_sigalgs_list(ctx, ED301_COMPOSITE_SIGALGS) == 1;
}

/* RFC 10073 section 5.2, on a certificate already identified as composite.
 * The extension is optional. When present it must be unique, well-formed,
 * nonempty and contain only signature usages. RFC 5280 checks still apply. */
static inline int ed301_composite_key_usage_ok(const X509 *cert)
{
    ASN1_BIT_STRING *usage;
    int critical = -1;
    int ok;

    if (cert == NULL)
        return 0;
    usage = X509_get_ext_d2i(cert, NID_key_usage, &critical, NULL);
    if (usage == NULL)
        return critical == -1 && X509_get_ext_by_NID(cert, NID_key_usage, -1) < 0;
    /* All four permitted usages (bits 0, 1, 5, 6) fit in one octet. */
    ok = ASN1_STRING_length((const ASN1_STRING *)usage) == 1
        && (ASN1_BIT_STRING_get_bit(usage, 0) || ASN1_BIT_STRING_get_bit(usage, 1)
            || ASN1_BIT_STRING_get_bit(usage, 5) || ASN1_BIT_STRING_get_bit(usage, 6))
        && !ASN1_BIT_STRING_get_bit(usage, 2) && !ASN1_BIT_STRING_get_bit(usage, 3)
        && !ASN1_BIT_STRING_get_bit(usage, 4) && !ASN1_BIT_STRING_get_bit(usage, 7);
    ASN1_BIT_STRING_free(usage);
    return ok;
}
#endif
