#ifndef ED301_V2_TLS_POLICY_H
#define ED301_V2_TLS_POLICY_H

#include <openssl/ssl.h>
#include <openssl/x509v3.h>

/* RFC 9525: DNS SAN, no CN fallback or partial-label wildcard. */
static inline int set_client_server_name(SSL *client, const char *server_name)
{
    if (client == NULL || server_name == NULL
            || SSL_set_tlsext_host_name(client, server_name) != 1)
        return 0;
    SSL_set_hostflags(client, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT
        | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
#if OPENSSL_VERSION_MAJOR >= 4
    return SSL_set1_dnsname(client, server_name) == 1;
#else
    return SSL_set1_host(client, server_name) == 1;
#endif
}

/* Local integration policy. These are explicit
 * SSL_CTX_set1_groups_list/-groups values, not changes to libssl or the host.
 * Stock OpenSSL's DEFAULT pseudo-group remains its own built-in list.
 * Raw X301 must never be added here as a fallback. */
#define X301_V2_DEFAULT_GROUPS "X301MLKEM1024"
#ifdef ED301_COMPOSITE_TEST
# include "../provider/include/ed301_composite.h"
#endif
#define X301_V2_RAW_TEST_GROUP "X301"

#endif
