/* SPDX-License-Identifier: Apache-2.0 */
#ifndef CURVE301_CORE_VERSION_H
#define CURVE301_CORE_VERSION_H

#include <limits.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

/* Ask the loading core, not the library used to compile this module. */
static inline const char *curve301_core_version(
    const OSSL_CORE_HANDLE *handle, OSSL_FUNC_core_get_params_fn *get_params)
{
    char *version = NULL;
    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_CORE_VERSION, &version, 0),
        OSSL_PARAM_END
    };

    return handle != NULL && get_params != NULL && get_params(handle, params) == 1
        ? version : NULL;
}

static inline int curve301_version_component(const char **cursor, unsigned int *value)
{
    const char *p = *cursor;
    unsigned int n = 0;

    if (*p < '0' || *p > '9')
        return 0;
    do {
        unsigned int digit = (unsigned int)(*p++ - '0');

        if (n > (UINT_MAX - digit) / 10U)
            return 0;
        n = n * 10U + digit;
    } while (*p >= '0' && *p <= '9');
    *cursor = p;
    *value = n;
    return 1;
}

/* Ed301 checks the full release. X301 historically uses only major.minor. */
static inline int curve301_parse_core_version(const char *text,
    unsigned int *major, unsigned int *minor, unsigned int *patch)
{
    if (text == NULL || !curve301_version_component(&text, major)
            || *text++ != '.' || !curve301_version_component(&text, minor))
        return 0;
    if (patch == NULL)
        return *text == '.' || *text == '\0';
    return *text++ == '.' && curve301_version_component(&text, patch) && *text == '\0';
}

#endif
