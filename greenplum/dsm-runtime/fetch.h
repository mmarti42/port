#ifndef GP_DSM_RANGER_FETCH_H
#define GP_DSM_RANGER_FETCH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *base_url, *service, *username, *password, *ca_file, *auth;
    long timeout_ms;
    size_t max_bytes;
    const char *keytab, *principal;
} GpRangerFetchConfig;

/* Call after fork, in the single publisher. On return 1, the caller owns
 * *body and releases it with free(). Return 0 retains an installed version.
 * An error (-1) never exposes a partially downloaded document. */
int gp_dsm_fetch_v2(const GpRangerFetchConfig *config, int64_t known_version,
                 int64_t activation_ms, char **body, size_t *body_size,
                 long *http_status, char *error, size_t error_cap);

#ifdef __cplusplus
}
#endif
#endif
