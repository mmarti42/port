#ifndef GP_DSM_RANGER_FETCH_H
#define GP_DSM_RANGER_FETCH_H

#include <stddef.h>
#include <stdint.h>
#include "snapshots.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *base_url, *service, *username, *password, *ca_file, *auth;
    long timeout_ms;
    size_t max_bytes;
    const char *keytab, *principal;
} GpRangerFetchConfig;

enum { GP_RANGER_DISCONNECTED = -2 };

/* Call after fork, in the single publisher. On return 1, the caller owns
 * *body and releases it with free(). Return 0 retains an installed version.
 * Errors (-1 or GP_RANGER_DISCONNECTED) never expose a partial document.
 * Only a broken transfer warrants an immediate retry after blocking access. */
int gp_ranger_fetch(const GpRangerFetchConfig *config, enum GpSnapshotKind kind,
                    int64_t known_version, int64_t activation_ms, char **body,
                    size_t *body_size, long *http_status, char *error, size_t error_cap);
void gp_dsm_http_disconnect(void);
void gp_dsm_fetch_shutdown(void);

#ifdef __cplusplus
}
#endif
#endif
