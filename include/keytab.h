#ifndef GP_DSM_RANGER_KEYTAB_H
#define GP_DSM_RANGER_KEYTAB_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Each Kafka producer owns a separate cache for the lifetime of its GSS
 * broker threads. Release it only after those threads have stopped. */
typedef struct GpKeytabCache GpKeytabCache;
GpKeytabCache *gp_keytab_cache_open(const char *path, const char *principal, char *error, size_t capacity);
int gp_keytab_cache_current(const GpKeytabCache *cache, const char *path, const char *principal);
const char *gp_keytab_cache_name(const GpKeytabCache *cache);
void gp_keytab_cache_free(GpKeytabCache *cache);

/* Single publisher thread only. Select the private cache around exactly one
 * curl transfer. No environment changes or disk credential caches. */
int gp_keytab_select(const char *path, const char *principal, char *error, size_t capacity);
int gp_keytab_unselect(char *error, size_t capacity);
void gp_keytab_clear(void);

#ifdef __cplusplus
}
#endif
#endif
