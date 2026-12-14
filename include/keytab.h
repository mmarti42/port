#ifndef GP_DSM_RANGER_KEYTAB_H
#define GP_DSM_RANGER_KEYTAB_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Single publisher thread only. Select the private cache around exactly one
 * curl transfer. No environment changes or disk credential caches.
 * Select returns 1 on initial login or a change of principal/keytab, 0 for
 * the same credentials (including a scheduled TGT refresh), -1 on failure. */
int gp_keytab_select(const char *path, const char *principal, char *error, size_t capacity);
int gp_keytab_unselect(char *error, size_t capacity);
void gp_keytab_clear(void);

#ifdef __cplusplus
}
#endif
#endif
