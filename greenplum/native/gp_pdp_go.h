#ifndef GP_PDP_GO_H
#define GP_PDP_GO_H

#include <stddef.h>
#include <stdint.h>

#define GP_PDP_MAX_REQUEST 65536
#define GP_PDP_MAX_TEXT 16384

enum gp_pdp_decision_v1 {
    GP_PDP_ERROR = 0,
    GP_PDP_PERMIT = 1,
    GP_PDP_DENY = 2,
    GP_PDP_READY = 4,
    GP_PDP_OBLIGATION = 5,
    GP_PDP_STALE_PLAN = 6
};

/* All fields use host byte order. The caller owns the entire result.
 * text holds a DENY reason or a row-filter expression, depending on the request. */
typedef struct gp_pdp_result_v1 {
    int64_t policy_id;
    int64_t policy_version;
    uint32_t decision;
    uint32_t text_len;
    char text[GP_PDP_MAX_TEXT + 1];
} gp_pdp_result_v1;

/* Return codes: 0 completed, -1 ordinary error, -2 recovered Go panic.
 * A panic invalidates this evaluator. Restart the worker before using it again.
 * Load these symbols with dlsym in the forked worker. Keep the library loaded
 * for the worker's lifetime. Calls are synchronous. For access checks, permit
 * only if evaluate returns 0 AND result->decision is GP_PDP_PERMIT. */
typedef int (*gp_pdp_open_fn)(const char *service, const char *policies,
                              const char *roles, const char *tags, const char *userstore,
                              char *error, size_t error_cap);
typedef int (*gp_pdp_reload_fn)(char *error, size_t error_cap);
typedef int (*gp_pdp_evaluate_fn)(const char *json, size_t json_len, int32_t peer_pid,
                                  gp_pdp_result_v1 *result);

#ifndef GP_PDP_CGO
int gp_pdp_open_v1(const char *service, const char *policies, const char *roles,
                   const char *tags, const char *userstore, char *error, size_t error_cap);
int gp_pdp_reload_v1(char *error, size_t error_cap);
int gp_pdp_evaluate_v1(const char *json, size_t json_len, int32_t peer_pid,
                       gp_pdp_result_v1 *result);
#endif

#endif
