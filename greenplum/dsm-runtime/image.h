#ifndef GP_DSM_IMAGE_H
#define GP_DSM_IMAGE_H

#ifdef __cplusplus
extern "C" {
#define GP_DSM_NOEXCEPT noexcept
#else
#define GP_DSM_NOEXCEPT
#endif
#include "../native/gp_pdp_abi.h"

/* The publishing worker owns *out until gp_dsm_free. The process reading a
 * generation must hold its DSM attachment through gp_dsm_evaluate. */
int gp_dsm_compile(const char *json, size_t len, const char *service, void **out,
                   size_t *size, int64_t *version, char *error, size_t error_cap) GP_DSM_NOEXCEPT;
void gp_dsm_free(void *image) GP_DSM_NOEXCEPT;
int gp_dsm_evaluate(const void *image, size_t size, const char *batch, size_t len,
                    int32_t pid, gp_pdp_result_v1 *result) GP_DSM_NOEXCEPT;
typedef struct {
    char *documents;  /* UTF-8 array of Ranger audit events. Release via gp_dsm_free. */
    size_t length, count;  /* Expected record count, including on serialization errors. */
    char error[256];  /* The SQL backend blocks execution on audit errors. */
} GpDsmAuditEvents;
int gp_dsm_evaluate_audited(const void *image, size_t size, const char *batch, size_t len,
                            int32_t pid, gp_pdp_result_v1 *result, const char *service,
                            GpDsmAuditEvents *events) GP_DSM_NOEXCEPT;
void gp_dsm_blocked_audit(const char *batch, size_t len, const char *service, const char *reason,
                          GpDsmAuditEvents *events) GP_DSM_NOEXCEPT;
#undef GP_DSM_NOEXCEPT
#ifdef __cplusplus
}
#endif
#endif
