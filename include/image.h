#ifndef GP_DSM_IMAGE_H
#define GP_DSM_IMAGE_H

#ifdef __cplusplus
extern "C" {
#define GP_DSM_NOEXCEPT noexcept
#else
#define GP_DSM_NOEXCEPT
#endif
#include "access_result.h"
#include "snapshots.h"

/* The publishing worker owns *out until gp_dsm_free. The process reading a
 * generation must hold its DSM attachment through gp_dsm_evaluate. */
int gp_dsm_compile(const char *json, size_t len, const char *service, void **out,
                   size_t *size, int64_t *version, char *error, size_t error_cap) GP_DSM_NOEXCEPT;
/* One full response per enabled endpoint. Disabled sources are {NULL, 0}
 * and have version -1. The input buffers are borrowed for this call. */
int gp_dsm_compile_snapshots(const GpDocument *documents, const char *service, int group_source,
                             void **out, size_t *size, GpVersions *versions,
                             char *error, size_t error_cap) GP_DSM_NOEXCEPT;
/* Keep the original ABI for callers expecting the default Greenplum type. */
int gp_dsm_compile_snapshots_v2(const GpDocument *documents, const char *service, const char *service_def,
                               int group_source, void **out, size_t *size, GpVersions *versions,
                               char *error, size_t error_cap) GP_DSM_NOEXCEPT;
void gp_dsm_free(void *image) GP_DSM_NOEXCEPT;
int gp_dsm_evaluate(const void *image, size_t size, const char *batch, size_t len,
                    int32_t pid, SdpAuthzResult *result) GP_DSM_NOEXCEPT;
#undef GP_DSM_NOEXCEPT
#ifdef __cplusplus
}
#endif
#endif
