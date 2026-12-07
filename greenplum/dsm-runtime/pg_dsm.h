#ifndef GP_PDP_DSM_PG_H
#define GP_PDP_DSM_PG_H

#include "sdp_authz.h"

extern void gp_dsm_register(void);
extern void gp_dsm_publisher(const SdpAuthzSettings *settings);
extern int gp_dsm_publisher_pid(void);
extern bool gp_audit_enabled(void);
extern int gp_dsm_backend_check(const char *batch, const char *service, uint32 *decision, int64 *policy,
                                uint32 *pid, char **reason);

#endif
