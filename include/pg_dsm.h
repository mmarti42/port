#ifndef SDP_AUTHZ_DSM_PG_H
#define SDP_AUTHZ_DSM_PG_H

#include "sdp_authz.h"
#include "sdp_authz_settings.h"

extern void gp_dsm_register(void);
extern void gp_dsm_publisher(const SdpAuthzSettings *settings);
extern bool gp_dsm_check(const char *batch, const char *service, const char *subject, bool report_error);

#endif
