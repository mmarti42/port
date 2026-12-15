#ifndef SDP_AUTHZ_REQUEST_H
#define SDP_AUTHZ_REQUEST_H

#include "sdp_authz.h"

/* Internal evaluator input. All allocations belong to the caller's PG context. */
extern char *sdp_authz_build_batch(const SdpAuthzRangerRequest *request, bool catalog_groups,
                                   const char **subject);

#endif
