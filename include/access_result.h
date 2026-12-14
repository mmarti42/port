#ifndef SDP_AUTHZ_ACCESS_RESULT_H
#define SDP_AUTHZ_ACCESS_RESULT_H

#include <stddef.h>
#include <stdint.h>

#define SDP_AUTHZ_MAX_REQUEST 65536
#define SDP_AUTHZ_MAX_TEXT 16384

enum SdpAuthzDecision {
    SDP_AUTHZ_ERROR = 0,
    SDP_AUTHZ_PERMIT = 1,
    SDP_AUTHZ_DENY = 2,
    SDP_AUTHZ_OBLIGATION = 5,
    SDP_AUTHZ_STALE_PLAN = 6
};

/* All fields use host byte order. The caller owns the entire result.
 * text carries a reason for denial or a diagnostic on failure. */
typedef struct SdpAuthzResult {
    int64_t policy_id;
    int64_t policy_version;
    uint32_t decision;
    uint32_t text_len;
    char text[SDP_AUTHZ_MAX_TEXT + 1];
} SdpAuthzResult;

#endif
