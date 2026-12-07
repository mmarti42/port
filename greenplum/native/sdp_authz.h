#ifndef SDP_AUTHZ_H
#define SDP_AUTHZ_H

#include "postgres.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Run a version-1 JSON batch in the calling coordinator backend.
 * True permits the batch. With report_error, a denial raises SQLSTATE 42501;
 * otherwise a denial returns false. Operational errors can raise PG ERROR. */
extern bool sdp_authz_check(const char *request_json, bool report_error);

#ifdef __cplusplus
}
#endif
#endif
