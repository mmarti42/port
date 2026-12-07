#ifndef SDP_AUTHZ_H
#define SDP_AUTHZ_H

#include "postgres.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Numeric values match RangerRequest's ResourceType and Operation. */
typedef enum SdpAuthzResourceType
{
    SDP_AUTHZ_RESOURCE_UNKNOWN = 0,
    SDP_AUTHZ_RESOURCE_TABLE = 1,
    SDP_AUTHZ_RESOURCE_VIEW = 2,
    SDP_AUTHZ_RESOURCE_SCHEMA = 3
} SdpAuthzResourceType;

typedef enum SdpAuthzOperation
{
    SDP_AUTHZ_OP_NONE = 0,
    SDP_AUTHZ_OP_SELECT = 1,
    SDP_AUTHZ_OP_INSERT = 2,
    SDP_AUTHZ_OP_UPDATE = 4,
    SDP_AUTHZ_OP_DELETE = 8,
    SDP_AUTHZ_OP_RENAME = 16,
    SDP_AUTHZ_OP_SET_SCHEMA = 32,
    SDP_AUTHZ_OP_TRUNCATE = 64,
    SDP_AUTHZ_OP_CREATE = 128,
    SDP_AUTHZ_OP_DROP = 256,
    SDP_AUTHZ_OP_COPY_TO = 512,
    SDP_AUTHZ_OP_COPY_FROM = 1024,
    SDP_AUTHZ_OP_OWNERTO = 2048
} SdpAuthzOperation;

/* Strings are NUL-terminated in database encoding; NULL means absent.
 * Arrays are borrowed for the call. A zero count permits a NULL pointer. */
typedef struct SdpAuthzResource
{
    SdpAuthzResourceType type;
    uint32 operation;  /* Bitmask of SdpAuthzOperation. All bits must pass. */
    const char *schema;
    const char *name;
    const char *owner;
    const char *executor;
    size_t n_columns;
    const char *const *columns;
} SdpAuthzResource;

typedef struct SdpAuthzRequestContext
{
    const char *cluster;
    const char *database;
    const char *current_role;
    const char *client_ip;
    const char *application_name;
    bool has_session_id;
    int32 session_id;
    bool has_seg_id;
    int32 seg_id;
} SdpAuthzRequestContext;

typedef struct SdpAuthzRangerRequest
{
    const char *request_id;
    bool has_timestamp;
    int64 timestamp;  /* Unix seconds since 1970-01-01 UTC. */
    const SdpAuthzRequestContext *context;
    size_t n_resources;
    const SdpAuthzResource *resources;
} SdpAuthzRangerRequest;

/* All resources must pass. A policy denial returns false, or raises 42501
 * with report_error. Invalid input and operational failures may raise ERROR.
 * The distinct ELF name prevents loading clients built for the old JSON ABI. */
extern bool sdp_authz_check(const SdpAuthzRangerRequest *request, bool report_error)
    __asm__("sdp_authz_check_v2");

#ifdef __cplusplus
}
#endif
#endif
