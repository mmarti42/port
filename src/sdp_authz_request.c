#include "postgres.h"

#include "access/heapam.h"
#include "access/xact.h"
#include "catalog/pg_auth_members.h"
#include "commands/dbcommands.h"
#include "lib/stringinfo.h"
#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "tcop/tcopprot.h"
#include "utils/acl.h"
#include "utils/builtins.h"
#include "utils/catcache.h"
#include "utils/json.h"
#include "utils/syscache.h"

#include "access_result.h"
#include "sdp_authz_request.h"

static void
check_size(size_t size)
{
    if (size > SDP_AUTHZ_MAX_REQUEST)
        ereport(ERROR, (errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED),
                        errmsg("sdp_authz request exceeds 64 KiB")));
}

static void
json_string(StringInfo out, const char *value)
{
    size_t length = strnlen(value, SDP_AUTHZ_MAX_REQUEST + 1);
    char *utf8;

    check_size(length);
    utf8 = pg_server_to_any(value, (int) length, PG_UTF8);
    escape_json(out, utf8);
    if (utf8 != value)
        pfree(utf8);
    check_size(out->len);
}

static int64
statement_timestamp(const SdpAuthzRangerRequest *request)
{
    const int64 epoch = INT64CONST(946684800);
    const int64 usecs = INT64CONST(1000000);
    const int64 limit = INT64_MAX / usecs;

    if (!request->has_timestamp)
        return GetCurrentStatementStartTimestamp();
    if (request->timestamp < epoch - limit || request->timestamp > epoch + limit)
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                        errmsg("sdp_authz UNIX timestamp exceeds the supported range")));
    return (request->timestamp - epoch) * usecs;
}

static Oid
role_oid(const char *name)
{
    Oid role;
    if (!name)
        return GetOuterUserId();
    if (!*name || strnlen(name, NAMEDATALEN) >= NAMEDATALEN)
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                        errmsg("invalid sdp_authz role name")));
    role = get_role_oid(name, true);
    if (!OidIsValid(role))
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                        errmsg("unknown sdp_authz role \"%s\"", name)));
    return role;
}

static void
write_identity(StringInfo out, Oid role, const char *subject)
{
    List *roles = list_make1_oid(role);
    ListCell *cell;
    bool first = true;

    resetStringInfo(out);
    appendStringInfoString(out, "\"user\":");
    json_string(out, subject);
    appendStringInfoString(out, ",\"userGroups\":[");
    /* Walk direct and inherited memberships. Deduplication also terminates cycles. */
    foreach(cell, roles)
    {
        Oid member = lfirst_oid(cell);
        CatCList *members;
        int i;

        if (member != role)
        {
            if (!first)
                appendStringInfoChar(out, ',');
            json_string(out, GetUserNameFromId(member));
            first = false;
        }
        members = SearchSysCacheList1(AUTHMEMMEMROLE, ObjectIdGetDatum(member));
        for (i = 0; i < members->n_members; i++)
        {
            Form_pg_auth_members grant = (Form_pg_auth_members) GETSTRUCT(&members->members[i]->tuple);
            roles = list_append_unique_oid(roles, grant->roleid);
        }
        ReleaseSysCacheList(members);
    }
    appendStringInfoChar(out, ']');
    list_free(roles);
}

static void
write_resource(StringInfo out, const SdpAuthzResource *resource, const char *database)
{
    size_t i;
    const char *schema = resource->schema;

    switch (resource->type)
    {
        case SDP_AUTHZ_RESOURCE_TABLE:
        case SDP_AUTHZ_RESOURCE_VIEW:
            if (!resource->name || !*resource->name)
                ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                                errmsg("table or view access requires an object name")));
            break;
        case SDP_AUTHZ_RESOURCE_SCHEMA:
            if (schema && resource->name && strcmp(schema, resource->name) != 0)
                ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                                errmsg("conflicting schema names in sdp_authz resource")));
            if (!schema)
                schema = resource->name;
            break;
        default:
            ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                            errmsg("unsupported sdp_authz resource type %d", (int) resource->type)));
    }
    if (!schema || !*schema)
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                        errmsg("sdp_authz requires a schema name")));
    if (resource->n_columns && !resource->columns)
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                        errmsg("sdp_authz columns array is missing")));
    check_size(resource->n_columns);
    appendStringInfoString(out, ",\"resource\":{\"elements\":{\"database\":");
    json_string(out, database);
    appendStringInfoString(out, ",\"schema\":");
    json_string(out, schema);
    if (resource->type != SDP_AUTHZ_RESOURCE_SCHEMA)
    {
        appendStringInfoString(out, resource->type == SDP_AUTHZ_RESOURCE_TABLE ? ",\"table\":" : ",\"view\":");
        json_string(out, resource->name);
    }
    appendStringInfoChar(out, '}');
    if (resource->owner)
    {
        appendStringInfoString(out, ",\"ownerUser\":");
        json_string(out, resource->owner);
    }
    appendStringInfoString(out, "},\"columns\":[");
    for (i = 0; i < resource->n_columns; i++)
    {
        if (!resource->columns[i] || !*resource->columns[i])
            ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                            errmsg("empty sdp_authz column name")));
        if (i)
            appendStringInfoChar(out, ',');
        json_string(out, resource->columns[i]);
    }
    appendStringInfoChar(out, ']');
}

static void
write_context(StringInfo out, const SdpAuthzRequestContext *ctx, const char *request_id,
              const char *executor)
{
    if (debug_query_string)
    {
        appendStringInfoString(out, ",\"requestData\":");
        json_string(out, debug_query_string);
    }
    if (ctx->client_ip)
    {
        appendStringInfoString(out, ",\"clientIPAddress\":");
        json_string(out, ctx->client_ip);
    }
    if (ctx->cluster)
    {
        appendStringInfoString(out, ",\"clusterName\":");
        json_string(out, ctx->cluster);
    }
    if (ctx->application_name)
    {
        appendStringInfoString(out, ",\"clientType\":");
        json_string(out, ctx->application_name);
    }
    if (ctx->has_session_id)
        appendStringInfo(out, ",\"sessionId\":\"%d\"", ctx->session_id);
    if (ctx->has_seg_id || request_id || executor)
    {
        appendStringInfoString(out, ",\"context\":{");
        if (request_id)
        {
            appendStringInfoString(out, "\"sdp.request_id\":");
            json_string(out, request_id);
        }
        if (ctx->has_seg_id)
            appendStringInfo(out, "%s\"sdp.seg_id\":%d", request_id ? "," : "", ctx->seg_id);
        if (executor)
        {
            if (ctx->has_seg_id || request_id)
                appendStringInfoChar(out, ',');
            appendStringInfoString(out, "\"sdp.executor\":");
            json_string(out, executor);
        }
        appendStringInfoChar(out, '}');
    }
}

char *
sdp_authz_build_batch(const SdpAuthzRangerRequest *request, const char **subject)
{
    static const SdpAuthzRequestContext empty_context = {0};
    static const struct { unsigned int bit; const char *name; } operations[] = {
        {SDP_AUTHZ_OP_SELECT, "select"}, {SDP_AUTHZ_OP_INSERT, "insert"},
        {SDP_AUTHZ_OP_UPDATE, "update"}, {SDP_AUTHZ_OP_DELETE, "delete"},
        {SDP_AUTHZ_OP_RENAME, "rename"}, {SDP_AUTHZ_OP_SET_SCHEMA, "set_schema"},
        {SDP_AUTHZ_OP_TRUNCATE, "truncate"}, {SDP_AUTHZ_OP_CREATE, "create"},
        {SDP_AUTHZ_OP_DROP, "drop"}, {SDP_AUTHZ_OP_COPY_TO, "copy_to"},
        {SDP_AUTHZ_OP_COPY_FROM, "copy_from"}, {SDP_AUTHZ_OP_OWNERTO, "ownerto"}
    };
    const SdpAuthzRequestContext *ctx;
    StringInfoData out, identity, fields;
    const char *database;
    Oid role;
    bool first = true;
    size_t i, op;

    if (!request || !request->n_resources || !request->resources)
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                        errmsg("sdp_authz requires at least one resource")));
    check_size(request->n_resources);
    ctx = request->context ? request->context : &empty_context;
    database = ctx->database ? ctx->database : get_database_name(MyDatabaseId);
    if (!database || !*database)
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                        errmsg("sdp_authz requires a database name")));
    role = role_oid(ctx->current_role);
    *subject = GetUserNameFromId(role);
    initStringInfo(&out);
    initStringInfo(&identity);
    initStringInfo(&fields);
    write_identity(&identity, role, *subject);
    appendStringInfo(&out, "{\"version\":1,\"backendPid\":%d,\"statementId\":" INT64_FORMAT ",\"checks\":[",
                     MyProcPid, statement_timestamp(request));
    for (i = 0; i < request->n_resources; i++)
    {
        const SdpAuthzResource *resource = &request->resources[i];
        unsigned int pending = resource->operation;
        if (!pending)
            ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                            errmsg("sdp_authz resource operation mask is empty")));
        resetStringInfo(&fields);
        write_resource(&fields, resource, database);
        write_context(&fields, ctx, request->request_id, resource->executor);
        for (op = 0; op < lengthof(operations); op++)
        {
            if (!(pending & operations[op].bit))
                continue;
            pending &= ~operations[op].bit;
            if (!first)
                appendStringInfoChar(&out, ',');
            appendStringInfo(&out, "{%s,\"accessType\":\"%s\"%s}",
                             identity.data, operations[op].name, fields.data);
            first = false;
            check_size(out.len);
        }
        if (pending)
            ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                            errmsg("unsupported sdp_authz operation bits 0x%x", pending)));
    }
    appendStringInfoString(&out, "]}");
    check_size(out.len);
    return out.data;
}
