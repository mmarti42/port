/* Test hook for a dedicated GP6 lab, compiled only with SDP_AUTHZ_TEST_PROBES. */
#include "postgres.h"
#include <arpa/inet.h>
#include <sys/socket.h>

#include "access/heapam.h"
#include "access/xact.h"
#include "catalog/namespace.h"
#include "catalog/heap.h"
#include "catalog/pg_class.h"
#include "cdb/cdbvars.h"
#include "commands/dbcommands.h"
#include "executor/executor.h"
#include "fmgr.h"
#include "miscadmin.h"
#include "tcop/tcopprot.h"
#include "utils/builtins.h"
#include "utils/guc.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/rel.h"
#include "utils/syscache.h"
#include "utils/timestamp.h"
#include "sdp_authz.h"
#include "libpq/libpq-be.h"

static ExecutorCheckPerms_hook_type previous_permissions;
static char *protected_database, *protected_schema;

static const char **column_names(RangeTblEntry *rte, AclMode permission, size_t *count) {
    Bitmapset *columns = permission == ACL_SELECT ? rte->selectedCols : rte->modifiedCols;
    const bool whole = bms_is_member(-FirstLowInvalidHeapAttributeNumber, columns);
    Relation relation;
    TupleDesc desc;
    const char **names;
    int index;

    *count = 0;
    if (bms_is_empty(columns)) return NULL;
    relation = relation_open(rte->relid, NoLock);
    desc = RelationGetDescr(relation);
    names = palloc(sizeof(*names) * (whole ? desc->natts + bms_num_members(columns) : bms_num_members(columns)));
    for (index = 0; index < desc->natts; index++) {
        Form_pg_attribute attribute = TupleDescAttr(desc, index);
        if (attribute->attisdropped || (!whole && !bms_is_member(attribute->attnum - FirstLowInvalidHeapAttributeNumber, columns)))
            continue;
        names[(*count)++] = pstrdup(NameStr(attribute->attname));
    }
    for (index = FirstLowInvalidHeapAttributeNumber + 1; index < 0; index++) {
        const FormData_pg_attribute *attribute;
        if (!bms_is_member(index - FirstLowInvalidHeapAttributeNumber, columns)) continue;
        attribute = SystemAttributeDefinition(index, relation->rd_rel->relhasoids);
        names[(*count)++] = pstrdup(NameStr(attribute->attname));
    }
    relation_close(relation, NoLock);
    return names;
}

static const char *client_ip(char *buffer, size_t size) {
    const struct sockaddr_storage *addr;
    if (!MyProcPort) return NULL;
    addr = &MyProcPort->raddr.addr;
    if (addr->ss_family == AF_INET)
        return inet_ntop(AF_INET, &((const struct sockaddr_in *)addr)->sin_addr, buffer, size);
    if (addr->ss_family == AF_INET6)
        return inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)addr)->sin6_addr, buffer, size);
    return NULL;
}

static bool check_relations(List *range_table, Oid schema, bool report_error) {
    ListCell *cell;
    Oid user = GetOuterUserId();
    SdpAuthzRequestContext context = {0};
    SdpAuthzRangerRequest request = {0};
    SdpAuthzResource *resources = NULL;
    size_t capacity = 0;
    char address[INET6_ADDRSTRLEN];
    static const struct { AclMode bit; SdpAuthzOperation operation; } rights[] = {
        {ACL_SELECT, SDP_AUTHZ_OP_SELECT},
        {ACL_INSERT, SDP_AUTHZ_OP_INSERT},
        {ACL_UPDATE, SDP_AUTHZ_OP_UPDATE},
        {ACL_DELETE, SDP_AUTHZ_OP_DELETE},
        {ACL_TRUNCATE, SDP_AUTHZ_OP_TRUNCATE},
    };
    foreach(cell,range_table) {
        RangeTblEntry *rte=lfirst(cell);
        char *table,*owner;
        int operation;
        SdpAuthzResourceType resource_type;
        if(rte->rtekind!=RTE_RELATION || rte->requiredPerms==0 || get_rel_namespace(rte->relid)!=schema)continue;
        if (rte->requiredPerms & ~(ACL_SELECT | ACL_INSERT | ACL_UPDATE | ACL_DELETE | ACL_TRUNCATE)) {
            if (!report_error) return false;
            ereport(ERROR, (errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
                            errmsg("gp_pdp cannot represent the requested privilege in the sdp_authz operation set")));
        }
        {
            HeapTuple tuple=SearchSysCache1(RELOID,ObjectIdGetDatum(rte->relid));
            if(!HeapTupleIsValid(tuple))elog(ERROR,"gp_pdp relation disappeared");
            owner=GetUserNameFromId(((Form_pg_class)GETSTRUCT(tuple))->relowner);
            switch (((Form_pg_class) GETSTRUCT(tuple))->relkind) {
                case RELKIND_RELATION:
                case RELKIND_FOREIGN_TABLE:
                    resource_type = SDP_AUTHZ_RESOURCE_TABLE;
                    break;
                case RELKIND_VIEW:
                case RELKIND_MATVIEW:
                    resource_type = SDP_AUTHZ_RESOURCE_VIEW;
                    break;
                default:
                    ReleaseSysCache(tuple);
                    if (!report_error) return false;
                    ereport(ERROR, (errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
                                    errmsg("gp_pdp cannot represent the relation kind in the sdp_authz resource set")));
            }
            ReleaseSysCache(tuple);
        }
        table=get_rel_name(rte->relid);
        if(table==NULL)elog(ERROR,"gp_pdp could not resolve relation %u",rte->relid);
        for(operation=0;operation<lengthof(rights);operation++) {
            size_t n_columns;
            const char **columns;
            SdpAuthzResource resource = {0};
            if(!(rte->requiredPerms & rights[operation].bit))continue;
            columns = column_names(rte, rights[operation].bit, &n_columns);
            resource.type = resource_type;
            resource.operation = rights[operation].operation;
            resource.schema = protected_schema;
            resource.name = table;
            resource.owner = owner;
            resource.columns = columns;
            resource.n_columns = n_columns;
            if (request.n_resources == capacity) {
                capacity = capacity ? capacity * 2 : 8;
                if (resources) resources = repalloc(resources, capacity * sizeof(*resources));
                else resources = palloc(capacity * sizeof(*resources));
            }
            resources[request.n_resources++] = resource;
        }
    }
    if (!request.n_resources) return true;
    context.database = protected_database;
    context.current_role = GetUserNameFromId(user);
    context.client_ip = client_ip(address, sizeof(address));
    context.application_name = application_name;
    context.has_session_id = true;
    context.session_id = gp_session_id;
    context.has_seg_id = true;
    context.seg_id = -1; /* Coordinator only. */
    request.context = &context;
    request.resources = resources;
    return sdp_authz_check(&request, report_error);
}

static bool check_permissions(List *range_table, bool report_error) {
    Oid schema;
    bool permitted;
    MemoryContext scratch, previous;
    if (previous_permissions && !previous_permissions(range_table, report_error)) return false;
    if (Gp_role != GP_ROLE_DISPATCH || !OidIsValid(MyDatabaseId) ||
        get_database_oid(protected_database, true) != MyDatabaseId) return true;
    schema = get_namespace_oid(protected_schema, true);
    if (!OidIsValid(schema)) return true;

    scratch = AllocSetContextCreate(CurrentMemoryContext, "gp_pdp permission request",
                                    ALLOCSET_SMALL_MINSIZE, ALLOCSET_SMALL_INITSIZE, ALLOCSET_SMALL_MAXSIZE);
    previous = MemoryContextSwitchTo(scratch);
    PG_TRY();
    {
        permitted = check_relations(range_table, schema, report_error);
    }
    PG_CATCH();
    {
        MemoryContextSwitchTo(previous);
        MemoryContextDelete(scratch);
        PG_RE_THROW();
    }
    PG_END_TRY();
    MemoryContextSwitchTo(previous);
    MemoryContextDelete(scratch);
    return permitted;
}

void
sdp_test_hook_register(void)
{
    DefineCustomStringVariable("gp_pdp.database", "Protected test database.", NULL,
                               &protected_database, "analytics", PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("gp_pdp.schema", "Protected test schema.", NULL,
                               &protected_schema, "public", PGC_POSTMASTER, 0, NULL, NULL, NULL);
    previous_permissions = ExecutorCheckPerms_hook;
    ExecutorCheckPerms_hook = check_permissions;
}
