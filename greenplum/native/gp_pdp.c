#include "postgres.h"
#include <arpa/inet.h>
#include <endian.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "access/heapam.h"
#include "access/xact.h"
#include "catalog/namespace.h"
#include "catalog/heap.h"
#include "catalog/pg_auth_members.h"
#include "catalog/pg_class.h"
#include "cdb/cdbvars.h"
#include "commands/dbcommands.h"
#include "executor/executor.h"
#include "fmgr.h"
#include "lib/stringinfo.h"
#include "miscadmin.h"
#include "postmaster/bgworker.h"
#include "tcop/tcopprot.h"
#include "utils/builtins.h"
#include "utils/catcache.h"
#include "utils/guc.h"
#include "utils/json.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/rel.h"
#include "utils/syscache.h"
#include "utils/timestamp.h"
#include "mb/pg_wchar.h"
#include "gp_pdp_abi.h"
#include "gp_pdp_worker.h"
#include "sdp_authz.h"
#ifdef GP_PDP_DSM_TEST
#include "libpq/libpq-be.h"
#else
#include "sdp_authz_settings.h"
#endif

PG_MODULE_MAGIC;
void _PG_init(void);
#ifndef GP_PDP_DSM_TEST
PG_FUNCTION_INFO_V1(gp_pdp_pid);
void gp_pdp_worker_main(Datum ignored);
#endif

static ExecutorCheckPerms_hook_type previous_permissions;
static char *protected_database, *protected_schema, *policy_file;
static char *roles_file, *tags_file, *userstore_file;
static int timeout_ms;
#ifndef GP_PDP_DSM_TEST
static const SdpAuthzSettings *authz_settings;

static int exchange(const char *json, uint32 *decision, int64 *policy_id, uint32 *pid, char **expression) {
    struct sockaddr_un address={.sun_family=AF_UNIX};
    struct ucred peer;
    socklen_t peer_length=sizeof(peer), error_length=sizeof(int);
    uint32 length=htonl(strlen(json));
    unsigned char response[32];
    uint32 value;
    uint64 wide;
    int fd=-1, error=0, status;
    int64 deadline=gp_pdp_now_ms()+timeout_ms;
    if(!gp_pdp_address(&address))return errno;
    fd=socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if(fd<0)return errno;
    PG_TRY(); {
        status=connect(fd,(struct sockaddr*)&address,sizeof(address));
        if(status!=0) {
            if(errno!=EINPROGRESS || !gp_pdp_wait_io(fd,POLLOUT,deadline))error=errno;
            else if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&error_length)<0)error=errno;
        }
        if(error==0 && (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&peer_length)<0 || peer.uid!=geteuid()))error=EACCES;
        if(error==0 && (!gp_pdp_transfer(fd,&length,sizeof(length),true,deadline) || !gp_pdp_transfer(fd,(void*)json,strlen(json),true,deadline) || !gp_pdp_transfer(fd,response,sizeof(response),false,deadline)))error=errno;
        if(error==0) {
            memcpy(&value,response,4);
            if(ntohl(value)!=1)error=EPROTO;
            memcpy(&value,response+4,4);*decision=ntohl(value);
            memcpy(&wide,response+8,8);*policy_id=(int64)be64toh(wide);
            memcpy(&value,response+24,4);*pid=ntohl(value);
            memcpy(&value,response+28,4);value=ntohl(value);
            if(value>GP_PDP_MAX_TEXT || *pid!=(uint32)peer.pid)error=EPROTO;
            if(error==0 && expression!=NULL) {
                *expression=palloc(value+1);
                if(value>0 && !gp_pdp_transfer(fd,*expression,value,false,deadline))error=errno;
                (*expression)[value]='\0';
            }
        }
    } PG_CATCH(); {close(fd);PG_RE_THROW();} PG_END_TRY();
    close(fd);return error;
}

static void json_string(StringInfo out,const char *value) {
    char *utf8=pg_server_to_any(value?value:"",strlen(value?value:""),PG_UTF8);
    escape_json(out,utf8);
    if(utf8!=value && value!=NULL)pfree(utf8);
}

static List *member_roles(Oid user) {
    List *roles=list_make1_oid(user);
    ListCell *cell;
    foreach(cell,roles) {
        Oid member=lfirst_oid(cell);
        CatCList *members=SearchSysCacheList1(AUTHMEMMEMROLE,ObjectIdGetDatum(member));
        int index;
        for(index=0;index<members->n_members;index++) {
            Form_pg_auth_members membership=(Form_pg_auth_members)GETSTRUCT(&members->members[index]->tuple);
            roles=list_append_unique_oid(roles,membership->roleid);
        }
        ReleaseSysCacheList(members);
    }
    return roles;
}

#endif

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

#ifdef GP_PDP_DSM_TEST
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
#endif

static bool check_relations(List *range_table, Oid schema, bool report_error) {
    ListCell *cell;
    Oid user = GetOuterUserId();
#ifdef GP_PDP_DSM_TEST
    SdpAuthzRequestContext context = {0};
    SdpAuthzRangerRequest request = {0};
    SdpAuthzResource *resources = NULL;
    size_t capacity = 0;
    char address[INET6_ADDRSTRLEN];
#else
    StringInfoData out;
    List *groups = member_roles(user);
    bool first = true;
    uint32 decision = 0, pid = 0;
    int64 policy_id = -1;
    char *reason = NULL;
    int error;
#endif
    static const struct { AclMode bit; SdpAuthzOperation operation; const char *name; } rights[] = {
        {ACL_SELECT, SDP_AUTHZ_OP_SELECT, "select"},
        {ACL_INSERT, SDP_AUTHZ_OP_INSERT, "insert"},
        {ACL_UPDATE, SDP_AUTHZ_OP_UPDATE, "update"},
        {ACL_DELETE, SDP_AUTHZ_OP_DELETE, "delete"},
        {ACL_TRUNCATE, SDP_AUTHZ_OP_TRUNCATE, "truncate"},
#ifndef GP_PDP_DSM_TEST
        {ACL_REFERENCES, SDP_AUTHZ_OP_NONE, "references"},
        {ACL_TRIGGER, SDP_AUTHZ_OP_NONE, "trigger"}
#endif
    };
#ifndef GP_PDP_DSM_TEST
    initStringInfo(&out);
    appendStringInfo(&out,"{\"version\":1,\"backendPid\":%d,\"statementId\":" INT64_FORMAT ",\"checks\":[",MyProcPid,GetCurrentStatementStartTimestamp());
#endif
    foreach(cell,range_table) {
        RangeTblEntry *rte=lfirst(cell);
        char *table,*owner;
        int operation;
#ifdef GP_PDP_DSM_TEST
        SdpAuthzResourceType resource_type;
#endif
        if(rte->rtekind!=RTE_RELATION || rte->requiredPerms==0 || get_rel_namespace(rte->relid)!=schema)continue;
#ifdef GP_PDP_DSM_TEST
        if (rte->requiredPerms & ~(ACL_SELECT | ACL_INSERT | ACL_UPDATE | ACL_DELETE | ACL_TRUNCATE)) {
            if (!report_error) return false;
            ereport(ERROR, (errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
                            errmsg("gp_pdp cannot represent the requested privilege in the sdp_authz operation set")));
        }
#else
        if(rte->requiredPerms & ~(ACL_SELECT|ACL_INSERT|ACL_UPDATE|ACL_DELETE|ACL_TRUNCATE|ACL_REFERENCES|ACL_TRIGGER))elog(ERROR,"gp_pdp cannot map native relation privilege");
#endif
        {
            HeapTuple tuple=SearchSysCache1(RELOID,ObjectIdGetDatum(rte->relid));
            if(!HeapTupleIsValid(tuple))elog(ERROR,"gp_pdp relation disappeared");
            owner=GetUserNameFromId(((Form_pg_class)GETSTRUCT(tuple))->relowner);
#ifdef GP_PDP_DSM_TEST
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
#endif
            ReleaseSysCache(tuple);
        }
        table=get_rel_name(rte->relid);
        if(table==NULL)elog(ERROR,"gp_pdp could not resolve relation %u",rte->relid);
        for(operation=0;operation<lengthof(rights);operation++) {
            size_t n_columns;
            const char **columns;
#ifdef GP_PDP_DSM_TEST
            SdpAuthzResource resource = {0};
#else
            bool first_group = true;
            ListCell *role;
            size_t col;
#endif
            if(!(rte->requiredPerms & rights[operation].bit))continue;
            columns = column_names(rte, rights[operation].bit, &n_columns);
#ifdef GP_PDP_DSM_TEST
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
#else
            if(!first)appendStringInfoChar(&out,',');
            first=false;
            appendStringInfoString(&out,"{\"user\":");json_string(&out,GetUserNameFromId(user));
            appendStringInfoString(&out,",\"userGroups\":[");
            foreach(role,groups) {Oid id=lfirst_oid(role);if(id==user)continue;if(!first_group)appendStringInfoChar(&out,',');first_group=false;json_string(&out,GetUserNameFromId(id));}
            appendStringInfoString(&out,"],\"accessType\":");json_string(&out,rights[operation].name);
            appendStringInfoString(&out,",\"requestData\":");json_string(&out,debug_query_string);
            appendStringInfoString(&out,",\"resource\":{\"ownerUser\":");json_string(&out,owner);
            appendStringInfoString(&out,",\"elements\":{\"database\":");json_string(&out,protected_database);
            appendStringInfoString(&out,",\"schema\":");json_string(&out,protected_schema);
            appendStringInfoString(&out,",\"table\":");json_string(&out,table);
            appendStringInfoString(&out,"}},\"columns\":[");
            for (col = 0; col < n_columns; col++) {
                if (col) appendStringInfoChar(&out, ',');
                json_string(&out, columns[col]);
            }
            appendStringInfoString(&out, "]}");
#endif
        }
    }
#ifdef GP_PDP_DSM_TEST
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
#else
    if (first) return true;
    appendStringInfoString(&out, "]}");
    if(out.len>65536)elog(ERROR,"gp_pdp request exceeds 64 KiB");
    error=exchange(out.data,&decision,&policy_id,&pid,&reason);
    if(error==0 && decision==GP_PDP_PERMIT)return true;
    if(!report_error)return false;
    if(error)ereport(ERROR,(errcode(ERRCODE_CONNECTION_FAILURE),errmsg(GP_PDP_NAME " unavailable; access blocked"),errdetail("%s",strerror(error))));
    if(decision==GP_PDP_DENY)ereport(ERROR,(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),errmsg(GP_PDP_NAME " denied access for role %s",GetUserNameFromId(user)),errdetail("Policy ID " INT64_FORMAT "%s%s",policy_id,reason[0]?". ":"",reason)));
    if(decision==5)ereport(ERROR,(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),errmsg(GP_PDP_NAME " requires masking or row filtering; SQL execution blocked"),errdetail("Policy ID " INT64_FORMAT " requires query rewrite enforcement.",policy_id)));
    if(decision==6)ereport(ERROR,(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),errmsg(GP_PDP_NAME " snapshot changed since SQL planning; replan required")));
    ereport(ERROR,(errcode(ERRCODE_CONNECTION_FAILURE),errmsg(GP_PDP_NAME " evaluation failed; access blocked"),reason && reason[0] ? errdetail("%s",reason) : 0));
    return false;
#endif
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

void _PG_init(void) {
#ifndef GP_PDP_DSM_TEST
    BackgroundWorker worker={0};
#endif
    if(!process_shared_preload_libraries_in_progress || Gp_role!=GP_ROLE_DISPATCH)return;
#ifdef GP_PDP_DSM_TEST
    load_file("$libdir/sdp_authz", false);
#else
    authz_settings = sdp_authz_register_gucs();
#endif
    DefineCustomStringVariable("gp_pdp.database","Protected database.",NULL,&protected_database,"analytics",PGC_POSTMASTER,0,NULL,NULL,NULL);
    DefineCustomStringVariable("gp_pdp.schema","Protected schema.",NULL,&protected_schema,"public",PGC_POSTMASTER,0,NULL,NULL,NULL);
    DefineCustomStringVariable("gp_pdp.policy_file","Full snapshot file.",NULL,&policy_file,"",PGC_POSTMASTER,0,NULL,NULL,NULL);
    DefineCustomStringVariable("gp_pdp.roles_file","Full RangerRoles snapshot file.",NULL,&roles_file,"",PGC_POSTMASTER,0,NULL,NULL,NULL);
    DefineCustomStringVariable("gp_pdp.tags_file","Full ServiceTags snapshot file.",NULL,&tags_file,"",PGC_POSTMASTER,0,NULL,NULL,NULL);
    DefineCustomStringVariable("gp_pdp.userstore_file","Full RangerUserStore snapshot file.",NULL,&userstore_file,"",PGC_POSTMASTER,0,NULL,NULL,NULL);
    DefineCustomIntVariable("gp_pdp.timeout_ms","PDP deadline in milliseconds.",NULL,&timeout_ms,2500,100,60000,PGC_POSTMASTER,0,NULL,NULL,NULL);
    previous_permissions=ExecutorCheckPerms_hook;ExecutorCheckPerms_hook=check_permissions;
#ifndef GP_PDP_DSM_TEST
    worker.bgw_flags=BGWORKER_SHMEM_ACCESS;
    worker.bgw_start_time=BgWorkerStart_RecoveryFinished;
    worker.bgw_restart_time=2;
    strlcpy(worker.bgw_name,GP_PDP_WORKER_NAME,BGW_MAXLEN);strlcpy(worker.bgw_library_name,"gp_pdp",BGW_MAXLEN);strlcpy(worker.bgw_function_name,"gp_pdp_worker_main",BGW_MAXLEN);RegisterBackgroundWorker(&worker);
#endif
}

#ifndef GP_PDP_DSM_TEST
void gp_pdp_worker_main(Datum ignored) {
    char *default_policy = psprintf("%s/gp_pdp.policies.json", DataDir);
    GpPdpFiles files = {authz_settings->service, policy_file[0] ? policy_file : default_policy,
                        roles_file, tags_file, userstore_file};
    elog(LOG, "gp_pdp shmem test worker pid=%d bgw_flags=%d BGWORKER_SHMEM_ACCESS=%d",
         MyProcPid, MyBgworkerEntry->bgw_flags, BGWORKER_SHMEM_ACCESS);
    gp_pdp_serve(&files, timeout_ms);
}

Datum gp_pdp_pid(PG_FUNCTION_ARGS) {
    uint32 decision=0,pid=0;int64 policy=-1;
    int error=exchange("{\"version\":1,\"ping\":true}",&decision,&policy,&pid,NULL);
    if(error || decision!=4)ereport(ERROR,(errcode(ERRCODE_CONNECTION_FAILURE),errmsg(GP_PDP_NAME " is not ready")));
    PG_RETURN_INT32(pid);
}
#endif
