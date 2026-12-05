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
#include "optimizer/planner.h"
#include "nodes/nodeFuncs.h"
#include "parser/analyze.h"
#include "parser/parser.h"
#include "rewrite/rewriteManip.h"
#include "tcop/tcopprot.h"
#include "utils/builtins.h"
#include "utils/catcache.h"
#include "utils/guc.h"
#include "utils/json.h"
#include "utils/lsyscache.h"
#include "utils/rel.h"
#include "utils/syscache.h"
#include "utils/timestamp.h"
#include "mb/pg_wchar.h"
#include "gp_pdp_go.h"
#include "gp_pdp_worker.h"
#ifdef GP_PDP_DSM_TEST
#include "pg_dsm.h"
#include "libpq/libpq-be.h"
#endif

PG_MODULE_MAGIC;
PG_FUNCTION_INFO_V1(gp_pdp_pid);
void _PG_init(void);
void gp_pdp_worker_main(Datum ignored);

static ExecutorCheckPerms_hook_type previous_permissions;
static planner_hook_type previous_planner;
static ExecutorStart_hook_type previous_executor_start;
static uint32 active_plan_id, next_plan_id, planning_plan_id;
static char *protected_database, *protected_schema, *policy_file, *service_name;
static char *roles_file, *tags_file, *userstore_file;
static int timeout_ms;

static int exchange(const char *json, uint32 *decision, int64 *policy_id, uint32 *pid, char **expression) {
#ifdef GP_PDP_DSM_TEST
    return gp_dsm_backend_check(json, service_name, decision, policy_id, pid, expression);
#else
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
#endif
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

static void columns_json(StringInfo out,RangeTblEntry *rte,AclMode permission) {
    Bitmapset *columns=permission==ACL_SELECT?rte->selectedCols:rte->modifiedCols;
    Relation relation;
    TupleDesc desc;
    bool first=true,whole=bms_is_member(-FirstLowInvalidHeapAttributeNumber,columns);
    int index;
    appendStringInfoString(out,"[");
    relation=relation_open(rte->relid,NoLock);desc=RelationGetDescr(relation);
    for(index=0;index<desc->natts;index++) {
        Form_pg_attribute attribute=TupleDescAttr(desc,index);
        if(attribute->attisdropped || (!whole && !bms_is_member(attribute->attnum-FirstLowInvalidHeapAttributeNumber,columns)))continue;
        if(!first)appendStringInfoChar(out,',');
        first=false;json_string(out,NameStr(attribute->attname));
    }
    for(index=FirstLowInvalidHeapAttributeNumber+1;index<0;index++) {
        const FormData_pg_attribute *attribute;
        if(!bms_is_member(index-FirstLowInvalidHeapAttributeNumber,columns))continue;
        attribute=SystemAttributeDefinition(index,relation->rd_rel->relhasoids);
        if(!first)appendStringInfoChar(out,',');
        first=false;json_string(out,NameStr(attribute->attname));
    }
    relation_close(relation,NoLock);appendStringInfoChar(out,']');
}

static bool check_permissions(List *range_table,bool report_error) {
    ListCell *cell,*role;
    Oid schema,user;
    List *groups;
    StringInfoData out;
    bool first=true;
    uint32 decision=0,pid=0;
    int64 policy_id=-1;
    char *reason=NULL;
    int error;
    struct {AclMode bit;const char *name;} rights[]={
        {ACL_SELECT,"select"},{ACL_INSERT,"insert"},{ACL_UPDATE,"update"},{ACL_DELETE,"delete"},{ACL_TRUNCATE,"truncate"},{ACL_REFERENCES,"references"},{ACL_TRIGGER,"trigger"}
    };
    if(previous_permissions && !previous_permissions(range_table,report_error))return false;
    if(Gp_role!=GP_ROLE_DISPATCH || !OidIsValid(MyDatabaseId) || get_database_oid(protected_database,true)!=MyDatabaseId)return true;
    schema=get_namespace_oid(protected_schema,true);if(!OidIsValid(schema))return true;
    user=GetOuterUserId();groups=member_roles(user);
    initStringInfo(&out);
    appendStringInfo(&out,"{\"version\":1,\"backendPid\":%d,\"statementId\":" INT64_FORMAT ",\"planId\":%u,\"checks\":[",MyProcPid,GetCurrentStatementStartTimestamp(),active_plan_id);
    foreach(cell,range_table) {
        RangeTblEntry *rte=lfirst(cell);
        char *table,*owner;
        int operation;
        if(rte->rtekind!=RTE_RELATION || rte->requiredPerms==0 || get_rel_namespace(rte->relid)!=schema)continue;
        {
            HeapTuple tuple=SearchSysCache1(RELOID,ObjectIdGetDatum(rte->relid));
            if(!HeapTupleIsValid(tuple))elog(ERROR,"gp_pdp relation disappeared");
            owner=GetUserNameFromId(((Form_pg_class)GETSTRUCT(tuple))->relowner);
            ReleaseSysCache(tuple);
        }
        table=get_rel_name(rte->relid);
        if(table==NULL)elog(ERROR,"gp_pdp could not resolve relation %u",rte->relid);
        for(operation=0;operation<lengthof(rights);operation++) {
            bool first_group=true;
            if(!(rte->requiredPerms & rights[operation].bit))continue;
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
            appendStringInfoString(&out,"}},\"columns\":");columns_json(&out,rte,rights[operation].bit);appendStringInfoChar(&out,'}');
        }
        pfree(table);pfree(owner);
        if(rte->requiredPerms & ~(ACL_SELECT|ACL_INSERT|ACL_UPDATE|ACL_DELETE|ACL_TRUNCATE|ACL_REFERENCES|ACL_TRIGGER))elog(ERROR,"gp_pdp cannot map native relation privilege");
    }
    list_free(groups);appendStringInfoChar(&out,']');
    if(first){pfree(out.data);return true;}
#ifdef GP_PDP_DSM_TEST
    if (gp_audit_enabled()) {
        int checks_length = out.len;
        char address[INET6_ADDRSTRLEN];
        if (MyProcPort) {
            const struct sockaddr_storage *addr = &MyProcPort->raddr.addr;
            const void *ip = NULL;
            if (addr->ss_family == AF_INET) ip = &((const struct sockaddr_in *)addr)->sin_addr;
            if (addr->ss_family == AF_INET6) ip = &((const struct sockaddr_in6 *)addr)->sin6_addr;
            if (ip && inet_ntop(addr->ss_family, ip, address, sizeof(address))) {
                appendStringInfoString(&out,",\"clientIP\":");
                json_string(&out,address);
            }
        }
        appendStringInfo(&out,",\"sessionId\":\"%d\"",gp_session_id);
        if (application_name && *application_name) {
            appendStringInfoString(&out,",\"clientType\":");
            json_string(&out,application_name);
        }
        /* Optional audit metadata must not change the 64 KiB ACCESS limit. */
        if (out.len >= GP_PDP_MAX_REQUEST) {
            out.len = checks_length;
            out.data[out.len] = '\0';
        }
    }
#endif
    appendStringInfoChar(&out,'}');
    if(out.len>65536)elog(ERROR,"gp_pdp request exceeds 64 KiB");
    error=exchange(out.data,&decision,&policy_id,&pid,&reason);pfree(out.data);
    if(error==0 && decision==GP_PDP_PERMIT){pfree(reason);return true;}
    if(!report_error)return false;
    if(error)ereport(ERROR,(errcode(ERRCODE_CONNECTION_FAILURE),errmsg(GP_PDP_ENGINE " PDP unavailable; access blocked"),errdetail("%s",strerror(error))));
    if(decision==GP_PDP_DENY)ereport(ERROR,(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),errmsg(GP_PDP_ENGINE " PDP denied access for role %s",GetUserNameFromId(user)),errdetail("Policy ID " INT64_FORMAT "%s%s",policy_id,reason[0]?". ":"",reason)));
    if(decision==5)ereport(ERROR,(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),errmsg(GP_PDP_ENGINE " PDP requires masking or row filtering; SQL execution blocked"),errdetail("Policy ID " INT64_FORMAT " requires query rewrite enforcement.",policy_id)));
    if(decision==6)ereport(ERROR,(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),errmsg(GP_PDP_ENGINE " PDP snapshot changed since SQL planning; replan required")));
    ereport(ERROR,(errcode(ERRCODE_CONNECTION_FAILURE),errmsg(GP_PDP_ENGINE " PDP evaluation failed; access blocked"),reason && reason[0] ? errdetail("%s",reason) : 0));
    return false;
}

static bool protected_relation(Oid relid) {
    return OidIsValid(MyDatabaseId) && get_database_oid(protected_database,true)==MyDatabaseId &&
           get_rel_namespace(relid)==get_namespace_oid(protected_schema,true);
}

static char *filter_expression(RangeTblEntry *rte) {
    StringInfoData out;
    uint32 decision=0,pid=0;
    int64 policy=-1;
    char *expression=NULL,*table=get_rel_name(rte->relid),*owner;
    List *groups=member_roles(GetOuterUserId());
    ListCell *cell;
    bool first=true;
    HeapTuple tuple=SearchSysCache1(RELOID,ObjectIdGetDatum(rte->relid));
    int error;
    if(!HeapTupleIsValid(tuple))elog(ERROR,"gp_pdp relation disappeared while planning");
    owner=GetUserNameFromId(((Form_pg_class)GETSTRUCT(tuple))->relowner);ReleaseSysCache(tuple);
    initStringInfo(&out);
    appendStringInfo(&out,"{\"version\":1,\"mode\":\"rowfilter\",\"backendPid\":%d,\"statementId\":" INT64_FORMAT ",\"planId\":%u,\"checks\":[{\"user\":",MyProcPid,GetCurrentStatementStartTimestamp(),planning_plan_id);
    json_string(&out,GetUserNameFromId(GetOuterUserId()));appendStringInfoString(&out,",\"userGroups\":[");
    foreach(cell,groups){Oid id=lfirst_oid(cell);if(id==GetOuterUserId())continue;if(!first)appendStringInfoChar(&out,',');first=false;json_string(&out,GetUserNameFromId(id));}
    appendStringInfoString(&out,"],\"accessType\":\"select\",\"requestData\":");json_string(&out,debug_query_string);
    appendStringInfoString(&out,",\"resource\":{\"ownerUser\":");json_string(&out,owner);
    appendStringInfoString(&out,",\"elements\":{\"database\":");json_string(&out,protected_database);
    appendStringInfoString(&out,",\"schema\":");json_string(&out,protected_schema);
    appendStringInfoString(&out,",\"table\":");json_string(&out,table);appendStringInfoString(&out,"}}}]}");
    error=exchange(out.data,&decision,&policy,&pid,&expression);
    pfree(out.data);pfree(table);pfree(owner);list_free(groups);
    if(error)ereport(ERROR,(errcode(ERRCODE_CONNECTION_FAILURE),errmsg("Go PDP unavailable during SQL planning; access blocked"),errdetail("%s",strerror(error))));
    if(decision==GP_PDP_DENY)ereport(ERROR,(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),errmsg("Go PDP denied access during SQL planning"),errdetail("Policy ID " INT64_FORMAT "%s%s",policy,expression[0]?". ":"",expression)));
    if(decision!=1)ereport(ERROR,(errcode(ERRCODE_CONNECTION_FAILURE),errmsg("Go PDP evaluation failed during SQL planning; access blocked")));
    return expression;
}

static bool rewrite_rows(Query *query) {
    ListCell *cell;
    int rtindex=0;
    bool protected=false;
    foreach(cell,query->cteList){CommonTableExpr *cte=lfirst(cell);if(IsA(cte->ctequery,Query))protected=rewrite_rows((Query*)cte->ctequery)||protected;}
    foreach(cell,query->rtable) {
        RangeTblEntry *rte=lfirst(cell);
        char *expression;
        rtindex++;
        if(rte->rtekind==RTE_SUBQUERY){protected=rewrite_rows(rte->subquery)||protected;continue;}
        if(rte->rtekind!=RTE_RELATION || rte->requiredPerms==0 || !protected_relation(rte->relid))continue;
        protected=true;
        if(!(rte->requiredPerms&ACL_SELECT))continue;
        expression=filter_expression(rte);
        if(expression[0]) {
            StringInfoData sql;
            List *raw;
            Query *filter;
            Node *qual;
            if(query->commandType!=CMD_SELECT || strcmp(GetConfigOption("optimizer",false,false),"off")!=0)
                ereport(ERROR,(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),errmsg("Go PDP row filters require SELECT with optimizer=off")));
            initStringInfo(&sql);appendStringInfo(&sql,"SELECT 1 FROM ONLY %s WHERE (%s)",quote_qualified_identifier(protected_schema,get_rel_name(rte->relid)),expression);
            raw=raw_parser(sql.data);
            if(list_length(raw)!=1)ereport(ERROR,(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),errmsg("Go PDP row filter must be a single SQL expression")));
            filter=parse_analyze(linitial(raw),sql.data,NULL,0);
            if(filter->hasSubLinks || filter->hasAggs || filter->hasWindowFuncs || list_length(filter->rtable)!=1)
                ereport(ERROR,(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),errmsg("Go PDP row filter contains an unsupported subquery or aggregate")));
            qual=copyObject(filter->jointree->quals);ChangeVarNodes(qual,1,rtindex,0);
            rte->securityQuals=lappend(rte->securityQuals,qual);
            pfree(sql.data);
        }
        pfree(expression);
    }
    return protected;
}

static PlannedStmt *pdp_planner(Query *query,int cursor_options,ParamListInfo parameters) {
    StringInfoData out;
    uint32 decision=0,pid=0;
    int64 policy=-1;
    int error;
    bool protected;
    uint32 candidate,saved=planning_plan_id;
    if(next_plan_id==UINT_MAX)elog(ERROR,"gp_pdp plan identifier exhausted; reconnect required");
    candidate=++next_plan_id;planning_plan_id=candidate;
    PG_TRY();{protected=rewrite_rows(query);}PG_CATCH();{planning_plan_id=saved;PG_RE_THROW();}PG_END_TRY();
    planning_plan_id=saved;
    if(!protected)return previous_planner?previous_planner(query,cursor_options,parameters):standard_planner(query,cursor_options,parameters);
    query->queryId=candidate;
    initStringInfo(&out);
    appendStringInfo(&out,"{\"version\":1,\"mode\":\"plan\",\"backendPid\":%d,\"statementId\":" INT64_FORMAT ",\"planId\":%u,\"rewroteRows\":true}",MyProcPid,GetCurrentStatementStartTimestamp(),query->queryId);
    error=exchange(out.data,&decision,&policy,&pid,NULL);pfree(out.data);
    if(error || decision!=1)ereport(ERROR,(errcode(ERRCODE_CONNECTION_FAILURE),errmsg("Go PDP could not register SQL plan; access blocked")));
    return previous_planner?previous_planner(query,cursor_options,parameters):standard_planner(query,cursor_options,parameters);
}

static void pdp_executor_start(QueryDesc *query,int flags) {
    uint32 saved=active_plan_id;
    active_plan_id=query->plannedstmt->queryId;
    PG_TRY();{if(previous_executor_start)previous_executor_start(query,flags);else standard_ExecutorStart(query,flags);}
    PG_CATCH();{active_plan_id=saved;PG_RE_THROW();}PG_END_TRY();
    active_plan_id=saved;
}

void _PG_init(void) {
    BackgroundWorker worker={0};
    if(!process_shared_preload_libraries_in_progress || Gp_role!=GP_ROLE_DISPATCH)return;
    DefineCustomStringVariable("gp_pdp.database","Protected database.",NULL,&protected_database,"analytics",PGC_POSTMASTER,0,NULL,NULL,NULL);
    DefineCustomStringVariable("gp_pdp.schema","Protected schema.",NULL,&protected_schema,"public",PGC_POSTMASTER,0,NULL,NULL,NULL);
    DefineCustomStringVariable("gp_pdp.policy_file","Full snapshot file.",NULL,&policy_file,"",PGC_POSTMASTER,0,NULL,NULL,NULL);
    DefineCustomStringVariable("gp_pdp.roles_file","Full RangerRoles snapshot file.",NULL,&roles_file,"",PGC_POSTMASTER,0,NULL,NULL,NULL);
    DefineCustomStringVariable("gp_pdp.tags_file","Full ServiceTags snapshot file.",NULL,&tags_file,"",PGC_POSTMASTER,0,NULL,NULL,NULL);
    DefineCustomStringVariable("gp_pdp.userstore_file","Full RangerUserStore snapshot file.",NULL,&userstore_file,"",PGC_POSTMASTER,0,NULL,NULL,NULL);
    DefineCustomStringVariable("gp_pdp.service","Ranger service instance.",NULL,&service_name,"gpdb_dev",PGC_POSTMASTER,0,NULL,NULL,NULL);
    DefineCustomIntVariable("gp_pdp.timeout_ms","PDP deadline in milliseconds.",NULL,&timeout_ms,2500,100,60000,PGC_POSTMASTER,0,NULL,NULL,NULL);
    previous_permissions=ExecutorCheckPerms_hook;ExecutorCheckPerms_hook=check_permissions;
#if !defined(GP_PDP_CPP_SHMEM_TEST) && !defined(GP_PDP_DSM_TEST)
    previous_planner=planner_hook;planner_hook=pdp_planner;
    previous_executor_start=ExecutorStart_hook;ExecutorStart_hook=pdp_executor_start;
#endif
    worker.bgw_flags=0;worker.bgw_start_time=BgWorkerStart_RecoveryFinished;worker.bgw_restart_time=2;
#if defined(GP_PDP_CPP_SHMEM_TEST) || defined(GP_PDP_DSM_TEST)
    worker.bgw_flags=BGWORKER_SHMEM_ACCESS;
#endif
#ifdef GP_PDP_DSM_TEST
    gp_dsm_register();
#endif
    strlcpy(worker.bgw_name,GP_PDP_ENGINE " Ranger PDP",BGW_MAXLEN);strlcpy(worker.bgw_library_name,"gp_pdp",BGW_MAXLEN);strlcpy(worker.bgw_function_name,"gp_pdp_worker_main",BGW_MAXLEN);RegisterBackgroundWorker(&worker);
}

void gp_pdp_worker_main(Datum ignored) {
#ifdef GP_PDP_DSM_TEST
    gp_dsm_publisher(service_name);
#else
    char *default_policy = psprintf("%s/gp_pdp.policies.json", DataDir);
    GpPdpFiles files = {service_name, policy_file[0] ? policy_file : default_policy,
                        roles_file, tags_file, userstore_file};
#ifdef GP_PDP_CPP_SHMEM_TEST
    elog(LOG, "gp_pdp shmem test worker pid=%d bgw_flags=%d BGWORKER_SHMEM_ACCESS=%d",
         MyProcPid, MyBgworkerEntry->bgw_flags, BGWORKER_SHMEM_ACCESS);
#endif
    gp_pdp_serve(&files, timeout_ms);
#endif
}

Datum gp_pdp_pid(PG_FUNCTION_ARGS) {
#ifdef GP_PDP_DSM_TEST
    PG_RETURN_INT32(gp_dsm_publisher_pid());
#else
    uint32 decision=0,pid=0;int64 policy=-1;
    int error=exchange("{\"version\":1,\"ping\":true}",&decision,&policy,&pid,NULL);
    if(error || decision!=4)ereport(ERROR,(errcode(ERRCODE_CONNECTION_FAILURE),errmsg(GP_PDP_ENGINE " PDP is not ready")));
    PG_RETURN_INT32(pid);
#endif
}
