-- Run in a new psql session against the GP6 coordinator. See native-test.md.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL sdp_test.test_schema = :'test_schema';
SET LOCAL sdp_test.test_table = :'test_table';
SET LOCAL sdp_test.deny_policy_id = :'deny_policy_id';

DO $preflight$
DECLARE
    status json;
BEGIN
    IF version() !~ 'Greenplum Database 6[.]' THEN
        RAISE EXCEPTION 'Expected Greenplum 6, got %', version();
    END IF;
    IF current_setting('gp_pdp.database') <> current_database()
       OR current_setting('gp_pdp.schema') <> current_setting('sdp_test.test_schema') THEN
        RAISE EXCEPTION 'The hook protects %.%, requested %.%',
            current_setting('gp_pdp.database'), current_setting('gp_pdp.schema'),
            current_database(), current_setting('sdp_test.test_schema');
    END IF;
    IF current_setting('sdp_test.deny_policy_id')::bigint < 0 THEN
        RAISE EXCEPTION 'Expected a non-negative Ranger policy ID';
    END IF;
    status := gp_pdp_dsm_status()::json;
    IF (status->>'refresh_blocked')::boolean IS DISTINCT FROM false
       OR coalesce((status->>'handle')::bigint, 0) = 0 THEN
        RAISE EXCEPTION 'DSM snapshot unavailable: %', status->>'last_error';
    END IF;
    PERFORM set_config('sdp_test.start_evals', status->>'eval_count', true);
    RAISE NOTICE 'DSM ready: policy version %, generation %, worker PID %',
        status->>'version', status->>'generation', status->>'worker_pid';
END
$preflight$;

SET LOCAL ROLE :"test_role";
DO $access$
DECLARE
    target text := format('%I.%I', current_setting('sdp_test.test_schema'),
                                    current_setting('sdp_test.test_table'));
    relation_id regclass := target::regclass;
    expected_id bigint := current_setting('sdp_test.deny_policy_id')::bigint;
    message text;
    detail text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE oid = relation_id
                   AND relkind = 'r' AND relstorage IN ('h', 'a', 'c')) THEN
        RAISE EXCEPTION 'Expected a regular Greenplum test table: %', target;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid = relation_id
               AND NOT tgisinternal AND tgenabled <> 'D')
       OR EXISTS (SELECT 1 FROM pg_catalog.pg_rewrite WHERE ev_class = relation_id) THEN
        RAISE EXCEPTION 'Use a test table without application triggers or rewrite rules: %', target;
    END IF;
    IF NOT has_schema_privilege(current_setting('sdp_test.test_schema'), 'USAGE')
       OR NOT has_table_privilege(relation_id, 'SELECT')
       OR NOT has_table_privilege(relation_id, 'INSERT') THEN
        RAISE EXCEPTION 'Role % needs schema USAGE and table SELECT and INSERT on %',
            current_user, target;
    END IF;

    EXECUTE format('SELECT 1 FROM %s LIMIT 1', target);
    RAISE NOTICE 'PERMIT SELECT on % for %', target, current_user;
    BEGIN
        -- Request INSERT permission without producing rows or consuming defaults.
        EXECUTE format('INSERT INTO %s SELECT NULL WHERE false', target);
        RAISE EXCEPTION 'Unexpected PERMIT for INSERT on % for %', target, current_user;
    EXCEPTION WHEN insufficient_privilege THEN
        GET STACKED DIAGNOSTICS message = MESSAGE_TEXT, detail = PG_EXCEPTION_DETAIL;
        IF message <> format('sdp_authz denied access for role %s', current_user)
           OR substring(detail FROM '^Policy ID ([0-9]+)([.] |$)')::bigint
                IS DISTINCT FROM expected_id THEN
            RAISE EXCEPTION 'Unexpected 42501 for INSERT: %, DETAIL: %, expected policy %',
                message, detail, expected_id;
        END IF;
        RAISE NOTICE 'DENY INSERT on % for %: SQLSTATE 42501, %', target, current_user, detail;
    END;
END
$access$;
RESET ROLE;

DO $verify_backend$
DECLARE
    status json := gp_pdp_dsm_status()::json;
    evaluations bigint := (status->>'eval_count')::bigint - current_setting('sdp_test.start_evals')::bigint;
BEGIN
    IF (status->>'refresh_blocked')::boolean IS DISTINCT FROM false
       OR (status->>'eval_pid')::int IS DISTINCT FROM pg_backend_pid()
       OR coalesce(evaluations, 0) < 2 THEN
        RAISE EXCEPTION 'Expected two DSM evaluations in this backend: %', status;
    END IF;
    RAISE NOTICE 'Backend PID % performed % DSM evaluations', pg_backend_pid(), evaluations;
END
$verify_backend$;
ROLLBACK;
\echo PASS GP6 DSM permit/deny
