#!/usr/bin/env bash
set -Eeuo pipefail
. /usr/local/greenplum-db/greenplum_path.sh
export PGPASSWORD="$GREENPLUM_PASSWORD" PGHOST=127.0.0.1 PGUSER=gpadmin PGDATABASE=analytics USER=gpadmin
export MASTER_DATA_DIRECTORY="${GREENPLUM_DATA_DIRECTORY}/master/${GREENPLUM_SEG_PREFIX}-1"
psql -X -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE alice;
CREATE ROLE bob;
CREATE ROLE view_owner;
CREATE ROLE no_native_acl;
CREATE ROLE reporters;
CREATE ROLE group_reader;
GRANT reporters TO group_reader;
CREATE TABLE public.orders(id integer, customer text) DISTRIBUTED BY(id);
CREATE TABLE public.orders2(id integer) DISTRIBUTED BY(id);
CREATE TABLE public.blocked(id integer) DISTRIBUTED BY(id);
CREATE TABLE public.reports(id integer) DISTRIBUTED BY(id);
INSERT INTO public.orders VALUES(1,'Alice order'),(2,'Bob order');
INSERT INTO public.orders2 VALUES(1);
INSERT INTO public.reports VALUES(7);
GRANT SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER ON public.orders,public.orders2,public.blocked,public.reports TO alice,bob,view_owner,group_reader;
GRANT USAGE,CREATE ON SCHEMA public TO view_owner;
SET ROLE view_owner;
CREATE VIEW public.orders_view AS SELECT id,customer FROM public.orders;
CREATE FUNCTION public.owner_count() RETURNS bigint LANGUAGE SQL SECURITY DEFINER AS 'SELECT count(*) FROM public.orders';
RESET ROLE;
GRANT SELECT ON public.orders_view TO alice,bob;
GRANT EXECUTE ON FUNCTION public.owner_count() TO alice,bob;
SQL
cp /opt/gp-pdp/fixtures/policies.json "$MASTER_DATA_DIRECTORY/gp_pdp.policies.json"
chmod 600 "$MASTER_DATA_DIRECTORY/gp_pdp.policies.json"
gpconfig --masteronly -c shared_preload_libraries -v gp_pdp
gpconfig -c optimizer -v off
gpstop -ar
psql -X -v ON_ERROR_STOP=1 -c 'CREATE EXTENSION gp_pdp'
touch /data/gp-pdp.ready
