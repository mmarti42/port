-- One-time setup for --gp6-faults only, on a fresh isolated GP6 test cluster.
\set ON_ERROR_STOP on
BEGIN;
CREATE ROLE alice;
CREATE ROLE bob;
CREATE ROLE reporters;
CREATE ROLE group_reader;
GRANT reporters TO group_reader;
CREATE TABLE public.orders(id integer, customer text) DISTRIBUTED BY(id);
CREATE TABLE public.orders2(id integer) DISTRIBUTED BY(id);
CREATE TABLE public.reports(id integer) DISTRIBUTED BY(id);
INSERT INTO public.orders VALUES(1,'Alice order'),(2,'Bob order');
INSERT INTO public.orders2 VALUES(1);
INSERT INTO public.reports VALUES(7);
GRANT USAGE ON SCHEMA public TO alice,bob,group_reader;
GRANT SELECT,INSERT ON public.orders,public.orders2,public.reports TO alice,bob,group_reader;
COMMIT;
