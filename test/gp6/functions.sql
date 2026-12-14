CREATE OR REPLACE FUNCTION gp_pdp_pid() RETURNS integer
AS '$libdir/sdpgp-author1', 'gp_pdp_pid'
LANGUAGE C STRICT;

CREATE OR REPLACE FUNCTION gp_pdp_dsm_status() RETURNS text
AS '$libdir/sdpgp-author1', 'gp_pdp_dsm_status'
LANGUAGE C VOLATILE EXECUTE ON MASTER;

CREATE OR REPLACE FUNCTION gp_pdp_dsm_hold(bigint, integer) RETURNS text
AS '$libdir/sdpgp-author1', 'gp_pdp_dsm_hold'
LANGUAGE C VOLATILE STRICT EXECUTE ON MASTER;

REVOKE ALL ON FUNCTION gp_pdp_dsm_status() FROM PUBLIC;
REVOKE ALL ON FUNCTION gp_pdp_dsm_hold(bigint, integer) FROM PUBLIC;

CREATE OR REPLACE FUNCTION gp_pdp_dsm_resize_probe(integer, integer) RETURNS text
AS '$libdir/sdpgp-author1', 'gp_pdp_dsm_resize_probe'
LANGUAGE C VOLATILE STRICT EXECUTE ON MASTER;

REVOKE ALL ON FUNCTION gp_pdp_dsm_resize_probe(integer, integer) FROM PUBLIC;
