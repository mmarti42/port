CREATE FUNCTION gp_pdp_dsm_status() RETURNS text
AS 'MODULE_PATHNAME', 'gp_pdp_dsm_status'
LANGUAGE C VOLATILE EXECUTE ON MASTER;

CREATE FUNCTION gp_pdp_dsm_hold(bigint, integer) RETURNS text
AS 'MODULE_PATHNAME', 'gp_pdp_dsm_hold'
LANGUAGE C VOLATILE STRICT EXECUTE ON MASTER;

REVOKE ALL ON FUNCTION gp_pdp_dsm_status() FROM PUBLIC;
REVOKE ALL ON FUNCTION gp_pdp_dsm_hold(bigint, integer) FROM PUBLIC;

CREATE FUNCTION gp_pdp_dsm_resize_probe(integer, integer) RETURNS text
AS 'MODULE_PATHNAME', 'gp_pdp_dsm_resize_probe'
LANGUAGE C VOLATILE STRICT EXECUTE ON MASTER;

REVOKE ALL ON FUNCTION gp_pdp_dsm_resize_probe(integer, integer) FROM PUBLIC;
