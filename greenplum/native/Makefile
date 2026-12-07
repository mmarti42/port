MODULE_big = gp_pdp
MODULES = sdp_authz
OBJS = gp_pdp.o gp_pdp_worker.o
EXTENSION = gp_pdp
DATA = gp_pdp--0.1.sql
PG_CPPFLAGS = -D_GNU_SOURCE
ifeq ($(GP_PDP_DSM_TEST),1)
OBJS = gp_pdp.o pg_dsm.o pg_audit.o
DATA =
DATA_built = dsm-sql/gp_pdp--0.1.sql
PG_CPPFLAGS += -DGP_PDP_DSM_TEST -I$(CURDIR) -I$(CURDIR)/../dsm-runtime
endif
SHLIB_LINK += -ldl
PG_CONFIG = pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)

gp_pdp.o gp_pdp_worker.o: gp_pdp_worker.h
gp_pdp.o sdp_authz.o: sdp_authz.h

ifeq ($(GP_PDP_DSM_TEST),1)
pg_dsm.o: ../dsm-runtime/pg_dsm.c gp_pdp_worker.h sdp_authz.h ../dsm-runtime/pg_dsm.h ../dsm-runtime/fetch.h ../dsm-runtime/pg_audit.h ../dsm-runtime/image.h
	$(COMPILE.c) $(OUTPUT_OPTION) $<

pg_audit.o: ../dsm-runtime/pg_audit.c ../dsm-runtime/pg_audit.h ../dsm-runtime/audit_kafka.h
	$(COMPILE.c) $(OUTPUT_OPTION) $<

dsm-sql/gp_pdp--0.1.sql: gp_pdp--0.1.sql ../dsm-runtime/functions.sql
	mkdir -p dsm-sql
	cat $^ > $@
endif
