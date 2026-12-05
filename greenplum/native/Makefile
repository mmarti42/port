MODULE_big = gp_pdp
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
ifeq ($(GP_PDP_CPP_SHMEM_TEST),1)
PG_CPPFLAGS += -DGP_PDP_CPP_SHMEM_TEST
endif
SHLIB_LINK += -ldl
PG_CONFIG = pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)

ifeq ($(GP_PDP_DSM_TEST),1)
pg_dsm.o: ../dsm-runtime/pg_dsm.c ../dsm-runtime/pg_dsm.h ../dsm-runtime/fetch.h ../dsm-runtime/pg_audit.h ../dsm-runtime/image.h
	$(COMPILE.c) $(OUTPUT_OPTION) $<

pg_audit.o: ../dsm-runtime/pg_audit.c ../dsm-runtime/pg_audit.h ../dsm-runtime/audit_kafka.h
	$(COMPILE.c) $(OUTPUT_OPTION) $<

dsm-sql/gp_pdp--0.1.sql: gp_pdp--0.1.sql ../dsm-runtime/functions.sql
	mkdir -p dsm-sql
	cat $^ > $@
endif
