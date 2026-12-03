MODULE_big = gp_pdp
OBJS = gp_pdp.o gp_pdp_worker.o
EXTENSION = gp_pdp
DATA = gp_pdp--0.1.sql
PG_CPPFLAGS = -D_GNU_SOURCE
ifeq ($(GP_PDP_CPP_SHMEM_TEST),1)
PG_CPPFLAGS += -DGP_PDP_CPP_SHMEM_TEST
endif
SHLIB_LINK += -ldl
PG_CONFIG = pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)
