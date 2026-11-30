MODULE_big = gp_pdp
OBJS = gp_pdp.o gp_pdp_worker.o
EXTENSION = gp_pdp
DATA = gp_pdp--0.1.sql
PG_CPPFLAGS = -D_GNU_SOURCE
SHLIB_LINK += -ldl
PG_CONFIG = pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)
