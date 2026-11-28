MODULE_big = gp_pdp
OBJS = gp_pdp.o
EXTENSION = gp_pdp
DATA = gp_pdp--0.1.sql
PG_CPPFLAGS = -D_GNU_SOURCE
PG_CONFIG = pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)
