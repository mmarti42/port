MODULE_big = gp_pdp
OBJS = gp_pdp.o gp_pdp_worker.o sdp_authz.o
EXTENSION = gp_pdp
DATA = gp_pdp--0.1.sql
PG_CPPFLAGS = -D_GNU_SOURCE
ifeq ($(GP_PDP_DSM_TEST),1)
OBJS = gp_pdp.o
SDP_AUTHZ_LIBDIR ?= $(shell $(PG_CONFIG) --pkglibdir)
SHLIB_LINK += -L$(SDP_AUTHZ_LIBDIR) -l:sdp_authz.so -Wl,-rpath,'$$ORIGIN'
DATA =
DATA_built = dsm-sql/gp_pdp--0.1.sql
PG_CPPFLAGS += -DGP_PDP_DSM_TEST -I$(CURDIR) -I$(CURDIR)/../dsm-runtime
else
PG_CPPFLAGS += -DGP_PDP_SOCKET_SETTINGS_ONLY
endif
SHLIB_LINK += -ldl
PG_CONFIG = pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)

gp_pdp.o gp_pdp_worker.o: gp_pdp_worker.h
gp_pdp.o sdp_authz.o: sdp_authz.h sdp_authz_settings.h

ifeq ($(GP_PDP_DSM_TEST),1)
dsm-sql/gp_pdp--0.1.sql: ../dsm-runtime/functions.sql
	mkdir -p dsm-sql
	cat $^ > $@
endif
