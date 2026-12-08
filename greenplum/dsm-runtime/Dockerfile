ARG SDP_AUTHZ_WITH_KAFKA=OFF
FROM engine_base AS module-build
ARG SDP_AUTHZ_WITH_KAFKA
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libcurl4-openssl-dev libkrb5-dev libssl-dev pkg-config && rm -rf /var/lib/apt/lists/*
RUN if [ "$SDP_AUTHZ_WITH_KAFKA" = ON ]; then \
        apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends librdkafka-dev && rm -rf /var/lib/apt/lists/*; \
    fi
COPY greenplum/native/ /src/greenplum/native/
COPY greenplum/dsm-runtime/pg_dsm.c greenplum/dsm-runtime/pg_dsm.h greenplum/dsm-runtime/functions.sql \
     greenplum/dsm-runtime/fetch.h greenplum/dsm-runtime/pg_audit.c greenplum/dsm-runtime/pg_audit_disabled.c greenplum/dsm-runtime/pg_audit.h \
     greenplum/dsm-runtime/audit_kafka.h greenplum/dsm-runtime/image.h /src/greenplum/dsm-runtime/
COPY greenplum/dsm-runtime/image.cpp greenplum/dsm-runtime/image.h greenplum/dsm-runtime/image.hpp greenplum/dsm-runtime/fetch.c \
     greenplum/dsm-runtime/keytab.c greenplum/dsm-runtime/keytab.h greenplum/dsm-runtime/audit_kafka.cpp \
     greenplum/dsm-runtime/audit_event.hpp \
     greenplum/dsm-runtime/measure_objects.cpp greenplum/dsm-runtime/sdp_authz.exports /src/greenplum/dsm-runtime/
RUN bash -ec '. /usr/local/greenplum-db/greenplum_path.sh; \
    cmake -S /src/greenplum/cpp-runtime -B /build -DGP_PDP_BUILD_DSM=ON -DSDP_AUTHZ_WITH_KAFKA="$SDP_AUTHZ_WITH_KAFKA"; \
    cmake --build /build --target sdp_authz --parallel 2; \
    if [ "$SDP_AUTHZ_WITH_KAFKA" = OFF ]; then \
        readelf -d /build/sdp_authz.so > /tmp/needed; \
        if grep -F librdkafka /tmp/needed; then exit 1; fi; \
    fi; \
    nm -D --defined-only /build/sdp_authz.so | cut -d" " -f3 | LC_ALL=C sort > /tmp/exports; \
    printf "%s\n" Pg_magic_func _PG_init sdp_authz_check_v2 sdp_authz_worker_main | LC_ALL=C sort | diff - /tmp/exports'

FROM scratch AS sdp-authz-package
COPY --from=module-build /build/sdp_authz.so /sdp_authz.so
COPY --from=module-build /src/greenplum/native/sdp_authz.h /sdp_authz.h

FROM module-build AS build
COPY greenplum/dsm-runtime/api_probe.c /src/greenplum/dsm-runtime/
RUN bash -ec '. /usr/local/greenplum-db/greenplum_path.sh; \
    cmake -S /src/greenplum/cpp-runtime -B /build -DGP_PDP_BUILD_DSM=ON -DSDP_AUTHZ_TEST_PROBES=ON; \
    cmake --build /build --target sdp_authz sdp_authz_test_core measure-pdp-objects --parallel 2; \
    make -C /src/greenplum/native GP_PDP_DSM_TEST=1 SDP_AUTHZ_LIBDIR=/build install DESTDIR=/build/native; \
    install -Dm755 /build/sdp_authz.so "/build/native$(pg_config --pkglibdir)/sdp_authz.so"; \
    install -Dm644 /src/greenplum/native/sdp_authz.h "/build/native$(pg_config --includedir-server)/sdp_authz.h"; \
    cc -shared -fPIC -I"/build/native$(pg_config --includedir-server)" -I"$(pg_config --includedir-server)" \
       /src/greenplum/dsm-runtime/api_probe.c -L/build -l:sdp_authz.so -Wl,-rpath,"$(pg_config --pkglibdir)" -o /build/api_probe.so'

FROM woblerr/greenplum:6.27.1-ubuntu22.04@sha256:e59bf5a08893c5e7f3c1d6b98e0034e9893ab411eecdfc41e151b7fb4da8b6b3
ARG SDP_AUTHZ_WITH_KAFKA
RUN if [ "$SDP_AUTHZ_WITH_KAFKA" = ON ]; then \
        apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends librdkafka1 libsasl2-modules-gssapi-mit kafkacat && rm -rf /var/lib/apt/lists/*; \
    fi
COPY --from=build /build/native/ /
COPY --from=build /build/libsdp_authz_test_core.so /opt/gp-pdp/dsm-tests/
COPY --from=build /build/api_probe.so /opt/gp-pdp/dsm-tests/
COPY --from=build /build/measure-pdp-objects /opt/gp-pdp/dsm-tests/
COPY --from=build /build/pdp-zoneinfo/ /opt/gp-pdp/zoneinfo/
COPY --from=build /opt/cctz/LICENSE.txt /usr/share/licenses/gp-pdp/cctz.txt
COPY cpp/licenses/ LICENSE.txt NOTICE.txt internal/requestprocessor/UNICODE-LICENSE.md /usr/share/licenses/gp-pdp/
COPY internal/tzdb/LICENSE internal/tzdb/LICENSE_APACHE /usr/share/licenses/gp-pdp/tzdata/
COPY greenplum/fixtures/ /opt/gp-pdp/fixtures/
COPY greenplum/dsm-runtime/init-config.sh /docker-entrypoint-initdb.d/09-dsm-config.sh
COPY greenplum/scripts/init.sh /docker-entrypoint-initdb.d/10-gp-pdp.sh
COPY greenplum/dsm-runtime/*.py /opt/gp-pdp/dsm-tests/
COPY greenplum/dsm-runtime/audit_oracle/expected.json /opt/gp-pdp/dsm-tests/audit_oracle/expected.json
COPY testdata/greenplum/audit/tag-events/ /opt/gp-pdp/dsm-tests/audit_oracle/tag-events/
ENV TZDIR=/opt/gp-pdp/zoneinfo
RUN chmod +x /docker-entrypoint-initdb.d/09-dsm-config.sh /docker-entrypoint-initdb.d/10-gp-pdp.sh \
    && ldd -r /opt/gp-pdp/dsm-tests/libsdp_authz_test_core.so > /tmp/gp-pdp-ldd \
    && ldd -r /opt/gp-pdp/dsm-tests/measure-pdp-objects >> /tmp/gp-pdp-ldd \
    && ! grep -E 'not found|undefined symbol' /tmp/gp-pdp-ldd && rm /tmp/gp-pdp-ldd
