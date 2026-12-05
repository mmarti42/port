FROM engine_base AS build
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libcurl4-openssl-dev libkrb5-dev librdkafka-dev libssl-dev pkg-config && rm -rf /var/lib/apt/lists/*
COPY greenplum/native/ /src/greenplum/native/
COPY greenplum/dsm-runtime/pg_dsm.c greenplum/dsm-runtime/pg_dsm.h greenplum/dsm-runtime/functions.sql \
     greenplum/dsm-runtime/fetch.h greenplum/dsm-runtime/pg_audit.c greenplum/dsm-runtime/pg_audit.h \
     greenplum/dsm-runtime/audit_kafka.h greenplum/dsm-runtime/image.h /src/greenplum/dsm-runtime/
RUN bash -ec '. /usr/local/greenplum-db/greenplum_path.sh; make -C /src/greenplum/native GP_PDP_DSM_TEST=1 install DESTDIR=/build/native'
COPY greenplum/dsm-runtime/image.cpp greenplum/dsm-runtime/image.h greenplum/dsm-runtime/image.hpp greenplum/dsm-runtime/fetch.c \
     greenplum/dsm-runtime/keytab.c greenplum/dsm-runtime/keytab.h greenplum/dsm-runtime/audit_kafka.cpp \
     greenplum/dsm-runtime/audit_event.hpp \
     greenplum/dsm-runtime/measure_objects.cpp /src/greenplum/dsm-runtime/
RUN cmake -S /src/greenplum/cpp-runtime -B /build -DGP_PDP_BUILD_DSM=ON \
    && cmake --build /build --target gp_pdp_dsm measure-pdp-objects --parallel 2

FROM woblerr/greenplum:6.27.1-ubuntu22.04@sha256:e59bf5a08893c5e7f3c1d6b98e0034e9893ab411eecdfc41e151b7fb4da8b6b3
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends librdkafka1 libsasl2-modules-gssapi-mit kafkacat && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/native/ /
COPY --from=build /build/libgp_pdp_dsm.so /opt/gp-pdp/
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
    && ldd -r /opt/gp-pdp/libgp_pdp_dsm.so > /tmp/gp-pdp-ldd \
    && ldd -r /opt/gp-pdp/dsm-tests/measure-pdp-objects >> /tmp/gp-pdp-ldd \
    && ! grep -E 'not found|undefined symbol' /tmp/gp-pdp-ldd && rm /tmp/gp-pdp-ldd
