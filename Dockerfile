FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS headers
# Ubuntu 22.04 ships nlohmann-json 3.10. Only architecture-independent headers
# and CMake package metadata cross this stage; the entire DSO is built on GP6.
RUN apk add --no-cache nlohmann-json && mkdir -p /headers/include /headers/share/cmake \
    && cp -r /usr/include/nlohmann /headers/include/ \
    && cp -r "$(dirname "$(find /usr -name nlohmann_jsonConfig.cmake)")" /headers/share/cmake/nlohmann_json

FROM woblerr/greenplum:6.27.1-ubuntu22.04@sha256:e59bf5a08893c5e7f3c1d6b98e0034e9893ab411eecdfc41e151b7fb4da8b6b3 AS gp6
FROM gp6 AS toolchain
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        cmake make g++ python3 libboost-dev libicu-dev && rm -rf /var/lib/apt/lists/*
COPY --from=headers /headers/ /usr/local/
ADD --checksum=sha256:47d2d68e7cb5af3296dc7e69b0f4a765589f1b2f4af4b9c42e772414c428b421 https://codeload.github.com/google/cctz/tar.gz/refs/tags/v2.5 /tmp/cctz.tar.gz
RUN mkdir -p /opt/cctz && tar -xzf /tmp/cctz.tar.gz -C /opt/cctz --strip-components=1

FROM toolchain AS module-build
ARG SDP_AUTHZ_WITH_KAFKA=OFF
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libcurl4-openssl-dev libkrb5-dev libssl-dev pkg-config && rm -rf /var/lib/apt/lists/*
RUN if [ "$SDP_AUTHZ_WITH_KAFKA" = ON ]; then \
        apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends librdkafka-dev && rm -rf /var/lib/apt/lists/*; \
    fi
WORKDIR /src
COPY CMakeLists.txt ./
COPY cmake/ cmake/
COPY include/ include/
COPY src/ src/
COPY internal/ internal/
RUN bash -ec '. /usr/local/greenplum-db/greenplum_path.sh; \
    cmake -S . -B /build -DCMAKE_BUILD_TYPE=Release -DFETCHCONTENT_SOURCE_DIR_CCTZ=/opt/cctz \
        -DPG_CONFIG="$(command -v pg_config)" -DSDP_AUTHZ_WITH_KAFKA="$SDP_AUTHZ_WITH_KAFKA"; \
    cmake --build /build --parallel 2; \
    cmake --install /build --prefix /package; \
    test "$(find /build -type f \( -name "*.so" -o -name "*.a" \))" = /build/sdp_authz.so; \
    if [ "$SDP_AUTHZ_WITH_KAFKA" = OFF ]; then \
        readelf -d /build/sdp_authz.so > /tmp/needed; \
        if grep -F librdkafka /tmp/needed; then exit 1; fi; \
    fi; \
    nm -D --defined-only /build/sdp_authz.so | cut -d" " -f3 | LC_ALL=C sort > /tmp/exports; \
    printf "%s\n" Pg_magic_func _PG_init sdp_authz_check_v2 sdp_authz_worker_main | LC_ALL=C sort | diff - /tmp/exports'

FROM module-build AS lab-build
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-dev \
    && rm -rf /var/lib/apt/lists/*
COPY test/gp6/CMakeLists.txt test/gp6/
RUN bash -ec '. /usr/local/greenplum-db/greenplum_path.sh; \
    cmake -S . -B /build -DSDP_AUTHZ_TEST_PROBES=ON; \
    cmake --build /build --target sdp_authz test-python measure-pdp-objects --parallel 2; \
    install -Dm755 /build/sdp_authz.so "/lab$(pg_config --pkglibdir)/sdp_authz.so"; \
    install -Dm644 include/sdp_authz.h "/lab$(pg_config --includedir-server)/sdp_authz.h"; \
    python3 -m zipfile -e internal/tzdb/zoneinfo.zip /lab/opt/gp-pdp/zoneinfo'

FROM gp6 AS gp6-test
ARG SDP_AUTHZ_WITH_KAFKA=OFF
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libpython3.10 \
    && rm -rf /var/lib/apt/lists/*
RUN if [ "$SDP_AUTHZ_WITH_KAFKA" = ON ]; then \
        apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends librdkafka1 libsasl2-modules-gssapi-mit kafkacat && rm -rf /var/lib/apt/lists/*; \
    fi
COPY --from=lab-build /lab/ /
COPY --from=lab-build /build/test/gp6/test-python /usr/local/bin/
COPY --from=lab-build /build/test/gp6/measure-pdp-objects /opt/gp-pdp/dsm-tests/
COPY --from=lab-build /opt/cctz/LICENSE.txt /usr/share/licenses/gp-pdp/cctz.txt
COPY licenses/ LICENSE.txt NOTICE.txt internal/requestprocessor/UNICODE-LICENSE.md /usr/share/licenses/gp-pdp/
COPY internal/tzdb/LICENSE internal/tzdb/LICENSE_APACHE /usr/share/licenses/gp-pdp/tzdata/
COPY test/pdp/gp6/policies.json /opt/gp-pdp/fixtures/
COPY test/pdp/gp6/audit_oracle/expected.json /opt/gp-pdp/dsm-tests/audit_oracle/
COPY test/pdp/greenplum/audit/tag-events/ /opt/gp-pdp/dsm-tests/audit_oracle/tag-events/
COPY test/gp6/init-config.sh /docker-entrypoint-initdb.d/09-dsm-config.sh
COPY test/gp6/init.sh /docker-entrypoint-initdb.d/10-sdp-authz.sh
COPY test/gp6/*.py test/gp6/functions.sql /opt/gp-pdp/dsm-tests/
ENV TZDIR=/opt/gp-pdp/zoneinfo
RUN chmod +x /docker-entrypoint-initdb.d/09-dsm-config.sh /docker-entrypoint-initdb.d/10-sdp-authz.sh \
    && test-python -c 'import ctypes; ctypes.CDLL(None).gp_dsm_compile' \
    && ldd -r /opt/gp-pdp/dsm-tests/measure-pdp-objects > /tmp/linked \
    && ! grep -E 'not found|undefined symbol' /tmp/linked && rm /tmp/linked

FROM scratch AS sdp-authz-package
COPY --from=module-build /package/lib/sdp_authz.so /
COPY --from=module-build /package/include/sdp_authz.h /
