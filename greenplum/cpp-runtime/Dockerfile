FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS headers
# Ubuntu 22.04 ships nlohmann-json 3.10. Only architecture-independent headers
# and CMake package metadata cross this stage; the entire DSO is built on GP6.
RUN apk add --no-cache nlohmann-json && mkdir -p /headers/include /headers/share/cmake \
    && cp -r /usr/include/nlohmann /headers/include/ \
    && cp -r "$(dirname "$(find /usr -name nlohmann_jsonConfig.cmake)")" /headers/share/cmake/nlohmann_json

FROM woblerr/greenplum:6.27.1-ubuntu22.04@sha256:e59bf5a08893c5e7f3c1d6b98e0034e9893ab411eecdfc41e151b7fb4da8b6b3 AS gp6
FROM gp6 AS toolchain
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        cmake make g++ libboost-dev libicu-dev && rm -rf /var/lib/apt/lists/*
COPY --from=headers /headers/ /usr/local/
ADD --checksum=sha256:47d2d68e7cb5af3296dc7e69b0f4a765589f1b2f4af4b9c42e772414c428b421 https://codeload.github.com/google/cctz/tar.gz/refs/tags/v2.5 /tmp/cctz.tar.gz
RUN mkdir -p /opt/cctz && tar -xzf /tmp/cctz.tar.gz -C /opt/cctz --strip-components=1

FROM toolchain AS native
WORKDIR /src/greenplum/native
COPY greenplum/native/ ./
RUN bash -ec '. /usr/local/greenplum-db/greenplum_path.sh; make GP_PDP_CPP_SHMEM_TEST=1 install DESTDIR=/build/native'

FROM toolchain AS engine
WORKDIR /src
COPY cpp/CMakeLists.txt cpp/
COPY cpp/cmake/ cpp/cmake/
COPY cpp/tools/ cpp/tools/
COPY cpp/include/ cpp/include/
COPY cpp/src/ cpp/src/
COPY internal/requestprocessor/unicode17.json.gz internal/requestprocessor/unicode17_names.json.gz \
     internal/requestprocessor/grapheme17.json.gz internal/requestprocessor/canonical17.json.gz internal/requestprocessor/
COPY internal/geolocation/data/ internal/geolocation/data/
COPY internal/tzdb/jdk17-raw-offsets.txt internal/tzdb/
COPY greenplum/cpp-runtime/CMakeLists.txt greenplum/cpp-runtime/
RUN cmake -S greenplum/cpp-runtime -B /build -DCMAKE_BUILD_TYPE=Release -DFETCHCONTENT_SOURCE_DIR_CCTZ=/opt/cctz \
        -DGP_PDP_BUILD_BRIDGE=OFF && cmake --build /build --target ranger_greenplum_engine --parallel 2
COPY internal/tzdb/zoneinfo.zip /tmp/zoneinfo.zip
RUN python3 -m zipfile -e /tmp/zoneinfo.zip /build/pdp-zoneinfo

FROM engine AS bridge
COPY greenplum/native/ greenplum/native/
COPY greenplum/cpp-runtime/bridge.cpp greenplum/cpp-runtime/bridge.cpp
RUN cmake -S greenplum/cpp-runtime -B /build -DGP_PDP_BUILD_BRIDGE=ON \
    && cmake --build /build --target gp_pdp_cpp --parallel 2

FROM gp6
COPY --from=native /build/native/ /
COPY --from=bridge /build/libgp_pdp_cpp.so /opt/gp-pdp/libgp_pdp_cpp.so
COPY --from=bridge /build/pdp-zoneinfo/ /opt/gp-pdp/zoneinfo/
COPY --from=bridge /opt/cctz/LICENSE.txt /usr/share/licenses/gp-pdp/cctz.txt
COPY cpp/licenses/ LICENSE.txt NOTICE.txt internal/requestprocessor/UNICODE-LICENSE.md /usr/share/licenses/gp-pdp/
COPY internal/tzdb/LICENSE internal/tzdb/LICENSE_APACHE /usr/share/licenses/gp-pdp/tzdata/
COPY greenplum/fixtures/ /opt/gp-pdp/fixtures/
COPY greenplum/scripts/init.sh /docker-entrypoint-initdb.d/10-gp-pdp.sh
COPY greenplum/runtime-tests/check.py greenplum/runtime-tests/shmem.py greenplum/runtime-tests/cpp_shmem.py /opt/gp-pdp/runtime-tests/
ENV TZDIR=/opt/gp-pdp/zoneinfo
RUN chmod +x /docker-entrypoint-initdb.d/10-gp-pdp.sh \
    && printf '%s\n' BGWORKER_SHMEM_ACCESS > /opt/gp-pdp/runtime-tests/shmem.enabled \
    && ldd -r /opt/gp-pdp/libgp_pdp_cpp.so > /tmp/gp-pdp-ldd \
    && ! grep -E 'not found|undefined symbol' /tmp/gp-pdp-ldd && rm /tmp/gp-pdp-ldd
