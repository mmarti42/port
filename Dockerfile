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

FROM toolchain AS module-build
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libcurl4-openssl-dev libkrb5-dev libssl-dev pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY CMakeLists.txt README.md ./
COPY include/ include/
COPY src/ src/
RUN bash -ec '. /usr/local/greenplum-db/greenplum_path.sh; \
    cmake -S . -B /build -DCMAKE_BUILD_TYPE=Release \
        -DPG_CONFIG="$(command -v pg_config)"; \
    cmake --build /build --parallel 2; \
    cmake --install /build --prefix /package'

FROM scratch AS sdp-authz-package
COPY --from=module-build /package/lib/sdp_authz.so /
COPY --from=module-build /package/include/sdp_authz.h /
COPY --from=module-build /package/share/doc/sdp_authz/README.md /
