FROM golang:1.25.4-alpine3.22@sha256:d3f0cf7723f3429e3f9ed846243970b20a2de7bae6a5b66fc5914e228d831bbb AS go-sdk
WORKDIR /src
COPY go.mod go.sum ./
COPY internal/thirdparty/goja/go.mod internal/thirdparty/goja/go.mod
RUN go mod download

FROM woblerr/greenplum:6.27.1-ubuntu22.04@sha256:e59bf5a08893c5e7f3c1d6b98e0034e9893ab411eecdfc41e151b7fb4da8b6b3 AS gp6
FROM gp6 AS compiler
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev make && rm -rf /var/lib/apt/lists/*

FROM compiler AS native
COPY greenplum/native/ /tmp/gp-pdp-native/
RUN bash -ec '. /usr/local/greenplum-db/greenplum_path.sh; make -C /tmp/gp-pdp-native install DESTDIR=/build/native'

FROM compiler AS toolchain
COPY --from=go-sdk /usr/local/go/ /usr/local/go/
COPY --from=go-sdk /go/pkg/mod/ /go/pkg/mod/
ENV GOPATH=/go CGO_ENABLED=1
WORKDIR /src

FROM toolchain AS build
COPY go.mod go.sum ./
COPY internal/ internal/
COPY greenplum/pdp/ greenplum/pdp/
COPY greenplum/native/gp_pdp_go.h greenplum/native/gp_pdp_go.h
RUN --mount=type=cache,target=/root/.cache/go-build \
    mkdir -p /build && /usr/local/go/bin/go test ./greenplum/pdp \
    && /usr/local/go/bin/go build -buildmode=c-shared -trimpath -o /build/libgp_pdp_go.so ./greenplum/pdp

FROM gp6
COPY --from=native /build/native/ /
COPY --from=build /build/libgp_pdp_go.so /opt/gp-pdp/libgp_pdp_go.so
COPY greenplum/fixtures/ /opt/gp-pdp/fixtures/
COPY greenplum/scripts/ /opt/gp-pdp/scripts/
RUN chmod +x /opt/gp-pdp/scripts/*.sh && cp /opt/gp-pdp/scripts/init.sh /docker-entrypoint-initdb.d/10-gp-pdp.sh
