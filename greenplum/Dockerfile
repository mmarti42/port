FROM golang:1.25.4-alpine3.22@sha256:d3f0cf7723f3429e3f9ed846243970b20a2de7bae6a5b66fc5914e228d831bbb AS go-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY internal/ internal/
COPY greenplum/pdp/ greenplum/pdp/
RUN go test ./greenplum/pdp && CGO_ENABLED=0 go build -trimpath -o /gp-pdp ./greenplum/pdp

FROM woblerr/greenplum:6.27.1-ubuntu22.04@sha256:e59bf5a08893c5e7f3c1d6b98e0034e9893ab411eecdfc41e151b7fb4da8b6b3
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev make && rm -rf /var/lib/apt/lists/*
COPY --from=go-build /gp-pdp /opt/gp-pdp/gp-pdp
COPY greenplum/native/ /tmp/gp-pdp-native/
RUN bash -ec '. /usr/local/greenplum-db/greenplum_path.sh; make -C /tmp/gp-pdp-native install' && rm -r /tmp/gp-pdp-native
COPY greenplum/fixtures/ /opt/gp-pdp/fixtures/
COPY greenplum/scripts/ /opt/gp-pdp/scripts/
RUN chmod +x /opt/gp-pdp/scripts/*.sh && cp /opt/gp-pdp/scripts/init.sh /docker-entrypoint-initdb.d/10-gp-pdp.sh
