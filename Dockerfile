FROM golang:1.25.4-alpine3.22@sha256:d3f0cf7723f3429e3f9ed846243970b20a2de7bae6a5b66fc5914e228d831bbb AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY internal/ internal/
COPY cmd/ cmd/
COPY testdata/ testdata/
RUN go test ./... && CGO_ENABLED=0 go build -trimpath -o /parity ./cmd/parity \
    && CGO_ENABLED=0 go build -trimpath -o /check-access ./cmd/check-access

FROM scratch AS native
COPY --from=build /check-access /check-access
ENTRYPOINT ["/check-access"]

FROM oracle-image AS parity
COPY --from=build /parity /usr/local/bin/compare-ranger
COPY testdata/apache/ /fixtures/
COPY testdata/greenplum/ /fixtures/
RUN mkdir -p /results
ENTRYPOINT ["/bin/sh", "-ec", "ranger-oracle && exec compare-ranger -oracle /results/java.json -tag-fixture /fixtures/contextenricher/test_tagenricher_hive.json /fixtures/*.json"]
