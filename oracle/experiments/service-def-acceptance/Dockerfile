FROM golang:1.25.4-alpine3.22@sha256:d3f0cf7723f3429e3f9ed846243970b20a2de7bae6a5b66fc5914e228d831bbb AS native
WORKDIR /src
COPY go.mod go.sum ./
COPY internal/thirdparty/goja/go.mod internal/thirdparty/goja/go.mod
RUN go mod download
COPY internal/ internal/
COPY cmd/servicedef-corpus/ cmd/servicedef-corpus/
COPY testdata/greenplum/service-def-acceptance/ testdata/greenplum/service-def-acceptance/
RUN go test -count=1 ./cmd/servicedef-corpus \
    && CGO_ENABLED=0 go build -trimpath -o /servicedef-corpus ./cmd/servicedef-corpus

FROM oracle-image
COPY --from=native /servicedef-corpus /usr/local/bin/servicedef-corpus
COPY --chmod=0755 oracle/experiments/service-def-acceptance/run.sh /usr/local/bin/verify-service-def
COPY oracle/experiments/service-def-acceptance/RegressionProbe.java /oracle/service-def-regression/RegressionProbe.java
RUN javac -encoding UTF-8 -proc:none -cp '/oracle/lib/*' -d /oracle/service-def-regression /oracle/service-def-regression/RegressionProbe.java
COPY --chmod=0755 oracle/experiments/service-def-acceptance/regression.sh /usr/local/bin/servicedef-regression
ENTRYPOINT ["verify-service-def"]
