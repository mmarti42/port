FROM golang:1.25.4-alpine3.22@sha256:d3f0cf7723f3429e3f9ed846243970b20a2de7bae6a5b66fc5914e228d831bbb AS native
WORKDIR /src
COPY go.mod go.sum ./
COPY internal/thirdparty/goja/go.mod internal/thirdparty/goja/go.mod
RUN go mod download
COPY internal/ internal/
COPY testdata/ testdata/
COPY oracle/experiments/http-string-identity/product-email/native.go product.go
COPY oracle/experiments/http-string-identity/product-email/sources.go sources.go
RUN go test ./internal/model ./internal/policystore ./internal/pdprest ./internal/requestprocessor -count=1 \
    && CGO_ENABLED=0 go build -trimpath -o /verify-product product.go sources.go

FROM http-reference
COPY --from=native /verify-product /verify-product
COPY oracle/experiments/http-string-identity/email-sources/ /email/
COPY oracle/experiments/http-string-identity/data/ /data/
COPY oracle/experiments/http-string-identity/product-email/ /product/
COPY testdata/greenplum/requestscripts/email-origins/ /fixtures/email-origins/
COPY testdata/greenplum/file-user-order/ /fixtures/file-user-order/
ENTRYPOINT ["sh", "/product/run.sh"]
