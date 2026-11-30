FROM golang:1.25.4-alpine3.22@sha256:d3f0cf7723f3429e3f9ed846243970b20a2de7bae6a5b66fc5914e228d831bbb AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY internal/thirdparty/goja/go.mod internal/thirdparty/goja/go.mod
RUN go mod download
COPY internal/ internal/
COPY cmd/ cmd/
COPY testdata/ testdata/
COPY oracle/policy-source/src/test/resources/admin.client/ oracle/policy-source/src/test/resources/admin.client/
RUN unzip -q internal/tzdb/zoneinfo.zip -d /pdp-zoneinfo
RUN go list -deps ./cmd/ranger-pdp ./cmd/check-access > /tmp/pdp-deps \
    && if grep -E 'github.com/(dop251/goja|mmarti42/port/internal/scriptcheck)(/|$)' /tmp/pdp-deps; then exit 1; fi
RUN go test ./... && CGO_ENABLED=0 go build -trimpath -o /parity ./cmd/parity \
    && CGO_ENABLED=0 go build -trimpath -o /check-access ./cmd/check-access

FROM scratch AS native
COPY --from=build /pdp-zoneinfo/ /usr/share/zoneinfo/
COPY --from=build /src/internal/tzdb/LICENSE /src/internal/tzdb/LICENSE_APACHE /usr/share/licenses/tzdata/
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /src/internal/requestprocessor/regexp2/LICENSE /src/internal/requestprocessor/regexp2/ATTRIB /usr/share/licenses/regexp2/
COPY --from=build /check-access /check-access
ENTRYPOINT ["/check-access"]

FROM build AS pdp-build
RUN apk add --no-cache gcc musl-dev pkgconf krb5-dev \
    && CGO_ENABLED=1 go build -tags mitgss -trimpath -o /ranger-pdp ./cmd/ranger-pdp

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS pdp
RUN apk add --no-cache ca-certificates krb5-libs
COPY --from=build /pdp-zoneinfo/ /usr/share/zoneinfo/
COPY --from=build /src/internal/tzdb/LICENSE /src/internal/tzdb/LICENSE_APACHE /usr/share/licenses/tzdata/
COPY --from=build /src/internal/requestprocessor/regexp2/LICENSE /src/internal/requestprocessor/regexp2/ATTRIB /usr/share/licenses/regexp2/
COPY --from=pdp-build /ranger-pdp /ranger-pdp
ENTRYPOINT ["/ranger-pdp"]

FROM build AS remote-test-pdp
RUN CGO_ENABLED=0 go build -trimpath -o /ranger-pdp ./cmd/ranger-pdp

FROM oracle-image AS parity
COPY --from=remote-test-pdp /ranger-pdp /usr/local/bin/ranger-pdp
COPY oracle/remote-client/ /oracle/remote-client/
ADD --checksum=sha256:c57e1692bd54fbe1377f8a74aec775650539da6054c93467ab7e0d25a2a0b4c2 https://repo.maven.apache.org/maven2/org/apache/ranger/authz-remote/2.9.0/authz-remote-2.9.0.jar /oracle/remote-client/authz-remote.jar
COPY --from=build /pdp-zoneinfo/ /usr/share/zoneinfo/
COPY --from=build /src/internal/tzdb/LICENSE /src/internal/tzdb/LICENSE_APACHE /usr/share/licenses/tzdata/
COPY --from=build /src/internal/requestprocessor/regexp2/LICENSE /src/internal/requestprocessor/regexp2/ATTRIB /usr/share/licenses/regexp2/
COPY --from=build /parity /usr/local/bin/compare-ranger
COPY testdata/apache/ /fixtures/
COPY testdata/greenplum/ /fixtures/
RUN mkdir -p /results
ENTRYPOINT ["/bin/sh", "-ec", "sh /oracle/remote-client/verify && ranger-oracle && exec compare-ranger -oracle /results/java.json -schedule-oracle /results/java-schedule-calendar.json -tag-fixture /fixtures/contextenricher/test_tagenricher_hive.json -acl-fixture /fixtures/acl/cases.json -authz-fixture /fixtures/embedded/cases.json -authz-js-profile /fixtures/embedded/javascript-responses.json -eval-fixture /fixtures/embedded/eval-profile.json -typed-fixture /fixtures/embedded/typed-lifecycle.json /fixtures/*.json /fixtures/deltas/*.json /fixtures/zones/greenplum_zones.json /fixtures/policyengine/test_policyengine_*.json /results/generated/*.json"]
