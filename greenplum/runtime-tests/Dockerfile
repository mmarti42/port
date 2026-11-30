FROM gp6_build AS instrumented
WORKDIR /src
COPY greenplum/runtime-tests/fault.go.in greenplum/pdp/runtime_fault.go
# Add the call only to this test image, inside the real evaluator and its C ABI guard.
RUN --mount=type=cache,target=/root/.cache/go-build \
    sed -i '/^func (s \*Server) Evaluate(r Request) Response {$/a\    runtimeTestFault(r)' greenplum/pdp/server.go \
    && test "$(grep -c 'runtimeTestFault(r)' greenplum/pdp/server.go)" = 1 \
    && /usr/local/go/bin/go build -buildmode=c-shared -trimpath -o /build/test-pdp.so ./greenplum/pdp

FROM gp6_release
COPY --from=instrumented /build/test-pdp.so /opt/gp-pdp/libgp_pdp_go.so
COPY greenplum/runtime-tests/check.py /opt/gp-pdp/runtime-tests/check.py
