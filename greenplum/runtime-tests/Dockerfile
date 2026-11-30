FROM gp6_build AS instrumented
WORKDIR /src
COPY greenplum/runtime-tests/fault.go.in greenplum/pdp/runtime_fault.go
# Add the call only to this test image, inside the real evaluator and its C ABI guard.
RUN --mount=type=cache,target=/root/.cache/go-build \
    sed -i '/^func (s \*Server) Evaluate(r Request) Response {$/a\    runtimeTestFault(r)' greenplum/pdp/server.go \
    && test "$(grep -c 'runtimeTestFault(r)' greenplum/pdp/server.go)" = 1 \
    && /usr/local/go/bin/go build -buildmode=c-shared -trimpath -o /build/test-pdp.so ./greenplum/pdp

FROM gp6_build AS shmem-native
WORKDIR /src/shmem-native
COPY greenplum/native/ ./
# Change only the test worker's registration and log the flags received from
# the postmaster. The production extension still registers with bgw_flags=0.
RUN test "$(grep -c 'worker.bgw_flags=0;' gp_pdp.c)" = 1 \
    && test "$(grep -c '^    gp_pdp_serve(' gp_pdp.c)" = 1 \
    && sed -i 's/worker.bgw_flags=0;/worker.bgw_flags=BGWORKER_SHMEM_ACCESS;/' gp_pdp.c \
    && sed -i '/^    gp_pdp_serve(/i\    elog(LOG, "gp_pdp shmem test worker pid=%d bgw_flags=%d BGWORKER_SHMEM_ACCESS=%d", MyProcPid, MyBgworkerEntry->bgw_flags, BGWORKER_SHMEM_ACCESS);' gp_pdp.c \
    && bash -ec '. /usr/local/greenplum-db/greenplum_path.sh; make install DESTDIR=/build/shmem'

FROM gp6_release AS test-runtime
COPY --from=instrumented /build/test-pdp.so /opt/gp-pdp/libgp_pdp_go.so
COPY greenplum/runtime-tests/check.py /opt/gp-pdp/runtime-tests/check.py

FROM test-runtime AS shmem
COPY --from=shmem-native /build/shmem/ /
RUN printf '%s\n' BGWORKER_SHMEM_ACCESS > /opt/gp-pdp/runtime-tests/shmem.enabled

FROM test-runtime AS runtime
