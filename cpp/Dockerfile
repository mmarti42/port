FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS build
RUN apk add --no-cache cmake g++ make nlohmann-json python3
WORKDIR /src
COPY cpp/CMakeLists.txt cpp/
COPY cpp/tools/ cpp/tools/
COPY internal/requestprocessor/unicode17.json.gz internal/requestprocessor/
COPY cpp/include/ cpp/include/
COPY cpp/src/ cpp/src/
RUN cmake -S cpp -B /build -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXE_LINKER_FLAGS=-static \
    && cmake --build /build --parallel 2

FROM scratch AS engine
COPY --from=build /build/greenplum-pdp /usr/local/bin/greenplum-pdp
COPY LICENSE.txt NOTICE.txt internal/requestprocessor/UNICODE-LICENSE.md /usr/share/licenses/greenplum-pdp/
ENTRYPOINT ["/usr/local/bin/greenplum-pdp"]

FROM oracle-image AS parity
COPY --from=build /build/greenplum-pdp /usr/local/bin/greenplum-pdp
COPY cpp/tests/ /cpp/tests/
COPY testdata/greenplum/ /fixtures/greenplum/
COPY testdata/apache/resourcematcher/test_resourcematcher_default.json /fixtures/apache/resourcematcher/
ENTRYPOINT ["sh", "/cpp/tests/verify.sh"]
CMD ["/usr/local/bin/greenplum-pdp", "/fixtures/greenplum"]
