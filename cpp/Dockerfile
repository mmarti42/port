FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS build
RUN apk add --no-cache cmake g++ make nlohmann-json python3
WORKDIR /src
ADD --checksum=sha256:47d2d68e7cb5af3296dc7e69b0f4a765589f1b2f4af4b9c42e772414c428b421 https://codeload.github.com/google/cctz/tar.gz/refs/tags/v2.5 /tmp/cctz.tar.gz
RUN mkdir -p /opt/cctz && tar -xzf /tmp/cctz.tar.gz -C /opt/cctz --strip-components=1
COPY internal/tzdb/zoneinfo.zip internal/tzdb/LICENSE internal/tzdb/LICENSE_APACHE /tzdb/
RUN unzip -q /tzdb/zoneinfo.zip -d /pdp-zoneinfo
RUN apk add --no-cache icu-dev icu-static boost-dev
COPY cpp/CMakeLists.txt cpp/
COPY cpp/cmake/ cpp/cmake/
COPY cpp/tools/ cpp/tools/
COPY internal/requestprocessor/unicode17.json.gz internal/requestprocessor/unicode17_names.json.gz \
     internal/requestprocessor/grapheme17.json.gz internal/requestprocessor/canonical17.json.gz internal/requestprocessor/
COPY internal/geolocation/data/ internal/geolocation/data/
COPY internal/tzdb/jdk17-raw-offsets.txt internal/tzdb/
COPY cpp/include/ cpp/include/
COPY cpp/src/ cpp/src/
RUN cmake -S cpp -B /build -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXE_LINKER_FLAGS=-static -DFETCHCONTENT_SOURCE_DIR_CCTZ=/opt/cctz \
    && cmake --build /build --parallel 2

FROM scratch AS engine
COPY cpp/licenses/ICU.txt /usr/share/licenses/icu/LICENSE
COPY cpp/licenses/nlohmann-json-MIT.txt cpp/licenses/Boost-1.0.txt /usr/share/licenses/greenplum-pdp/
COPY cpp/licenses/ThaiDictionary.md /usr/share/licenses/greenplum-pdp/ThaiDictionary.md
COPY --from=build /pdp-zoneinfo /usr/share/zoneinfo
COPY --from=build /opt/cctz/LICENSE.txt /usr/share/licenses/cctz/LICENSE.txt
COPY --from=build /tzdb/LICENSE /tzdb/LICENSE_APACHE /usr/share/licenses/tzdata/
COPY --from=build /build/greenplum-pdp /usr/local/bin/greenplum-pdp
COPY LICENSE.txt NOTICE.txt internal/requestprocessor/UNICODE-LICENSE.md /usr/share/licenses/greenplum-pdp/
ENTRYPOINT ["/usr/local/bin/greenplum-pdp"]

FROM build AS schedule-probe-build
COPY cpp/tests/schedule_probe.cpp cpp/tests/name_mapper_probe.cpp cpp/tests/embed_smoke.cpp cpp/tests/
RUN cmake -S cpp -B /build -DRANGER_BUILD_SCHEDULE_PROBE=ON \
    && cmake --build /build --target ranger-calendar-probe ranger-name-mapper-probe ranger-embed-smoke greenplum-compiled-pdp --parallel 2

FROM oracle-image AS parity
COPY --from=build /pdp-zoneinfo /usr/share/zoneinfo
COPY --from=schedule-probe-build /build/ranger-calendar-probe /usr/local/bin/ranger-calendar-probe
COPY --from=schedule-probe-build /build/ranger-name-mapper-probe /usr/local/bin/ranger-name-mapper-probe
COPY --from=schedule-probe-build /build/ranger-embed-smoke /usr/local/bin/ranger-embed-smoke
COPY --from=build /build/greenplum-pdp /usr/local/bin/greenplum-pdp
COPY cpp/tests/ /cpp/tests/
COPY --from=schedule-probe-build /build/greenplum-compiled-pdp /usr/local/bin/greenplum-compiled-pdp
COPY testdata/greenplum/ /fixtures/greenplum/
COPY testdata/apache/resourcematcher/test_resourcematcher_*.json /fixtures/apache/resourcematcher/
COPY testdata/apache/resourcematcher/test_defaultpolicyresourcematcher.json testdata/apache/resourcematcher/test_defaultpolicyresourcematcher_quoted.json /fixtures/apache/resourcematcher/
COPY testdata/apache/test_policyengine_policy_with_additional_resources.json testdata/apache/test_policyengine_super_user_access.json testdata/apache/test_policyengine_super_user_groups.json /fixtures/apache/
COPY testdata/apache/policyengine/test_aclprovider_mask_filter.json testdata/apache/policyengine/ACLResourceTags.json /fixtures/apache/policyengine/
COPY testdata/apache/validityscheduler/ /fixtures/apache/validityscheduler/
COPY testdata/apache/requestprocessor/preprocess.json testdata/apache/requestprocessor/patterns_generated.json.gz \
     testdata/apache/requestprocessor/graphemes.json.gz testdata/apache/requestprocessor/backreferences.json.gz \
     testdata/apache/requestprocessor/lookbehind_cases.json.gz testdata/apache/requestprocessor/empty_assertions.json.gz \
     testdata/apache/requestprocessor/canonical_cases.json.gz testdata/apache/requestprocessor/surrogates.json.gz /fixtures/apache/requestprocessor/
COPY testdata/apache/contextenricher/geolocation_cases.json /fixtures/apache/contextenricher/
COPY testdata/apache/requestprocessor/lookbehind_windows.json testdata/apache/requestprocessor/lookbehind_overflow.json /fixtures/apache/requestprocessor/
COPY testdata/apache/requestprocessor/grapheme_*.json testdata/apache/requestprocessor/word_boundaries.json /fixtures/apache/requestprocessor/
COPY testdata/apache/requestprocessor/compound_utf16.json testdata/apache/requestprocessor/canonical_units.json \
     testdata/apache/requestprocessor/supplementary_utf16.json /fixtures/apache/requestprocessor/
COPY testdata/apache/requestprocessor/grapheme_loop_state.tsv testdata/apache/requestprocessor/grapheme_empty_loop_state.tsv /fixtures/apache/requestprocessor/
ENTRYPOINT ["sh", "/cpp/tests/verify.sh"]
CMD ["/usr/local/bin/greenplum-pdp", "/fixtures/greenplum"]
