FROM apache/ranger:2.9.0@sha256:f55eb8b17df1ff68e7cec47d51a50cfc5b09806ae5b22c1ea62407bd0d0fdea7 AS ranger
FROM maven:3.10.0-eclipse-temurin-17-alpine@sha256:61de95c212fdc02a1c0ffe8115cb97f524f022dd145d69570f94050746310ce0 AS maven

FROM maven AS pdp-libs
WORKDIR /pdp
COPY pdp/pom.xml pdp/jars.sha256 ./
RUN mvn --batch-mode --no-transfer-progress org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies -DoutputDirectory=/pdp/lib \
    && cd lib && sha256sum *.jar > ../actual.sha256 && diff ../jars.sha256 ../actual.sha256

FROM maven

WORKDIR /oracle
COPY --from=ranger /opt/ranger/ranger-2.9.0-admin/ews/webapp/WEB-INF/lib/ lib/
ADD --checksum=sha256:8e495b634469d64fb8acfa3495a065cbacc8a0fff55ce1e31007be4c16dc57d3 https://repo.maven.apache.org/maven2/junit/junit/4.13.2/junit-4.13.2.jar lib/junit.jar
ADD --checksum=sha256:66fdef91e9739348df7a096aa384a5685f4e875584cce89386a7a47251c4d8e9 https://repo.maven.apache.org/maven2/org/hamcrest/hamcrest-core/1.3/hamcrest-core-1.3.jar lib/hamcrest.jar
ADD --checksum=sha256:362d461cd689e73e99734f3915e5a2dc67dd50f60f10098b821d8376733d9305 https://repo.maven.apache.org/maven2/org/mozilla/rhino-engine/1.9.1/rhino-engine-1.9.1.jar lib/rhino-engine.jar
ADD --checksum=sha256:12dbb224cea124a5d32968722e8eb161c967bf15f3c9a795d1b05592b1147975 https://repo.maven.apache.org/maven2/org/mozilla/rhino/1.9.1/rhino-1.9.1.jar lib/rhino.jar
COPY logback-test.xml resources/
COPY TestPolicyEngine.java TestTagEnricher.java TagsOracle.java Oracle.java capture.awk ./
COPY embedded/ embedded/
COPY condition/ condition/
COPY requestprocessor/ requestprocessor/
COPY geolocation/ geolocation/
COPY tagfiles/ tagfiles/
COPY userstore/ userstore/
COPY deltas/ deltas/
COPY PermissionsOracle.java ./
COPY AuthorizationOracle.java ./
COPY GeneratedCorpus.java ./
ADD --checksum=sha256:b016ef6b1c3454d6d7c2c88ce081dabf289699686af6622d6e4e2e1b54b4a2fc https://repo.maven.apache.org/maven2/org/junit/platform/junit-platform-console-standalone/1.11.4/junit-platform-console-standalone-1.11.4.jar jupiter.jar
# The release test is compiled unchanged. Its companion adds an observation
# after the built-in ACCESS assertions so the Go runner gets the actual results.
RUN echo '837d01a58e88dd126622aa9ab64909fda31b0ff42db945ce8d4e9d4437756b09  TestPolicyEngine.java' | sha256sum -c - \
    && echo '9993af0a5c2c7d6703d1286817d9869dd32b72924c98496c875173edf16f7d3f  TestTagEnricher.java' | sha256sum -c - \
    && awk -f capture.awk TestPolicyEngine.java > ObservedPolicyEngineTest.java \
    && mkdir -p classes resources extra delta-resources \
    && ln -s /fixtures/deltas delta-resources/policyengine \
    && ln -s /fixtures/policyengine extra/policyengine \
    && ln -s /fixtures resources/policyengine \
    && ln -s /fixtures/contextenricher resources/contextenricher \
    && ln -s /fixtures/test_hive resources/test_hive \
    && echo 'd52797631afc67155cf81d9d44011946f6b21320e4b719308bef0f3b296570ef  embedded/RangerAuthzPlugin.java' | sha256sum -c - \
    && echo '9690ed395b3a9754beedd43fdcdd856e0fd2fe141275270d71b986adc6105635  embedded/RangerAuthzAuditHandler.java' | sha256sum -c - \
    && echo 'dfa7c538fc7119bcb54e57aae916510631743b4e4dfc11bf2b17a89f45ce1bf0  embedded/RangerEmbeddedAuthorizer.java' | sha256sum -c - \
    && echo '15807b7c37ea9ecd32c5b243750e79d3d8537af559e665553895e851ee5af696  embedded/RangerAuthzConfig.java' | sha256sum -c - \
    && echo 'cb5c61eda540c6b2f68d5faeec8567ccb28bc8f9ca0ab3b4b2dffbc420087686  embedded/RangerEmbeddedAuthzErrorCode.java' | sha256sum -c - \
    && echo 'd376dd983fb4bc93528b4b094889a8adb569f15ab0a45bc3156981e1b4ba2e2e  embedded/TestEmbeddedAuthorizer.java' | sha256sum -c - \
    && echo '8fffe4760b9f6380126e94b5fa46521e23ebaba8e5c48f0c308bbe3bd58443d0  condition/RangerSimpleMatcher.java' | sha256sum -c - \
    && echo 'a7b55b63e067bec9c1b4e0e6add3e20d6844360b5c6b12ea2900b7f0ff9e123b  deltas/TestPolicyEngineForDeltas.java' | sha256sum -c - \
    && javac -encoding UTF-8 -proc:none -cp 'lib/*:jupiter.jar' -d classes TestPolicyEngine.java ObservedPolicyEngineTest.java TestTagEnricher.java Oracle.java TagsOracle.java GeneratedCorpus.java embedded/*.java condition/*.java requestprocessor/*.java geolocation/*.java tagfiles/*.java userstore/*.java deltas/*.java PermissionsOracle.java AuthorizationOracle.java
COPY --chmod=0755 ranger-oracle /usr/local/bin/ranger-oracle
COPY upstream-fixtures.sha256 /oracle/
COPY --from=pdp-libs /pdp/lib/ pdp/lib/
COPY pdp/src/ pdp/src/
COPY pdp/sources.sha256 pdp/
RUN cd pdp/src && sha256sum -c ../sources.sha256 && mkdir ../classes \
    && javac -encoding UTF-8 -proc:none -cp '/oracle/pdp/lib/*:/oracle/classes:/oracle/lib/*:/oracle/jupiter.jar' -d ../classes *.java
COPY pdp/ServletOracle.java pdp/wire/*.java pdp/probes/
RUN javac -encoding UTF-8 -proc:none -cp 'pdp/classes:pdp/lib/*:classes:lib/*:jupiter.jar' -d pdp/classes pdp/probes/*.java \
    && java -cp 'pdp/classes:pdp/lib/*:classes:lib/*:jupiter.jar' org.junit.runner.JUnitCore ExactJsonTest
COPY --chmod=0755 pdp/verify-pdp /usr/local/bin/verify-pdp
COPY stock-model/ /oracle/stock-model/
RUN cd /oracle/stock-model && sha256sum -c sources.sha256 && mkdir -p classes \
    && javac -encoding UTF-8 -cp '/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/lib/*:/oracle/jupiter.jar' \
        -d classes $(find src -name '*.java') StockModelOracle.java StockRefreshOracle.java

COPY resource-paths/ /oracle/resource-paths/
RUN cd /oracle/resource-paths && sha256sum -c sources.sha256 && mkdir -p classes \
    && javac -proc:none -encoding UTF-8 -cp '/oracle/classes:/oracle/pdp/lib/*:/oracle/lib/*:/oracle/jupiter.jar' \
        -d classes src/*.java FilenamePatternOracle.java ResourceTextOracle.java

COPY request-scripts/ /oracle/request-scripts/
RUN cd /oracle/request-scripts && sha256sum -c sources.sha256 && mkdir classes \
    && javac -encoding UTF-8 -proc:none -cp '/oracle/pdp/lib/*:/oracle/classes:/oracle/lib/*:/oracle/jupiter.jar' \
        -d classes src/*.java

COPY policy-source/ /oracle/policy-source/
RUN cd /oracle/policy-source && sha256sum -c sources.sha256 && mkdir classes \
    && javac -proc:none -encoding UTF-8 -cp '/oracle/classes:/oracle/pdp/lib/*:/oracle/lib/*:/oracle/jupiter.jar' \
        -d classes src/*.java NamedPolicyLifecycle.java

COPY admin-tls/ /oracle/admin-tls/
RUN cd /oracle/admin-tls && sha256sum -c sources.sha256 && mkdir classes \
    && javac -proc:none -cp '/oracle/lib/*:/oracle/jupiter.jar' -d classes TestRangerDefaultHostnameVerifier.java

COPY admin-retry/ /oracle/admin-retry/
RUN cd /oracle/admin-retry && sha256sum -c sources.sha256 && mkdir classes \
    && javac -proc:none -cp '/oracle/lib/*:/oracle/jupiter.jar' -d classes *.java

ENTRYPOINT ["ranger-oracle"]
