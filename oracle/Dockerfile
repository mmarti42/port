FROM apache/ranger:2.9.0@sha256:f55eb8b17df1ff68e7cec47d51a50cfc5b09806ae5b22c1ea62407bd0d0fdea7 AS ranger
FROM maven:3.10.0-eclipse-temurin-17-alpine@sha256:61de95c212fdc02a1c0ffe8115cb97f524f022dd145d69570f94050746310ce0

WORKDIR /oracle
COPY --from=ranger /opt/ranger/ranger-2.9.0-admin/ews/webapp/WEB-INF/lib/ lib/
ADD --checksum=sha256:8e495b634469d64fb8acfa3495a065cbacc8a0fff55ce1e31007be4c16dc57d3 https://repo.maven.apache.org/maven2/junit/junit/4.13.2/junit-4.13.2.jar lib/junit.jar
ADD --checksum=sha256:66fdef91e9739348df7a096aa384a5685f4e875584cce89386a7a47251c4d8e9 https://repo.maven.apache.org/maven2/org/hamcrest/hamcrest-core/1.3/hamcrest-core-1.3.jar lib/hamcrest.jar
ADD --checksum=sha256:362d461cd689e73e99734f3915e5a2dc67dd50f60f10098b821d8376733d9305 https://repo.maven.apache.org/maven2/org/mozilla/rhino-engine/1.9.1/rhino-engine-1.9.1.jar lib/rhino-engine.jar
ADD --checksum=sha256:12dbb224cea124a5d32968722e8eb161c967bf15f3c9a795d1b05592b1147975 https://repo.maven.apache.org/maven2/org/mozilla/rhino/1.9.1/rhino-1.9.1.jar lib/rhino.jar
COPY logback-test.xml resources/
COPY TestPolicyEngine.java TestTagEnricher.java TagsOracle.java Oracle.java capture.awk ./
COPY embedded/ embedded/
COPY PermissionsOracle.java ./
# The release test is compiled unchanged. Its companion adds an observation
# after the built-in ACCESS assertions so the Go runner gets the actual results.
RUN echo '837d01a58e88dd126622aa9ab64909fda31b0ff42db945ce8d4e9d4437756b09  TestPolicyEngine.java' | sha256sum -c - \
    && echo '9993af0a5c2c7d6703d1286817d9869dd32b72924c98496c875173edf16f7d3f  TestTagEnricher.java' | sha256sum -c - \
    && awk -f capture.awk TestPolicyEngine.java > ObservedPolicyEngineTest.java \
    && mkdir -p classes resources \
    && ln -s /fixtures resources/policyengine \
    && ln -s /fixtures/contextenricher resources/contextenricher \
    && echo 'd52797631afc67155cf81d9d44011946f6b21320e4b719308bef0f3b296570ef  embedded/RangerAuthzPlugin.java' | sha256sum -c - \
    && echo '9690ed395b3a9754beedd43fdcdd856e0fd2fe141275270d71b986adc6105635  embedded/RangerAuthzAuditHandler.java' | sha256sum -c - \
    && echo 'dfa7c538fc7119bcb54e57aae916510631743b4e4dfc11bf2b17a89f45ce1bf0  embedded/RangerEmbeddedAuthorizer.java' | sha256sum -c - \
    && echo '15807b7c37ea9ecd32c5b243750e79d3d8537af559e665553895e851ee5af696  embedded/RangerAuthzConfig.java' | sha256sum -c - \
    && echo 'cb5c61eda540c6b2f68d5faeec8567ccb28bc8f9ca0ab3b4b2dffbc420087686  embedded/RangerEmbeddedAuthzErrorCode.java' | sha256sum -c - \
    && javac -encoding UTF-8 -proc:none -cp 'lib/*' -d classes TestPolicyEngine.java ObservedPolicyEngineTest.java TestTagEnricher.java Oracle.java TagsOracle.java embedded/*.java PermissionsOracle.java
COPY --chmod=0755 ranger-oracle /usr/local/bin/ranger-oracle
COPY upstream-fixtures.sha256 /oracle/
ENTRYPOINT ["ranger-oracle"]
