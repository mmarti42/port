FROM oracle-image
COPY oracle/experiments/http-string-identity/ /experiment/
COPY testdata/apache/requestprocessor/patterns_generated.json.gz /experiment/patterns_generated.json.gz
COPY testdata/apache/requestprocessor/transform_string_origins.json /experiment/transform-origins.json
RUN mkdir -p /experiment/classes \
    && javac -encoding UTF-8 -proc:none -cp '/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar' \
       -d /experiment/classes /experiment/ProfileReference.java /experiment/DecodeStringOrigins.java /experiment/TransformStringOrigins.java /experiment/ReferenceResults.java
ENTRYPOINT ["sh", "/experiment/run.sh"]
