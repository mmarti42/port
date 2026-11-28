FROM golang:1.25.4-alpine3.22@sha256:d3f0cf7723f3429e3f9ed846243970b20a2de7bae6a5b66fc5914e228d831bbb AS native
WORKDIR /src
COPY go.mod go.sum ./
COPY internal/thirdparty/goja/go.mod internal/thirdparty/goja/go.mod
RUN go mod download
COPY internal/ internal/
COPY oracle/experiments/http-string-identity/native.go oracle/experiments/http-string-identity/native.go
RUN CGO_ENABLED=0 go build -trimpath -o /verify-native ./oracle/experiments/http-string-identity/native.go

FROM oracle-image
COPY --from=native /verify-native /experiment/verify-native
COPY --from=native /src/internal/thirdparty/goja/LICENSE /src/internal/thirdparty/goja/ftoa/LICENSE_LUCENE /src/internal/thirdparty/goja/ftoa/internal/fast/LICENSE_V8 /usr/share/licenses/goja/
COPY --from=native /src/internal/requestprocessor/regexp2/LICENSE /src/internal/requestprocessor/regexp2/ATTRIB /usr/share/licenses/regexp2/
COPY oracle/experiments/http-string-identity/ /experiment/
COPY testdata/apache/requestprocessor/patterns_generated.json.gz /experiment/patterns_generated.json.gz
COPY testdata/apache/requestprocessor/transform_string_origins.json /experiment/transform-origins.json
RUN mkdir -p /experiment/classes \
    && javac -encoding UTF-8 -proc:none -cp '/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar' \
       -d /experiment/classes /experiment/ProfileReference.java /experiment/DecodeStringOrigins.java /experiment/TransformStringOrigins.java
ENTRYPOINT ["sh", "/experiment/run.sh"]
