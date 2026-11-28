FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache mozjs=128.14.0-r0 && js128 --version
ENTRYPOINT ["js128", "/experiment/corpus.js"]
