# An offline build can replace this empty context with Go's cache/download.
FROM scratch AS gomodproxy

FROM --platform=$BUILDPLATFORM golang:1.26.2-bookworm AS build
WORKDIR /src/server
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off GOTELEMETRY=off GOVCS=*:off
COPY protectedproto/ ../protectedproto/
COPY server/ ./
COPY docker/preview/licenses.sh /licenses.sh
ARG TARGETOS
ARG TARGETARCH
ARG GOPROXY=https://proxy.golang.org
ARG VERSION=0.1.0-preview
RUN --mount=type=bind,from=gomodproxy,target=/proxy \
    set -eu; export GOOS="$TARGETOS" GOARCH="$TARGETARCH"; \
    go build -mod=readonly -trimpath -buildvcs=false \
      -ldflags "-s -w -X github.com/QF1987/terminal-agent-go/internal/cmd.buildVersion=${VERSION}" \
      -o /device-ctl ./cmd/device-ctl; \
    bash /licenses.sh; mkdir /out

# Bookworm slim includes tzdata and bash. Only import the public CA bundle.
FROM debian:bookworm-slim
ARG VERSION=0.1.0-preview
LABEL org.opencontainers.image.source="https://github.com/alcedo1987/deviceops" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /licenses/ /licenses/
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md /licenses/
COPY --from=build /device-ctl /usr/local/bin/device-ctl
# Match the state volume owner in postgres:18.3, including for the export job.
COPY --from=build --chown=999:999 /out/ /out/
USER 999:999
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/device-ctl"]
CMD ["serve"]
