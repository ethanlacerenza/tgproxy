# syntax=docker/dockerfile:1.7
# SPDX-License-Identifier: AGPL-3.0-or-later
# ---- build -----------------------------------------------------------------
FROM golang:1.27-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.mod go.sum ./
COPY *.go ./
COPY ui ./ui
COPY docs/site ./docs/site
RUN go mod download && go mod verify
RUN go vet ./... && go build -ldflags "-s -w" -o /out/tgproxy . && mkdir -p /out/data

# ---- runtime: distroless, no shell or package manager, non-root user --------
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tgproxy /usr/local/bin/tgproxy
# the data directory belongs to the nonroot user (65532): new volumes inherit its ownership
COPY --from=build --chown=65532:65532 /out/data /data
ENV DATA_DIR=/data LISTEN_ADDR=:8080 TGPROXY_ENV=production LOG_FORMAT=json
USER 65532:65532
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/tgproxy", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/tgproxy"]
CMD ["serve"]
