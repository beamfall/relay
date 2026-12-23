# syntax=docker/dockerfile:1.7

ARG GO_VERSION=1.27.5

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
ENV GOTOOLCHAIN=local
WORKDIR /src

COPY go.mod go.sum ./
COPY relaytoken ./relaytoken
RUN --mount=type=secret,id=build_proxy_ca \
    if [ -f /run/secrets/build_proxy_ca ]; then \
        export SSL_CERT_FILE=/run/secrets/build_proxy_ca; \
    fi; \
    go mod download && go mod verify

COPY cmd ./cmd
COPY internal ./internal
COPY packaging ./packaging

ARG TARGETOS
ARG TARGETARCH
RUN GOPROXY=off GOVCS='*:off' GOENV=off \
	CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
	go build -trimpath -ldflags="-s -w" -o /out/relayd ./cmd/relayd && \
	CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
	go build -trimpath -ldflags="-s -w" -o /out/tunnel-client ./cmd/tunnel-client && \
	CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
	go build -trimpath -ldflags="-s -w" -o /out/relay-healthcheck ./cmd/relay-healthcheck && \
	CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
	go build -trimpath -ldflags="-s -w" -o /out/beamfall-relay ./cmd/beamfall-relay && \
	install -d -m 0700 /out/relayd-state

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

COPY --from=build /out/relayd /usr/local/bin/relayd
COPY --from=build /out/tunnel-client /usr/local/bin/tunnel-client
COPY --from=build /out/relay-healthcheck /usr/local/bin/relay-healthcheck
COPY --from=build /out/beamfall-relay /usr/local/bin/beamfall-relay
COPY --from=build --chown=nonroot:nonroot --chmod=0700 /out/relayd-state /var/lib/beamfall-relay

EXPOSE 8443 9443 9443/udp 9080
VOLUME ["/var/lib/beamfall-relay"]
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/relay-healthcheck"]
ENTRYPOINT ["/usr/local/bin/relayd"]
