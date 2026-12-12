# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/vigil ./cmd/vigil

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="vigil" \
      org.opencontainers.image.description="Cross-platform dependency vulnerability, license, and supply-chain assessment CLI" \
      org.opencontainers.image.source="https://github.com/mpsoares/vigil" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /out/vigil /usr/local/bin/vigil

WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/vigil"]
CMD ["scan", ".", "--no-tui"]
