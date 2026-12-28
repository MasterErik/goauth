FROM golang:1.27.5-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH
ARG BUILD_COMMIT=dev

ENV GOTOOLCHAIN=local
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.buildCommit=${BUILD_COMMIT}" -o /out/goauth-server ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/goauth-server /goauth-server

ENV GOMEMLIMIT=96MiB

EXPOSE 8080
USER nonroot:nonroot

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD ["/goauth-server", "-healthcheck"]

ENTRYPOINT ["/goauth-server"]
