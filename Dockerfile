FROM golang:1.27.5-alpine AS builder

ENV GOTOOLCHAIN=local
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o /out/goauth-server ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/goauth-server /goauth-server

ENV HTTP_ADDR=:8080
ENV GOMEMLIMIT=96MiB

EXPOSE 8080
USER nonroot:nonroot

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD ["/goauth-server", "-healthcheck"]

ENTRYPOINT ["/goauth-server"]
