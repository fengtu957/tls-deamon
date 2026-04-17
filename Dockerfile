FROM registry.cn-chengdu.aliyuncs.com/fengtu/go:1.24.10-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
COPY cmd ./cmd
COPY internal ./internal

ENV CGO_ENABLED=0

RUN go env -w GOPROXY=https://goproxy.cn,direct && \ 
    go mod download && \
    go build -trimpath -ldflags="-s -w" -o /out/tls-daemon ./cmd/tls-daemon

FROM registry.cn-chengdu.aliyuncs.com/fengtu/alpine:3.20

RUN apk add --no-cache ca-certificates tzdata

WORKDIR /app

COPY --from=builder /out/tls-daemon /usr/local/bin/tls-daemon
COPY config.example.yaml /app/config.example.yaml

RUN mkdir -p /app/state && adduser -D -H -h /app appuser && chown -R appuser:appuser /app

USER appuser

EXPOSE 8080

VOLUME ["/app/state"]

ENTRYPOINT ["tls-daemon"]
CMD ["serve", "-config", "/app/config.yaml"]
