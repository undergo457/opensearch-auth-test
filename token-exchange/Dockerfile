# syntax=docker/dockerfile:1
ARG BASE_REGISTRY=harbor.example.com/dockerio
FROM ${BASE_REGISTRY}/library/golang:1.27.4-alpine AS build
ARG GOPROXY=https://proxy.golang.org,direct
ARG GOSUMDB="sum.golang.org"
ENV GOPROXY=${GOPROXY} GOSUMDB=${GOSUMDB} CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN go test ./... && go build -trimpath -ldflags="-s -w" -o /out/token-exchange .

FROM ${BASE_REGISTRY}/library/alpine:3.24.4
RUN apk add --no-cache ca-certificates wget && adduser -D -u 10001 tes && mkdir /data && chown tes /data
COPY --from=build /out/token-exchange /usr/local/bin/token-exchange
USER tes
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=5s --timeout=3s --retries=20 CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/token-exchange"]
