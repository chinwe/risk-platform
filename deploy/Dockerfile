# syntax=docker/dockerfile:1
FROM golang:1.25-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/risk-service ./cmd/risk-service
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/authz-probe ./cmd/authz-probe

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=builder /out/risk-service /app/risk-service
COPY --from=builder /out/authz-probe /app/authz-probe
COPY configs/rules /app/configs/rules
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/app/risk-service"]
CMD ["-addr=:8080", "-rules-dir=/app/configs/rules"]
