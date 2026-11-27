FROM golang:1.25-bookworm AS builder
WORKDIR /src

COPY go.mod ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/xworkmate-profile-bridge ./cmd/xworkmate-profile-bridge

FROM gcr.io/distroless/static-debian12:nonroot
USER nonroot:nonroot
WORKDIR /app
COPY --from=builder /out/xworkmate-profile-bridge /usr/local/bin/xworkmate-profile-bridge

ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/xworkmate-profile-bridge"]
