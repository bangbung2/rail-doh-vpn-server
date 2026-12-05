FROM golang:1.27.4-bookworm AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /out/rail-doh-vpn .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/rail-doh-vpn /rail-doh-vpn
ENV PORT=8080
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/rail-doh-vpn"]
