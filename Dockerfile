FROM golang:1.26-alpine AS build
WORKDIR /source
COPY go.mod *.go ./
RUN mkdir -p /go-temporary && CGO_ENABLED=0 GOCACHE=/go-cache GOTMPDIR=/go-temporary go build -trimpath -ldflags="-s -w" -o /formulaire .

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /formulaire /formulaire
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/formulaire"]
