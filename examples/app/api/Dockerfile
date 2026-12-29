FROM golang:1.23 AS build
WORKDIR /src
COPY . .
RUN go build -o /api ./cmd/api

FROM gcr.io/distroless/static-debian12
COPY --from=build /api /api
ENTRYPOINT ["/api"]
