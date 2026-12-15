.PHONY: build test race vet fmt release
export CGO_ENABLED=1
build:
	go build -trimpath -ldflags "-s -w" -o funnelrecon ./cmd/funnelrecon
test:
	go test ./...
race:
	go test -race ./...
vet:
	go vet ./...
fmt:
	gofmt -w cmd internal
release: fmt vet test build
