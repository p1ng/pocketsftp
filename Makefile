GO := go
FLAGS := -trimpath -ldflags="-s -w"

.PHONY: all linux windows test clean

all: linux windows

linux:
	mkdir -p build
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build $(FLAGS) -o build/pocketsftp .

windows:
	mkdir -p build
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build $(FLAGS) -o build/pocketsftp.exe .

test:
	$(GO) test -race -count=100 -timeout 120s ./...

clean:
	rm -rf build