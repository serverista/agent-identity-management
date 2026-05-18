.PHONY: all build test clean fmt vet

# Define the output binary name
APP_NAME := agent-id

all: fmt vet test build

build:
	@echo "Building $(APP_NAME)..."
	@go build -o $(APP_NAME) main.go

test:
	@echo "Running tests..."
	@go test ./... -v

clean:
	@echo "Cleaning up..."
	@go clean
	@rm -f $(APP_NAME)
	@rm -rf keystore

fmt:
	@echo "Formatting code..."
	@go fmt ./...

vet:
	@echo "Running go vet..."
	@go vet ./...
