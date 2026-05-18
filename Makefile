.PHONY: all build test clean fmt vet demo-create demo-list demo-sign

# Define the output binary name
APP_NAME := agent-id
DEMO_PASS := demosecret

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

demo-create: build
	@echo "Creating demo identity..."
	@SERVERISTA_AGENT_PASSWORD=$(DEMO_PASS) ./$(APP_NAME) create demo-agent || true

demo-list: build
	@echo "Listing identities..."
	@./$(APP_NAME) list
	@echo "\nListing identities (JSON)..."
	@./$(APP_NAME) list --json

demo-sign: build
	@echo "Signing payload with demo identity..."
	@SERVERISTA_AGENT_PASSWORD=$(DEMO_PASS) ./$(APP_NAME) sign demo-agent "hello world from makefile" --json
