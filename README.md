# Agent Identity Management

This project provides a Command Line Interface (CLI) tool for managing agent identities. It offers functionality for secure identity generation, local keystore management, and `did:key` generation.

## Features

- **Ed25519 Keys**: Generates Ed25519 cryptographic key pairs for agent identities.
- **W3C `did:key`**: Outputs strictly compliant W3C `did:key` formatted Decentralized Identifiers, utilizing the `base58btc` multibase and `0xed01` multicodec formats.
- **Secure Keystore**: Manages a local `./keystore` directory where each agent identity is saved in its own `.json` file.
- **Password Protection**: Encrypts all private keys using `AES-256-GCM`. The symmetric encryption keys are securely derived from user passwords using the `scrypt` key derivation function.
- **CLI Management**: Uses the standard `cobra` framework to provide an easy-to-use interface.

## Build and Run

A `Makefile` is provided for easy project management:

```bash
# Build the binary
make build

# Run all unit tests
make test

# Format code, run vet, run tests, and build
make all

# Clean up build artifacts and local keystore
make clean
```

### Demo Commands

To quickly test the functionality without setting up your own keys manually, you can use the built-in demo commands:

```bash
# Create a test identity
make demo-create

# List the identities (tabular and JSON)
make demo-list

# Sign a test payload
make demo-sign
```

## Usage

Once compiled into the `agent-id` binary, you can use the following commands:

### Create an Identity

```bash
# Create with a specific name
./agent-id create my-agent

# Create without a name (defaults to the generated DID)
./agent-id create
```
You will be prompted to enter and confirm a password. The identity will be created, printed to the screen, and securely saved in `./keystore/<name>.json`. 

> **Note:** The command will proactively prevent you from overwriting an existing identity if one with the same name already exists in the keystore.

### List Identities

```bash
./agent-id list
```
Displays a tabular list of all identities currently saved in the local keystore, showing their names, DIDs, and Public Keys.

### Sign a Payload

You can sign an arbitrary payload string using the securely stored private key of a given identity:

```bash
./agent-id sign <agent_name> "your payload here"
```
You will be prompted for the password to decrypt the private key, and upon success, it will output the base64 encoded Ed25519 signature.

## Automation and Programmatic Usage

If you are building scripts or programmatic workflows, the CLI provides helpful flags and configurations to bypass interactive prompts and output raw data:

- **Environment Variable:** Set the `SERVERISTA_AGENT_PASSWORD` environment variable to securely pass the keystore password without an interactive prompt.
- **JSON Output:** Append the `--json` flag to `create`, `list`, or `sign` commands to output the data as a beautifully formatted JSON string directly to `stdout`. All logs or interactive prompts will be securely diverted to `stderr` or suppressed.

```bash
# Example automated signing flow
SERVERISTA_AGENT_PASSWORD=mysecret ./agent-id sign my-agent "hello" --json
```