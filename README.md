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

## Usage

Once compiled into the `agent-id` binary, you can use the following commands:

### Create an Identity

```bash
./agent-id create <agent_name>
```
You will be prompted to enter and confirm a password. The identity will be created, printed to the screen, and securely saved in `./keystore/<agent_name>.json`. 

> **Note:** The command will proactively prevent you from overwriting an existing identity if one with the same name already exists in the keystore.

### List Identities

```bash
./agent-id list
```
Displays a tabular list of all identities currently saved in the local keystore, showing their names, DIDs, and Public Keys.

If you are building programmatic workflows and prefer the raw output, you can use the `--json` flag to return a JSON array:
```bash
./agent-id list --json
```