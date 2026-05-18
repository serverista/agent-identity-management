<p align="center">
  <img src="aim.png" alt="Agent Identity Management Logo" width="600" />
</p>


# Agent Identity Management

This project provides a Command Line Interface (CLI) tool for managing agent identities. It offers functionality for secure identity generation, local keystore management, and `did:key` generation.

## Features

- **Ed25519 Keys**: Generates Ed25519 cryptographic key pairs for agent identities.
- **W3C `did:key`**: Outputs strictly compliant W3C `did:key` formatted Decentralized Identifiers, utilizing the `base58btc` multibase and `0xed01` multicodec formats.
- **EVM (Base Network) Integration**: Deterministically derives EVM-compatible `secp256k1` keys and addresses from the Ed25519 seed, enabling native EVM integration.
- **Secure Keystore**: Manages a local `./keystore` directory where each agent identity is saved in its own `.json` file.
- **Password Protection**: Encrypts all private keys using `AES-256-GCM`. The symmetric encryption keys are securely derived from user passwords using the `scrypt` key derivation function.
- **Transaction Dispatching**: Proactively constructs, signs, and broadcasts dynamic fee (EIP-1559) transactions on the Base network for native ETH or custom ERC-20 tokens.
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

### Derive Base Address

You can derive a deterministic Base (EVM) compatible address from an existing Ed25519 agent identity:

```bash
./agent-id address <agent_name>
```
You will be prompted for the password to decrypt the identity's private key, and the command will calculate and print the corresponding Ethereum/Base network hex address.

### Send EVM Transaction (Base Network)

You can sign and broadcast transactions to the Base mainnet or testnet (or any custom EVM network) using the derived EVM key from an identity.

#### Base Mainnet Examples

```bash
# Send native ETH (Base Mainnet by default)
./agent-id send <agent_name> --to 0xRecipientAddress... --amount 0.001

# Send ERC-20 tokens (e.g., USDC on Base Mainnet) by providing the token contract address
./agent-id send <agent_name> --to 0xRecipientAddress... --amount 5.5 --token 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
```

#### Base Sepolia Testnet Examples

To perform transactions on the testnet without spending real funds:

1. **Derive your Base Address** using the `address` command:
   ```bash
   ./agent-id address <agent_name>
   ```
2. **Fund your derived address** using a Base Sepolia faucet (e.g., [Base Sepolia Faucet](https://www.basefaucet.com/) or [Circle Faucet](https://faucet.circle.com/)).
3. **Send native testnet ETH** by specifying the Base Sepolia RPC URL:
   ```bash
   ./agent-id send <agent_name> --to 0xRecipientAddress... --amount 0.01 --rpc https://sepolia.base.org
   ```
4. **Send testnet ERC-20 tokens** (e.g., testnet USDC on Base Sepolia contract: `0x036CbD53842c5426634e7929541eC2318f3dCF7e`):
   ```bash
   ./agent-id send <agent_name> --to 0xb374C096CC6456d9eEc6733C8a4Dc3C438364A9f --amount 1.0 --token 0x036CbD53842c5426634e7929541eC2318f3dCF7e --rpc https://sepolia.base.org
   ```


**Available Flags for `send`:**
- `--to` (string, required): EVM address of the recipient.
- `--amount` (string, required): Amount of native token or ERC-20 token to send (e.g., `0.01`).
- `--rpc` (string, optional): Base EVM RPC URL (defaults to `https://mainnet.base.org`).
- `--token` (string, optional): ERC-20 token contract address. If provided, the command will dynamically query the contract for decimals, estimate gas, and perform an ERC-20 transfer.
- `--json` (boolean, optional): Output the transaction status, derived address, transaction hash, and detailed metadata in JSON format.

### Check EVM Balance

You can query the native currency (ETH) or custom ERC-20 token balance of an identity's derived Base address:

```bash
# Check native ETH balance on Base Mainnet
./agent-id balance <agent_name>

# Check native ETH balance on Base Sepolia Testnet
./agent-id balance <agent_name> --rpc https://sepolia.base.org

# Check custom ERC-20 token balance (e.g. USDC on Base Mainnet)
./agent-id balance <agent_name> --token 0x036CbD53842c5426634e7929541eC2318f3dCF7e
```

**Flags:**
- `--rpc` (string, optional): Base EVM RPC URL (defaults to `https://mainnet.base.org`).
- `--token` (string, optional): ERC-20 token contract address to query balance of.
- `--json` (boolean, optional): Outputs the balance details as JSON.

### Export Private Keys

You can securely decrypt an identity and export the raw cryptographic keys in hex format:

```bash
./agent-id export <agent_name>
```

Upon entering the password, the command will display:
- **Ed25519 Private Key Seed**: The 32-byte seed representation.
- **Ed25519 Full Private Key**: The 64-byte full key representation.
- **Derived EVM Private Key**: The 32-byte secp256k1 private key.

**Flags:**
- `--json` (boolean, optional): Outputs the key information in JSON format (ideal for programmatic integration with other tools).

## Automation and Programmatic Usage

If you are building scripts or programmatic workflows, the CLI provides helpful flags and configurations to bypass interactive prompts and output raw data:

- **Environment Variable:** Set the `SERVERISTA_AGENT_PASSWORD` environment variable to securely pass the keystore password without an interactive prompt.
- **JSON Output:** Append the `--json` flag to `create`, `list`, `sign`, `address`, `send`, `balance`, or `export` commands to output the data as a beautifully formatted JSON string directly to `stdout`. All logs or interactive prompts will be securely diverted to `stderr` or suppressed.

```bash
# Example automated signing flow
SERVERISTA_AGENT_PASSWORD=mysecret ./agent-id sign my-agent "hello" --json
```