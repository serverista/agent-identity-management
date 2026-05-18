package identity

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"math/big"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/serverista/agent-identity-management/pkg/crypto"
	"github.com/serverista/agent-identity-management/pkg/keystore"
)

// Manager orchestrates all agent identity management operations.
type Manager struct {
	store *keystore.Store
}

// NewManager creates a new Manager instance that loads and saves identities
// from/to the specified keystore directory.
func NewManager(keystoreDir string) *Manager {
	return &Manager{
		store: keystore.NewStore(keystoreDir),
	}
}

// CreateIdentity creates a new agent identity, encrypts the private key with the given password,
// and saves the identity JSON into the keystore directory.
// If name is empty, the name defaults to the generated W3C did:key.
func (m *Manager) CreateIdentity(name string, password []byte) (*keystore.Identity, error) {
	pub, priv, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate key pair: %w", err)
	}

	did := crypto.GenerateDIDKey(pub)

	if name == "" {
		name = did
	}

	// Check if name already exists
	exists, err := m.store.IdentityExists(name)
	if err != nil {
		return nil, fmt.Errorf("failed to check if identity exists: %w", err)
	}
	if exists {
		return nil, fmt.Errorf("identity '%s' already exists", name)
	}

	encryptedPriv, salt, nonce, err := crypto.EncryptPrivateKey(priv, password)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt private key: %w", err)
	}

	id := &keystore.Identity{
		Name:                name,
		DID:                 did,
		PublicKey:           pub,
		EncryptedPrivateKey: encryptedPriv,
		Salt:                salt,
		Nonce:               nonce,
	}

	if err := m.store.SaveIdentity(id); err != nil {
		return nil, fmt.Errorf("failed to save identity: %w", err)
	}

	return id, nil
}

// ListIdentities returns a list of all identities found in the keystore.
func (m *Manager) ListIdentities() ([]*keystore.Identity, error) {
	return m.store.ListIdentities()
}

// LoadIdentity loads the identity with the specified name from the keystore.
func (m *Manager) LoadIdentity(name string) (*keystore.Identity, error) {
	return m.store.LoadIdentity(name)
}

// GetEVMAddress loads the identity, decrypts the private key using the password,
// and derives the corresponding EVM Address in hex format.
func (m *Manager) GetEVMAddress(name string, password []byte) (string, error) {
	id, err := m.store.LoadIdentity(name)
	if err != nil {
		return "", err
	}

	privBytes, err := crypto.DecryptPrivateKey(id.EncryptedPrivateKey, id.Salt, id.Nonce, password)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt private key: %w", err)
	}

	edPriv := ed25519.PrivateKey(privBytes)
	evmPriv, err := crypto.DeriveEVMKey(edPriv)
	if err != nil {
		return "", fmt.Errorf("failed to derive EVM key: %w", err)
	}

	evmAddr := crypto.GetEVMAddress(evmPriv)
	return evmAddr.Hex(), nil
}

// GetBalance retrieves the balance of the derived EVM address.
// If tokenAddress is empty, it returns the native ETH balance.
// Otherwise, it queries the ERC-20 token balance.
func (m *Manager) GetBalance(ctx context.Context, name string, password []byte, rpcURL string, tokenAddress string) (rawBalance *big.Int, formattedBalance string, decimals uint8, symbol string, err error) {
	id, err := m.store.LoadIdentity(name)
	if err != nil {
		return nil, "", 0, "", err
	}

	privBytes, err := crypto.DecryptPrivateKey(id.EncryptedPrivateKey, id.Salt, id.Nonce, password)
	if err != nil {
		return nil, "", 0, "", fmt.Errorf("failed to decrypt private key: %w", err)
	}

	edPriv := ed25519.PrivateKey(privBytes)
	evmPriv, err := crypto.DeriveEVMKey(edPriv)
	if err != nil {
		return nil, "", 0, "", fmt.Errorf("failed to derive EVM key: %w", err)
	}

	evmAddr := crypto.GetEVMAddress(evmPriv)
	decimals = 18
	symbol = "ETH"

	if tokenAddress != "" {
		symbol = "Token"
		d, err := crypto.GetTokenDecimals(ctx, rpcURL, tokenAddress)
		if err != nil {
			// Fallback to default
		} else {
			decimals = d
		}

		bal, err := crypto.GetTokenBalance(ctx, rpcURL, tokenAddress, evmAddr)
		if err != nil {
			return nil, "", decimals, symbol, fmt.Errorf("failed to query ERC-20 balance: %w", err)
		}
		rawBalance = bal
	} else {
		bal, err := crypto.GetNativeBalance(ctx, rpcURL, evmAddr)
		if err != nil {
			return nil, "", decimals, symbol, fmt.Errorf("failed to query native balance: %w", err)
		}
		rawBalance = bal
	}

	formattedBalance = crypto.FormatAmount(rawBalance, decimals)
	return rawBalance, formattedBalance, decimals, symbol, nil
}

// SendTransaction signs and dispatches an EVM transaction (native ETH or ERC-20 token) on the specified network.
func (m *Manager) SendTransaction(ctx context.Context, name string, password []byte, rpcURL string, toAddress string, amountStr string, tokenAddress string) (txHash string, err error) {
	id, err := m.store.LoadIdentity(name)
	if err != nil {
		return "", err
	}

	privBytes, err := crypto.DecryptPrivateKey(id.EncryptedPrivateKey, id.Salt, id.Nonce, password)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt private key: %w", err)
	}

	edPriv := ed25519.PrivateKey(privBytes)
	evmPriv, err := crypto.DeriveEVMKey(edPriv)
	if err != nil {
		return "", fmt.Errorf("failed to derive EVM key: %w", err)
	}

	var decimals uint8 = 18
	if tokenAddress != "" {
		d, err := crypto.GetTokenDecimals(ctx, rpcURL, tokenAddress)
		if err != nil {
			// fallback
		} else {
			decimals = d
		}
	}

	val, err := crypto.ParseAmount(amountStr, decimals)
	if err != nil {
		return "", fmt.Errorf("failed to parse amount: %w", err)
	}

	txHash, err = crypto.SendEVMTransaction(ctx, rpcURL, evmPriv, toAddress, val, tokenAddress)
	if err != nil {
		return "", fmt.Errorf("failed to send transaction: %w", err)
	}

	return txHash, nil
}

// SignPayload decrypts the private key and signs the given payload bytes using Ed25519.
func (m *Manager) SignPayload(name string, password []byte, payload []byte) (signature []byte, err error) {
	id, err := m.store.LoadIdentity(name)
	if err != nil {
		return nil, err
	}

	privBytes, err := crypto.DecryptPrivateKey(id.EncryptedPrivateKey, id.Salt, id.Nonce, password)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt private key: %w", err)
	}

	priv := ed25519.PrivateKey(privBytes)
	return ed25519.Sign(priv, payload), nil
}

// ExportKeys decrypts the private key and exports the seed, full private key,
// and derived EVM private key in hex format.
func (m *Manager) ExportKeys(name string, password []byte) (edSeedHex string, edPrivHex string, evmPrivHex string, err error) {
	id, err := m.store.LoadIdentity(name)
	if err != nil {
		return "", "", "", err
	}

	privBytes, err := crypto.DecryptPrivateKey(id.EncryptedPrivateKey, id.Salt, id.Nonce, password)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to decrypt private key: %w", err)
	}

	edPriv := ed25519.PrivateKey(privBytes)
	edSeed := edPriv.Seed()

	evmPriv, err := crypto.DeriveEVMKey(edPriv)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to derive EVM key: %w", err)
	}
	evmHex := hex.EncodeToString(ethcrypto.FromECDSA(evmPriv))

	return hex.EncodeToString(edSeed), hex.EncodeToString(edPriv), evmHex, nil
}
