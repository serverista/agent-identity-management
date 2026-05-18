package keystore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var KeystoreDir = "./keystore"

// Identity represents an agent identity stored in the keystore.
type Identity struct {
	Name                string `json:"name"`
	DID                 string `json:"did"`
	PublicKey           []byte `json:"public_key"`
	EncryptedPrivateKey []byte `json:"encrypted_private_key"`
	Salt                []byte `json:"salt"`
	Nonce               []byte `json:"nonce"`
}

// EnsureKeystoreDir creates the keystore directory if it doesn't exist.
func EnsureKeystoreDir() error {
	return os.MkdirAll(KeystoreDir, 0700) // Ensure tight permissions
}

// IdentityExists checks if an identity with the given name already exists.
func IdentityExists(name string) (bool, error) {
	if err := EnsureKeystoreDir(); err != nil {
		return false, fmt.Errorf("failed to ensure keystore directory: %w", err)
	}

	safeName := strings.ReplaceAll(name, "/", "_")
	safeName = strings.ReplaceAll(safeName, "\\", "_")
	filename := filepath.Join(KeystoreDir, fmt.Sprintf("%s.json", safeName))

	_, err := os.Stat(filename)
	if err == nil {
		return true, nil // File exists
	}
	if os.IsNotExist(err) {
		return false, nil // File does not exist
	}
	return false, fmt.Errorf("failed to check if identity exists: %w", err)
}

// SaveIdentity saves the given identity to a JSON file named `<name>.json` in the keystore directory.
func SaveIdentity(id *Identity) error {
	if err := EnsureKeystoreDir(); err != nil {
		return fmt.Errorf("failed to ensure keystore directory: %w", err)
	}

	// Simple sanitization for filename
	safeName := strings.ReplaceAll(id.Name, "/", "_")
	safeName = strings.ReplaceAll(safeName, "\\", "_")
	filename := filepath.Join(KeystoreDir, fmt.Sprintf("%s.json", safeName))

	data, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal identity to JSON: %w", err)
	}

	// Write file with restricted permissions
	if err := os.WriteFile(filename, data, 0600); err != nil {
		return fmt.Errorf("failed to write identity file: %w", err)
	}

	return nil
}

// LoadIdentity loads the identity with the specified name from the keystore.
func LoadIdentity(name string) (*Identity, error) {
	safeName := strings.ReplaceAll(name, "/", "_")
	safeName = strings.ReplaceAll(safeName, "\\", "_")
	filename := filepath.Join(KeystoreDir, fmt.Sprintf("%s.json", safeName))

	data, err := os.ReadFile(filename)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("identity '%s' not found", name)
		}
		return nil, fmt.Errorf("failed to read identity file: %w", err)
	}

	var id Identity
	if err := json.Unmarshal(data, &id); err != nil {
		return nil, fmt.Errorf("failed to unmarshal identity JSON: %w", err)
	}

	return &id, nil
}

// ListIdentities returns a list of all identities found in the keystore directory.
func ListIdentities() ([]*Identity, error) {
	if err := EnsureKeystoreDir(); err != nil {
		return nil, fmt.Errorf("failed to ensure keystore directory: %w", err)
	}

	entries, err := os.ReadDir(KeystoreDir)
	if err != nil {
		return nil, fmt.Errorf("failed to read keystore directory: %w", err)
	}

	var identities []*Identity
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}

		filename := filepath.Join(KeystoreDir, entry.Name())
		data, err := os.ReadFile(filename)
		if err != nil {
			// Skip files we can't read
			continue
		}

		var id Identity
		if err := json.Unmarshal(data, &id); err != nil {
			// Skip files that aren't valid JSON identities
			continue
		}

		identities = append(identities, &id)
	}

	return identities, nil
}
