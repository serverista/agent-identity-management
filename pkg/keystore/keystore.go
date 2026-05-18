package keystore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var KeystoreDir = "./keystore"

// Store manages the local filesystem storage of agent identities.
type Store struct {
	KeystoreDir string
}

// NewStore creates a new Store with the specified keystore directory.
func NewStore(dir string) *Store {
	return &Store{KeystoreDir: dir}
}

// defaultStore returns a Store instance using the package-level KeystoreDir.
func defaultStore() *Store {
	return &Store{KeystoreDir: KeystoreDir}
}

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
func (s *Store) EnsureKeystoreDir() error {
	return os.MkdirAll(s.KeystoreDir, 0700) // Ensure tight permissions
}

// EnsureKeystoreDir creates the default keystore directory if it doesn't exist.
func EnsureKeystoreDir() error {
	return defaultStore().EnsureKeystoreDir()
}

// IdentityExists checks if an identity with the given name already exists.
func (s *Store) IdentityExists(name string) (bool, error) {
	if err := s.EnsureKeystoreDir(); err != nil {
		return false, fmt.Errorf("failed to ensure keystore directory: %w", err)
	}

	safeName := strings.ReplaceAll(name, "/", "_")
	safeName = strings.ReplaceAll(safeName, "\\", "_")
	filename := filepath.Join(s.KeystoreDir, fmt.Sprintf("%s.json", safeName))

	_, err := os.Stat(filename)
	if err == nil {
		return true, nil // File exists
	}
	if os.IsNotExist(err) {
		return false, nil // File does not exist
	}
	return false, fmt.Errorf("failed to check if identity exists: %w", err)
}

// IdentityExists checks if an identity with the given name already exists in the default store.
func IdentityExists(name string) (bool, error) {
	return defaultStore().IdentityExists(name)
}

// SaveIdentity saves the given identity to a JSON file named `<name>.json` in the keystore directory.
func (s *Store) SaveIdentity(id *Identity) error {
	if err := s.EnsureKeystoreDir(); err != nil {
		return fmt.Errorf("failed to ensure keystore directory: %w", err)
	}

	// Simple sanitization for filename
	safeName := strings.ReplaceAll(id.Name, "/", "_")
	safeName = strings.ReplaceAll(safeName, "\\", "_")
	filename := filepath.Join(s.KeystoreDir, fmt.Sprintf("%s.json", safeName))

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

// SaveIdentity saves the given identity to the default keystore.
func SaveIdentity(id *Identity) error {
	return defaultStore().SaveIdentity(id)
}

// LoadIdentity loads the identity with the specified name from the keystore.
func (s *Store) LoadIdentity(name string) (*Identity, error) {
	safeName := strings.ReplaceAll(name, "/", "_")
	safeName = strings.ReplaceAll(safeName, "\\", "_")
	filename := filepath.Join(s.KeystoreDir, fmt.Sprintf("%s.json", safeName))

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

// LoadIdentity loads the identity with the specified name from the default keystore.
func LoadIdentity(name string) (*Identity, error) {
	return defaultStore().LoadIdentity(name)
}

// ListIdentities returns a list of all identities found in the keystore directory.
func (s *Store) ListIdentities() ([]*Identity, error) {
	if err := s.EnsureKeystoreDir(); err != nil {
		return nil, fmt.Errorf("failed to ensure keystore directory: %w", err)
	}

	entries, err := os.ReadDir(s.KeystoreDir)
	if err != nil {
		return nil, fmt.Errorf("failed to read keystore directory: %w", err)
	}

	var identities []*Identity
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}

		filename := filepath.Join(s.KeystoreDir, entry.Name())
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

// ListIdentities returns a list of all identities found in the default keystore directory.
func ListIdentities() ([]*Identity, error) {
	return defaultStore().ListIdentities()
}
