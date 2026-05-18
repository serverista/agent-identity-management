package identity

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestIdentityManagerLifecycle(t *testing.T) {
	// Create a temporary directory for keystore
	tempDir := t.TempDir()

	mgr := NewManager(tempDir)
	password := []byte("secure-password123")

	// 1. Create a new identity with a custom name
	name := "test-agent"
	id, err := mgr.CreateIdentity(name, password)
	if err != nil {
		t.Fatalf("Failed to create identity: %v", err)
	}

	if id.Name != name {
		t.Errorf("Expected name %s, got %s", name, id.Name)
	}
	if id.DID == "" {
		t.Error("Expected W3C did:key to be generated, got empty string")
	}

	// 2. Check if re-creating the same identity fails
	_, err = mgr.CreateIdentity(name, password)
	if err == nil {
		t.Error("Expected error when creating identity that already exists, but got nil")
	}

	// 3. Create a second identity with an empty name (should auto-generate from DID)
	id2, err := mgr.CreateIdentity("", password)
	if err != nil {
		t.Fatalf("Failed to create empty-name identity: %v", err)
	}
	if id2.Name != id2.DID {
		t.Errorf("Expected auto-generated name to be DID %s, got %s", id2.DID, id2.Name)
	}

	// 4. List all identities
	list, err := mgr.ListIdentities()
	if err != nil {
		t.Fatalf("Failed to list identities: %v", err)
	}
	if len(list) != 2 {
		t.Errorf("Expected 2 identities, got %d", len(list))
	}

	// Verify the identities are in the list
	foundCustom := false
	foundAuto := false
	for _, entry := range list {
		if entry.Name == name {
			foundCustom = true
		}
		if entry.Name == id2.DID {
			foundAuto = true
		}
	}
	if !foundCustom || !foundAuto {
		t.Errorf("List missing expected identities. Custom found: %t, Auto found: %t", foundCustom, foundAuto)
	}

	// 5. Load identity
	loaded, err := mgr.LoadIdentity(name)
	if err != nil {
		t.Fatalf("Failed to load identity: %v", err)
	}
	if loaded.DID != id.DID {
		t.Errorf("Loaded DID mismatch: expected %s, got %s", id.DID, loaded.DID)
	}

	// 6. Get EVM Address
	evmAddr, err := mgr.GetEVMAddress(name, password)
	if err != nil {
		t.Fatalf("Failed to derive EVM address: %v", err)
	}
	if len(evmAddr) != 42 || evmAddr[:2] != "0x" {
		t.Errorf("Invalid EVM address format: %s", evmAddr)
	}

	// Wrong password check
	_, err = mgr.GetEVMAddress(name, []byte("wrong-password"))
	if err == nil {
		t.Error("Expected error when using incorrect password, but got nil")
	}

	// 7. Sign Payload
	payload := []byte("hello world")
	sig, err := mgr.SignPayload(name, password, payload)
	if err != nil {
		t.Fatalf("Failed to sign payload: %v", err)
	}

	// Verify base64 standard signature format and verify using Ed25519
	pubKey := ed25519.PublicKey(id.PublicKey)
	if !ed25519.Verify(pubKey, payload, sig) {
		t.Error("Signature verification failed using decrypted public key")
	}

	// 8. Export Keys
	seedHex, privHex, evmHex, err := mgr.ExportKeys(name, password)
	if err != nil {
		t.Fatalf("Failed to export keys: %v", err)
	}

	seedBytes, err := hex.DecodeString(seedHex)
	if err != nil || len(seedBytes) != 32 {
		t.Errorf("Invalid exported seed: %s", seedHex)
	}

	privBytes, err := hex.DecodeString(privHex)
	if err != nil || len(privBytes) != 64 {
		t.Errorf("Invalid exported full private key: %s", privHex)
	}

	evmBytes, err := hex.DecodeString(evmHex)
	if err != nil || len(evmBytes) != 32 {
		t.Errorf("Invalid exported EVM private key: %s", evmHex)
	}
}

func TestKeystoreSubdirectoriesIsolation(t *testing.T) {
	// Verify that multiple Manager instances with different paths do not interfere
	dirA := filepath.Join(t.TempDir(), "storeA")
	dirB := filepath.Join(t.TempDir(), "storeB")

	mgrA := NewManager(dirA)
	mgrB := NewManager(dirB)

	password := []byte("pw")

	_, err := mgrA.CreateIdentity("agent-x", password)
	if err != nil {
		t.Fatal(err)
	}

	_, err = mgrB.CreateIdentity("agent-y", password)
	if err != nil {
		t.Fatal(err)
	}

	// agent-x should not exist in mgrB
	_, err = mgrB.LoadIdentity("agent-x")
	if err == nil {
		t.Error("Expected loaded identity agent-x in storeB to fail, but it succeeded")
	}

	// check directories exist on disk
	if _, err := os.Stat(dirA); os.IsNotExist(err) {
		t.Error("Expected dirA to be created on disk")
	}
	if _, err := os.Stat(dirB); os.IsNotExist(err) {
		t.Error("Expected dirB to be created on disk")
	}
}
