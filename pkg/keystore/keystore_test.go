package keystore

import (
	"path/filepath"
	"testing"
)

func TestSaveAndListIdentities(t *testing.T) {
	// Set KeystoreDir to a temporary directory for this test
	tempDir := t.TempDir()
	KeystoreDir = filepath.Join(tempDir, "keystore")

	id1 := &Identity{
		Name:                "test-agent-1",
		DID:                 "did:key:z123456",
		PublicKey:           []byte("dummy_pub_key"),
		EncryptedPrivateKey: []byte("encrypted_data"),
		Salt:                []byte("salt"),
		Nonce:               []byte("nonce"),
	}

	id2 := &Identity{
		Name:                "test-agent-2",
		DID:                 "did:key:z654321",
		PublicKey:           []byte("dummy_pub_key_2"),
		EncryptedPrivateKey: []byte("encrypted_data_2"),
		Salt:                []byte("salt_2"),
		Nonce:               []byte("nonce_2"),
	}

	// Test SaveIdentity
	err := SaveIdentity(id1)
	if err != nil {
		t.Fatalf("Failed to save identity 1: %v", err)
	}

	err = SaveIdentity(id2)
	if err != nil {
		t.Fatalf("Failed to save identity 2: %v", err)
	}

	// Test ListIdentities
	identities, err := ListIdentities()
	if err != nil {
		t.Fatalf("Failed to list identities: %v", err)
	}

	if len(identities) != 2 {
		t.Errorf("Expected 2 identities, got %d", len(identities))
	}

	foundId1 := false
	foundId2 := false

	for _, id := range identities {
		if id.Name == "test-agent-1" {
			foundId1 = true
			if id.DID != "did:key:z123456" {
				t.Errorf("Expected DID 'did:key:z123456', got %s", id.DID)
			}
		}
		if id.Name == "test-agent-2" {
			foundId2 = true
		}
	}

	if !foundId1 || !foundId2 {
		t.Errorf("Did not find both saved identities in the list")
	}
}
