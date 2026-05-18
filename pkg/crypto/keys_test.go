package crypto

import (
	"strings"
	"testing"
)

func TestGenerateKeyPair(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	if len(pub) != 32 {
		t.Errorf("Expected public key length 32, got %d", len(pub))
	}

	if len(priv) != 64 {
		t.Errorf("Expected private key length 64, got %d", len(priv))
	}
}

func TestGenerateDIDKey(t *testing.T) {
	pub, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	did := GenerateDIDKey(pub)

	if !strings.HasPrefix(did, "did:key:z") {
		t.Errorf("DID should start with 'did:key:z', got: %s", did)
	}
}
