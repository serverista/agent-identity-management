package crypto

import (
	"bytes"
	"testing"
)

func TestEncryptDecryptPrivateKey(t *testing.T) {
	password := []byte("super_secure_password_123")
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	ciphertext, salt, nonce, err := EncryptPrivateKey(priv, password)
	if err != nil {
		t.Fatalf("EncryptPrivateKey failed: %v", err)
	}

	if len(ciphertext) == 0 || len(salt) == 0 || len(nonce) == 0 {
		t.Errorf("Expected ciphertext, salt, and nonce to not be empty")
	}

	// Test successful decryption
	decryptedPriv, err := DecryptPrivateKey(ciphertext, salt, nonce, password)
	if err != nil {
		t.Fatalf("DecryptPrivateKey failed: %v", err)
	}

	if !bytes.Equal(priv, decryptedPriv) {
		t.Errorf("Decrypted private key does not match original")
	}

	// Test failed decryption with wrong password
	wrongPassword := []byte("wrong_password")
	_, err = DecryptPrivateKey(ciphertext, salt, nonce, wrongPassword)
	if err == nil {
		t.Errorf("Expected decryption to fail with wrong password, but it succeeded")
	}
}
