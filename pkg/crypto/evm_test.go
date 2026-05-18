package crypto

import (
	"bytes"
	"testing"
)

func TestDeriveEVMKey(t *testing.T) {
	// Generate a new Ed25519 key pair
	_, priv1, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 key pair: %v", err)
	}

	// Derive EVM key 1
	evmPriv1, err := DeriveEVMKey(priv1)
	if err != nil {
		t.Fatalf("Failed to derive EVM key: %v", err)
	}

	// Derive EVM key 2 (should be deterministic)
	evmPriv2, err := DeriveEVMKey(priv1)
	if err != nil {
		t.Fatalf("Failed to derive EVM key again: %v", err)
	}

	// Compare the two derived private keys
	if evmPriv1.D.Cmp(evmPriv2.D) != 0 {
		t.Fatalf("Derived EVM keys are not deterministic")
	}

	// Check address generation
	addr1 := GetEVMAddress(evmPriv1)
	addr2 := GetEVMAddress(evmPriv2)

	if !bytes.Equal(addr1.Bytes(), addr2.Bytes()) {
		t.Fatalf("Derived EVM addresses are not deterministic")
	}

	if addr1.Hex() == "0x0000000000000000000000000000000000000000" {
		t.Fatalf("Derived address is the zero address")
	}
}
