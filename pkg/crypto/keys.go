package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"

	"github.com/mr-tron/base58"
)

var (
	// Ed25519PubPrefix is the varint encoded multicodec prefix for ed25519-pub (0xed)
	Ed25519PubPrefix = []byte{0xed, 0x01}
)

// GenerateKeyPair generates a new Ed25519 public and private key pair.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate ed25519 key pair: %w", err)
	}
	return pub, priv, nil
}

// GenerateDIDKey generates a W3C did:key string from an Ed25519 public key.
func GenerateDIDKey(pub ed25519.PublicKey) string {
	// Construct the multicodec bytes: prefix + pubkey
	codecBytes := append(Ed25519PubPrefix, pub...)

	// Base58btc encode the bytes
	encoded := base58.Encode(codecBytes)

	// Prepend 'z' for base58btc multibase prefix and 'did:key:' for the DID scheme
	return fmt.Sprintf("did:key:z%s", encoded)
}
