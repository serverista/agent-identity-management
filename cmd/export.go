package cmd

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"syscall"

	"github.com/ethereum/go-ethereum/crypto"
	cryptoHelper "github.com/serverista/agent-identity-management/pkg/crypto"
	"github.com/serverista/agent-identity-management/pkg/keystore"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var exportCmd = &cobra.Command{
	Use:   "export <name>",
	Short: "Export private key information in hex format for an identity",
	Long:  `Decrypts the securely stored identity and outputs the Ed25519 private key seed, full private key, and derived EVM (secp256k1) private key in hex format.`,
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		name := args[0]
		jsonOutput, _ := cmd.Flags().GetBool("json")

		id, err := keystore.LoadIdentity(name)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error loading identity:", err)
			os.Exit(1)
		}

		var password []byte
		envPass := os.Getenv("SERVERISTA_AGENT_PASSWORD")
		if envPass != "" {
			password = []byte(envPass)
		} else {
			fmt.Fprint(os.Stderr, "Enter password to decrypt private key: ")
			p, err := term.ReadPassword(int(syscall.Stdin))
			if err != nil {
				fmt.Fprintln(os.Stderr, "\nError reading password:", err)
				os.Exit(1)
			}
			fmt.Fprintln(os.Stderr)
			password = p
		}

		privBytes, err := cryptoHelper.DecryptPrivateKey(id.EncryptedPrivateKey, id.Salt, id.Nonce, password)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error decrypting private key:", err)
			os.Exit(1)
		}

		edPriv := ed25519.PrivateKey(privBytes)
		edSeed := edPriv.Seed()

		evmPriv, err := cryptoHelper.DeriveEVMKey(edPriv)
		var evmHex string
		if err != nil {
			evmHex = "failed to derive: " + err.Error()
		} else {
			evmHex = hex.EncodeToString(crypto.FromECDSA(evmPriv))
		}

		if jsonOutput {
			out := map[string]string{
				"name":                id.Name,
				"did":                 id.DID,
				"ed25519_seed":        hex.EncodeToString(edSeed),
				"ed25519_private_key": hex.EncodeToString(edPriv),
				"evm_private_key":     evmHex,
			}
			data, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				fmt.Fprintln(os.Stderr, "Error marshaling JSON output:", err)
				os.Exit(1)
			}
			fmt.Println(string(data))
		} else {
			fmt.Printf("Private Key Export for Identity '%s':\n", id.Name)
			fmt.Println("--------------------------------------------------------------------------------")
			fmt.Printf("Ed25519 Private Key Seed (32-bytes hex):\n  %s\n\n", hex.EncodeToString(edSeed))
			fmt.Printf("Ed25519 Full Private Key (64-bytes hex):\n  %s\n\n", hex.EncodeToString(edPriv))
			fmt.Printf("Derived EVM Private Key (32-bytes hex):\n  %s\n", evmHex)
			fmt.Println("--------------------------------------------------------------------------------")
		}
	},
}

func init() {
	exportCmd.Flags().Bool("json", false, "Output export info as JSON")
	rootCmd.AddCommand(exportCmd)
}
