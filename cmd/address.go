package cmd

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"syscall"

	"github.com/serverista/agent-identity-management/pkg/crypto"
	"github.com/serverista/agent-identity-management/pkg/keystore"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var addressCmd = &cobra.Command{
	Use:   "address <name>",
	Short: "Derive and show the Base (EVM) address for an identity",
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

		privBytes, err := crypto.DecryptPrivateKey(id.EncryptedPrivateKey, id.Salt, id.Nonce, password)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error decrypting private key:", err)
			os.Exit(1)
		}

		edPriv := ed25519.PrivateKey(privBytes)
		evmPriv, err := crypto.DeriveEVMKey(edPriv)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error deriving EVM key:", err)
			os.Exit(1)
		}

		evmAddr := crypto.GetEVMAddress(evmPriv)

		if jsonOutput {
			fmt.Printf("{\n  \"name\": \"%s\",\n  \"address\": \"%s\"\n}\n", id.Name, evmAddr.Hex())
		} else {
			fmt.Printf("Derived Base Address for '%s': %s\n", id.Name, evmAddr.Hex())
		}
	},
}

func init() {
	addressCmd.Flags().Bool("json", false, "Output address as JSON")
	rootCmd.AddCommand(addressCmd)
}
