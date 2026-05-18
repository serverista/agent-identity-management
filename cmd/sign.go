package cmd

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"syscall"

	"github.com/serverista/agent-identity-management/pkg/crypto"
	"github.com/serverista/agent-identity-management/pkg/keystore"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var signCmd = &cobra.Command{
	Use:   "sign <name> <payload>",
	Short: "Sign a payload using a selected agent identity",
	Args:  cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		jsonOutput, _ := cmd.Flags().GetBool("json")
		name := args[0]
		payload := []byte(args[1])

		id, err := keystore.LoadIdentity(name)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error loading identity:", err)
			os.Exit(1)
		}

		var password []byte
		envPass := os.Getenv("SERVERISTA_AGENT_PASSWORD")
		if envPass != "" {
			password = []byte(envPass)
			if !jsonOutput {
				fmt.Fprintln(os.Stderr, "Using password from SERVERISTA_AGENT_PASSWORD environment variable.")
			}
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
			fmt.Fprintln(os.Stderr, "Error decrypting private key (wrong password?):", err)
			os.Exit(1)
		}

		priv := ed25519.PrivateKey(privBytes)
		signature := ed25519.Sign(priv, payload)

		if jsonOutput {
			out := map[string]string{
				"name":      id.Name,
				"did":       id.DID,
				"payload":   string(payload),
				"signature": base64.StdEncoding.EncodeToString(signature),
			}
			data, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				fmt.Fprintln(os.Stderr, "Error marshaling JSON:", err)
				os.Exit(1)
			}
			fmt.Println(string(data))
		} else {
			fmt.Printf("Successfully signed payload for identity '%s' (%s)\n", id.Name, id.DID)
			fmt.Printf("Payload: %s\n", string(payload))
			fmt.Printf("Signature (base64): %s\n", base64.StdEncoding.EncodeToString(signature))
		}
	},
}

func init() {
	signCmd.Flags().Bool("json", false, "Output signature info as JSON")
	rootCmd.AddCommand(signCmd)
}
