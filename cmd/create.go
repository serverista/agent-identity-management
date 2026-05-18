package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"syscall"

	"github.com/serverista/agent-identity-management/pkg/crypto"
	"github.com/serverista/agent-identity-management/pkg/keystore"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var createCmd = &cobra.Command{
	Use:   "create [name]",
	Short: "Create a new agent identity",
	Args:  cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		jsonOutput, _ := cmd.Flags().GetBool("json")

		var name string
		if len(args) > 0 {
			name = args[0]
			exists, err := keystore.IdentityExists(name)
			if err != nil {
				fmt.Fprintln(os.Stderr, "Error checking keystore:", err)
				os.Exit(1)
			}
			if exists {
				fmt.Fprintf(os.Stderr, "Error: An identity with the name '%s' already exists.\n", name)
				os.Exit(1)
			}
			if !jsonOutput {
				fmt.Printf("Creating identity: %s\n", name)
			}
		} else {
			if !jsonOutput {
				fmt.Println("Creating identity (name will be set to generated DID)...")
			}
		}

		var password []byte
		envPass := os.Getenv("SERVERISTA_AGENT_PASSWORD")
		if envPass != "" {
			password = []byte(envPass)
			if !jsonOutput {
				fmt.Println("Using password from SERVERISTA_AGENT_PASSWORD environment variable.")
			}
		} else {
			fmt.Fprint(os.Stderr, "Enter password to encrypt private key: ")
			p1, err := term.ReadPassword(int(syscall.Stdin))
			if err != nil {
				fmt.Fprintln(os.Stderr, "\nError reading password:", err)
				os.Exit(1)
			}
			fmt.Fprintln(os.Stderr)

			fmt.Fprint(os.Stderr, "Confirm password: ")
			p2, err := term.ReadPassword(int(syscall.Stdin))
			if err != nil {
				fmt.Fprintln(os.Stderr, "\nError reading password:", err)
				os.Exit(1)
			}
			fmt.Fprintln(os.Stderr)

			if string(p1) != string(p2) {
				fmt.Fprintln(os.Stderr, "Passwords do not match!")
				os.Exit(1)
			}
			password = p1
		}

		pub, priv, err := crypto.GenerateKeyPair()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error generating keys:", err)
			os.Exit(1)
		}

		did := crypto.GenerateDIDKey(pub)

		if name == "" {
			name = did
			exists, _ := keystore.IdentityExists(name)
			if exists {
				fmt.Fprintf(os.Stderr, "Error: An identity with the DID '%s' already exists.\n", name)
				os.Exit(1)
			}
		}

		encryptedPriv, salt, nonce, err := crypto.EncryptPrivateKey(priv, password)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error encrypting private key:", err)
			os.Exit(1)
		}

		id := &keystore.Identity{
			Name:                name,
			DID:                 did,
			PublicKey:           pub,
			EncryptedPrivateKey: encryptedPriv,
			Salt:                salt,
			Nonce:               nonce,
		}

		if err := keystore.SaveIdentity(id); err != nil {
			fmt.Fprintln(os.Stderr, "Error saving identity:", err)
			os.Exit(1)
		}

		if jsonOutput {
			data, err := json.MarshalIndent(id, "", "  ")
			if err != nil {
				fmt.Fprintln(os.Stderr, "Error marshaling to JSON:", err)
				os.Exit(1)
			}
			fmt.Println(string(data))
		} else {
			fmt.Println("Successfully created and securely stored identity.")
			fmt.Printf("DID: %s\n", did)
		}
	},
}

func init() {
	createCmd.Flags().Bool("json", false, "Output created identity as JSON")
	rootCmd.AddCommand(createCmd)
}
