package cmd

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/serverista/agent-identity-management/pkg/crypto"
	"github.com/serverista/agent-identity-management/pkg/keystore"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var sendCmd = &cobra.Command{
	Use:   "send <name>",
	Short: "Send a transaction (native ETH or ERC-20 token) on Base network",
	Long:  "Derives the Base (EVM secp256k1) address from the Ed25519 identity and sends a transaction through an RPC provider.",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		name := args[0]
		toAddr, _ := cmd.Flags().GetString("to")
		amountStr, _ := cmd.Flags().GetString("amount")
		rpcURL, _ := cmd.Flags().GetString("rpc")
		tokenAddr, _ := cmd.Flags().GetString("token")
		jsonOutput, _ := cmd.Flags().GetBool("json")

		if toAddr == "" {
			fmt.Fprintln(os.Stderr, "Error: --to flag is required")
			cmd.Usage()
			os.Exit(1)
		}
		if amountStr == "" {
			fmt.Fprintln(os.Stderr, "Error: --amount flag is required")
			cmd.Usage()
			os.Exit(1)
		}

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

		edPriv := ed25519.PrivateKey(privBytes)
		evmPriv, err := crypto.DeriveEVMKey(edPriv)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error deriving EVM key:", err)
			os.Exit(1)
		}

		evmAddr := crypto.GetEVMAddress(evmPriv)

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		var decimals uint8 = 18
		if tokenAddr != "" {
			if !jsonOutput {
				fmt.Fprintf(os.Stderr, "Fetching decimals for token %s...\n", tokenAddr)
			}
			d, err := crypto.GetTokenDecimals(ctx, rpcURL, tokenAddr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Failed to fetch token decimals: %v. Defaulting to 18.\n", err)
			} else {
				decimals = d
			}
		}

		val, err := crypto.ParseAmount(amountStr, decimals)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing amount: %v\n", err)
			os.Exit(1)
		}

		if !jsonOutput {
			fmt.Fprintf(os.Stderr, "Derived Base Address: %s\n", evmAddr.Hex())
			if tokenAddr != "" {
				fmt.Fprintf(os.Stderr, "Sending %s tokens (scaled raw value: %s) to %s on %s...\n", amountStr, val.String(), toAddr, rpcURL)
			} else {
				fmt.Fprintf(os.Stderr, "Sending %s ETH (scaled raw value: %s) to %s on %s...\n", amountStr, val.String(), toAddr, rpcURL)
			}
		}

		txHash, err := crypto.SendEVMTransaction(ctx, rpcURL, evmPriv, toAddr, val, tokenAddr)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error sending transaction:", err)
			os.Exit(1)
		}

		if jsonOutput {
			out := map[string]interface{}{
				"status":              "success",
				"derived_address":     evmAddr.Hex(),
				"transaction_hash":    txHash,
				"to":                  toAddr,
				"amount":              amountStr,
				"amount_scaled":       val.String(),
				"token_contract":      tokenAddr,
				"decimals":            decimals,
				"rpc":                 rpcURL,
			}
			data, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				fmt.Fprintln(os.Stderr, "Error marshaling JSON output:", err)
				os.Exit(1)
			}
			fmt.Println(string(data))
		} else {
			fmt.Println("Transaction sent successfully!")
			fmt.Printf("Transaction Hash: %s\n", txHash)
			fmt.Printf("Explorer Link: https://basescan.org/tx/%s\n", txHash)
		}
	},
}

func init() {
	sendCmd.Flags().String("to", "", "EVM address of the recipient (required)")
	sendCmd.Flags().String("amount", "", "Amount to send (required, e.g. 0.01)")
	sendCmd.Flags().String("rpc", "https://mainnet.base.org", "Base EVM RPC URL")
	sendCmd.Flags().String("token", "", "Optional ERC-20 token contract address (if omitted, sends native ETH)")
	sendCmd.Flags().Bool("json", false, "Output response in JSON format")

	rootCmd.AddCommand(sendCmd)
}
