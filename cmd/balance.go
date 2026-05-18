package cmd

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"syscall"
	"time"

	"github.com/serverista/agent-identity-management/pkg/crypto"
	"github.com/serverista/agent-identity-management/pkg/keystore"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var balanceCmd = &cobra.Command{
	Use:   "balance <name>",
	Short: "Check the EVM balance (native or ERC-20) of an identity's derived address",
	Long:  "Derives the Base address from the identity and queries the RPC endpoint for its native ETH balance or a specified ERC-20 token balance.",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		name := args[0]
		rpcURL, _ := cmd.Flags().GetString("rpc")
		tokenAddr, _ := cmd.Flags().GetString("token")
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

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		var rawBalance *big.Int
		var decimals uint8 = 18
		var symbol string = "ETH"

		if tokenAddr != "" {
			// Query decimals
			d, err := crypto.GetTokenDecimals(ctx, rpcURL, tokenAddr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Failed to query ERC-20 token decimals: %v. Defaulting to 18.\n", err)
			} else {
				decimals = d
			}

			// Query ERC-20 token balance
			bal, err := crypto.GetTokenBalance(ctx, rpcURL, tokenAddr, evmAddr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error querying ERC-20 balance: %v\n", err)
				os.Exit(1)
			}
			rawBalance = bal
			symbol = "Token" // Generic fallback for CLI output
		} else {
			// Query native ETH balance
			bal, err := crypto.GetNativeBalance(ctx, rpcURL, evmAddr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error querying native balance: %v\n", err)
				os.Exit(1)
			}
			rawBalance = bal
		}

		formattedBal := crypto.FormatAmount(rawBalance, decimals)

		if jsonOutput {
			out := map[string]interface{}{
				"name":            id.Name,
				"derived_address": evmAddr.Hex(),
				"balance_raw":     rawBalance.String(),
				"balance":         formattedBal,
				"decimals":        decimals,
				"symbol":          symbol,
				"token_contract":  tokenAddr,
				"rpc":             rpcURL,
			}
			data, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				fmt.Fprintln(os.Stderr, "Error marshaling JSON output:", err)
				os.Exit(1)
			}
			fmt.Println(string(data))
		} else {
			fmt.Printf("Balance for Identity '%s':\n", id.Name)
			fmt.Printf("  Derived Base Address: %s\n", evmAddr.Hex())
			if tokenAddr != "" {
				fmt.Printf("  ERC-20 Token Balance: %s (%s raw)\n", formattedBal, rawBalance.String())
				fmt.Printf("  Token Contract Address: %s\n", tokenAddr)
			} else {
				fmt.Printf("  Native ETH Balance:   %s ETH (%s wei)\n", formattedBal, rawBalance.String())
			}
			fmt.Printf("  RPC Endpoint:         %s\n", rpcURL)
		}
	},
}

func init() {
	balanceCmd.Flags().String("rpc", "https://mainnet.base.org", "Base EVM RPC URL")
	balanceCmd.Flags().String("token", "", "Optional ERC-20 token contract address to query balance of")
	balanceCmd.Flags().Bool("json", false, "Output balance details as JSON")

	rootCmd.AddCommand(balanceCmd)
}
