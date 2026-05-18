package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/serverista/agent-identity-management/pkg/identity"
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

		mgr := identity.NewManager("./keystore")
		id, err := mgr.LoadIdentity(name)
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

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		rawBalance, formattedBal, decimals, symbol, err := mgr.GetBalance(ctx, name, password, rpcURL, tokenAddr)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error checking balance:", err)
			os.Exit(1)
		}

		evmAddr, err := mgr.GetEVMAddress(name, password)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error deriving EVM address:", err)
			os.Exit(1)
		}

		if jsonOutput {
			out := map[string]interface{}{
				"name":            id.Name,
				"derived_address": evmAddr,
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
			fmt.Printf("  Derived Base Address: %s\n", evmAddr)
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
