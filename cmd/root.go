package cmd

import (
	"os"

	"github.com/spf13/cobra"
)

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:   "agent-id",
	Short: "Agent Identity Management CLI",
	Long: `A CLI tool for managing agent identities. 
It supports creating Ed25519-based identities, generating W3C did:key identifiers, 
and securely storing private keys locally.`,
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

func init() {
	// Root command flags and configuration can be defined here
}
