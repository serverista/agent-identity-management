package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/serverista/agent-identity-management/pkg/identity"
	"github.com/spf13/cobra"
)

var listCmd = &cobra.Command{
	Use:   "list",
	Short: "List all created agent identities",
	Run: func(cmd *cobra.Command, args []string) {
		jsonOutput, _ := cmd.Flags().GetBool("json")

		mgr := identity.NewManager("./keystore")
		identities, err := mgr.ListIdentities()
		if err != nil {
			fmt.Println("Error listing identities:", err)
			return
		}

		if len(identities) == 0 {
			if jsonOutput {
				fmt.Println("[]")
			} else {
				fmt.Println("No identities found.")
			}
			return
		}

		if jsonOutput {
			// To match the tabular output format, we can create a simple struct
			// or just marshal the full identities. We'll marshal the full ones.
			data, err := json.MarshalIndent(identities, "", "  ")
			if err != nil {
				fmt.Println("Error marshaling to JSON:", err)
				return
			}
			fmt.Println(string(data))
			return
		}

		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tDID\tPUBLIC KEY (hex)")
		fmt.Fprintln(w, "----\t---\t----------------")
		for _, id := range identities {
			fmt.Fprintf(w, "%s\t%s\t%x\n", id.Name, id.DID, id.PublicKey)
		}
		w.Flush()
	},
}

func init() {
	listCmd.Flags().Bool("json", false, "Output list as JSON")
	rootCmd.AddCommand(listCmd)
}
