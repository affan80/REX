package cmd

import (
	"fmt"

	"github.com/affan80/rex/packages/cli/internal/client"
	"github.com/affan80/rex/packages/cli/internal/redact"
	"github.com/spf13/cobra"
)

// evidenceCmd lists a project's signed evidence records — the API's published
// read route (issue #269: the old status/findings/reports commands drove routes
// the API never served, so every one of them 404'd).
var evidenceCmd = &cobra.Command{
	Use:   "evidence <project-id>",
	Short: "List a project's signed evidence records",
	Long: "Lists the project's signed evidence records, oldest last.\n" +
		"Route: GET /v1/projects/{project_id}/evidence.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		token, err := tokenFromEnvOrFile()
		if err != nil {
			return err
		}
		apiURL, _ := cmd.Flags().GetString("api-url")
		if apiURL == "" {
			return fmt.Errorf("--api-url or $REX_API_URL is required")
		}

		projectID := args[0]
		apiClient := client.New(apiURL, token)
		body, err := apiClient.ListArtifactEvidence(projectID)
		if err != nil {
			return err
		}

		// Redact the output before printing (condition 6)
		fmt.Println(redact.Redact(string(body)))
		return nil
	},
}

func init() {
	rootCmd.AddCommand(evidenceCmd)
}
