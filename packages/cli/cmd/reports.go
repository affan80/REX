package cmd

import (
	"fmt"
	"io"
	"net/http"

	"github.com/affan80/rex/packages/cli/internal/redact"
	"github.com/spf13/cobra"
)

// reportsCmd fetches a report for a project or artifact.
var reportsCmd = &cobra.Command{
	Use:   "reports <project-id>",
	Short: "Fetch reports for a project",
	Args:  cobra.ExactArgs(1),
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
		url := fmt.Sprintf("%s/v1/projects/%s/reports", apiURL, projectID)

		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()

		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}

		fmt.Println(redact.Redact(string(body)))
		return nil
	},
}

func init() {
	rootCmd.AddCommand(reportsCmd)
}
