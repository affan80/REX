package cmd

import (
	"fmt"
	"path/filepath"

	"github.com/affan80/rex/packages/cli/internal/client"
	"github.com/affan80/rex/packages/cli/internal/redact"
	"github.com/affan80/rex/packages/cli/internal/upload"
	"github.com/spf13/cobra"
)

// uploadCmd uploads an artifact with SHA-256 on the stream (condition 7) to the
// route the API actually publishes: POST /v1/projects/{project_id}/artifacts
// (issue #269 — the old PUT /v1/artifacts was dead-on-arrival).
var uploadCmd = &cobra.Command{
	Use:   "upload <file>",
	Short: "Upload an artifact to a project",
	Long: "Uploads an artifact with SHA-256 computed on the stream. The artifact is never parsed.\n" +
		"Route: POST /v1/projects/{project_id}/artifacts (headers: x-rex-artifact-id, x-rex-filename).",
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
		projectID, _ := cmd.Flags().GetString("project")
		if projectID == "" {
			return fmt.Errorf("--project is required (the upload route is project-scoped)")
		}

		filePath := args[0]
		artifactID, _ := cmd.Flags().GetString("artifact-id")
		if artifactID == "" {
			artifactID = filepath.Base(filePath)
		}
		filename := filepath.Base(filePath)

		apiClient := client.New(apiURL, token)
		logger := redact.NewLogger(nil)
		logger.Infof("uploading %s as artifact %q into project %s", filePath, artifactID, projectID)

		result, err := upload.Stream(apiClient, projectID, artifactID, filename, filePath)
		if err != nil {
			logger.Errorf("upload failed: %v", err)
			return err
		}
		if result.ServerSHA256 != result.SHA256 {
			return fmt.Errorf(
				"integrity: the API's sha256 (%s) differs from the streamed hash (%s)",
				result.ServerSHA256, result.SHA256,
			)
		}

		logger.Infof("uploaded %d bytes, sha256=%s", result.Size, result.SHA256)
		return nil
	},
}

func init() {
	uploadCmd.Flags().String("project", "", "project id the artifact belongs to (required)")
	uploadCmd.Flags().String("artifact-id", "", "artifact id (default: the file's base name)")
	rootCmd.AddCommand(uploadCmd)
}
