package cmd

import (
	"fmt"

	"github.com/affan80/rex/packages/cli/internal/redact"
	"github.com/affan80/rex/packages/cli/internal/upload"
	"github.com/spf13/cobra"
)

// uploadCmd uploads an artifact with SHA-256 on the stream (condition 7).
var uploadCmd = &cobra.Command{
	Use:   "upload <file>",
	Short: "Upload an artifact to REX",
	Long:  "Uploads an artifact with SHA-256 computed on the stream. The artifact is never parsed.",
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

		filePath := args[0]
		uploadURL := apiURL + "/v1/artifacts"

		logger := redact.NewLogger(nil)
		logger.Infof("uploading %s", filePath)

		result, err := upload.Stream(uploadURL, token, filePath)
		if err != nil {
			logger.Errorf("upload failed: %v", err)
			return err
		}

		logger.Infof("uploaded %d bytes, sha256=%s", result.Size, result.SHA256)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(uploadCmd)
}
