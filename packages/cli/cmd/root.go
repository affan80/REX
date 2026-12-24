// Package cmd implements the REX CLI commands (ADR-0006, issue #89).
// Commands: upload, evidence. Every command drives a route the API actually
// publishes (issue #269): requests go through the generated client, which is
// regenerated from docs/api/openapi.json and checked for staleness in CI.
// Tokens never appear on the command line; they come from the environment or a 0600 file.
package cmd

import (
        "fmt"
        "os"

        "github.com/spf13/cobra"
)

// rootCmd is the base command. The CLI's major version equals the API major (condition 8).
var rootCmd = &cobra.Command{
        Use:     "rex",
        Short:   "REX: AI-assisted reverse-engineering and security-research platform",
        Long:    "rex uploads artifacts into a project and reads a project's signed evidence.",
        Version: "1.0.0", // CLI major (1) matches API major (1); checked by version_test.go
}

// Execute runs the root command.
func Execute() error {
        return rootCmd.Execute()
}

// tokenFromEnvOrFile reads the API token from REX_TOKEN or a 0600 file at REX_TOKEN_FILE.
// Tokens never appear on the command line (condition 6).
func tokenFromEnvOrFile() (string, error) {
        if token := os.Getenv("REX_TOKEN"); token != "" {
                return token, nil
        }
        if tokenFile := os.Getenv("REX_TOKEN_FILE"); tokenFile != "" {
                info, err := os.Stat(tokenFile)
                if err != nil {
                        return "", fmt.Errorf("cannot read token file: %w", err)
                }
                if info.Mode().Perm() != 0o600 {
                        return "", fmt.Errorf("token file %s must have mode 0600, got %o", tokenFile, info.Mode().Perm())
                }
                data, err := os.ReadFile(tokenFile)
                if err != nil {
                        return "", fmt.Errorf("cannot read token file: %w", err)
                }
                return string(data), nil
        }
        return "", fmt.Errorf("no API token: set REX_TOKEN or REX_TOKEN_FILE (mode 0600)")
}

func init() {
        rootCmd.PersistentFlags().String("api-url", os.Getenv("REX_API_URL"), "API base URL (default: $REX_API_URL)")
}
