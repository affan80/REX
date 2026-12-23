// Package redact provides a redacting logger and error formatter (ADR-0006 condition 6).
// Tokens and secret-looking values are replaced with [REDACTED] before any output.
package redact

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

var (
	// Patterns that look like secrets: Bearer tokens, API keys, passwords in URLs.
	bearerRe  = regexp.MustCompile(`(?i)bearer\s+[a-z0-9._\-]+`)
	apiKeyRe  = regexp.MustCompile(`(?i)(api[_\-]?key|token|secret|password)\s*[=:]\s*[^\s]+`)
	urlPassRe = regexp.MustCompile(`://[^:]+:[^@]+@`)
	pemKeyRe  = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)
)

// Redact replaces secret-looking substrings in a string with [REDACTED].
func Redact(s string) string {
	s = bearerRe.ReplaceAllString(s, "Bearer [REDACTED]")
	s = apiKeyRe.ReplaceAllString(s, "${1}=[REDACTED]")
	s = urlPassRe.ReplaceAllString(s, "://[REDACTED]@")
	s = pemKeyRe.ReplaceAllString(s, "[REDACTED]")
	return s
}

// Logger is a redacting logger: every line is scrubbed before writing.
type Logger struct {
	out io.Writer
}

// NewLogger creates a redacting logger that writes to w (default: os.Stderr).
func NewLogger(w io.Writer) *Logger {
	if w == nil {
		w = os.Stderr
	}
	return &Logger{out: w}
}

// Infof logs an info message with redaction.
func (l *Logger) Infof(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintln(l.out, Redact(msg))
}

// Errorf logs an error message with redaction. No stack traces in normal output (condition 6).
func (l *Logger) Errorf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintln(l.out, "error: "+Redact(msg))
}

// RedactError redacts an error message for display.
func RedactError(err error) string {
	if err == nil {
		return ""
	}
	return Redact(err.Error())
}

// SanitizeURL removes credentials from a URL string.
func SanitizeURL(url string) string {
	return Redact(url)
}

// init prevents Go from complaining about unused strings import
var _ = strings.TrimSpace
