package restore

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDotnetRunner_MissingBinaryHandledGracefully(t *testing.T) {
	dir := t.TempDir()
	proj := filepath.Join(dir, "App.csproj")

	runner := &DotnetRunner{
		Binary:  "definitely-not-a-real-dotnet-binary-xyz",
		Timeout: 5 * time.Second,
	}
	_, err := runner.Restore(context.Background(), proj)
	if err == nil {
		t.Fatalf("expected error for missing dotnet binary, got nil")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("expected 'not found' message, got %q", err.Error())
	}
}

func TestSanitizeCredentials(t *testing.T) {
	in := "error NU1301: Unable to load https://user:secret_pat@pkgs.dev.azure.com/org/feed/index.json"
	got := sanitizeCredentials(in)
	if strings.Contains(got, "secret_pat") {
		t.Errorf("credentials leaked: %q", got)
	}
	if !strings.Contains(got, "https://pkgs.dev.azure.com/org/feed/index.json") {
		t.Errorf("expected sanitized URL preserved, got %q", got)
	}
}
