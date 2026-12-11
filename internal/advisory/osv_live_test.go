//go:build live_osv

package advisory

import (
	"context"
	"testing"
	"time"

	"github.com/mpsoares/vigil/internal/model"
)

// TestOSVProvider_LiveSmoke is an opt-in live OSV smoke test.
// Run explicitly with: go test -tags=live_osv ./internal/advisory -run TestOSVProvider_LiveSmoke
func TestOSVProvider_LiveSmoke(t *testing.T) {
	prov := NewOSVProvider(15*time.Second, t.Logf)
	coords := []model.PackageCoordinate{
		{Ecosystem: model.EcosystemNPM, Name: "lodash", ResolvedVersion: "4.17.15"},
	}
	res, err := prov.QueryAdvisories(context.Background(), coords)
	if err != nil {
		t.Fatalf("live OSV smoke test failed: %v", err)
	}
	if res.Failed || len(res.Advisories) == 0 {
		t.Fatalf("expected live OSV advisories for lodash@4.17.15, got failed=%v count=%d", res.Failed, len(res.Advisories))
	}
}
