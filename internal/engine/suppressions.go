package engine

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mpsoares/vigil/internal/config"
	"github.com/mpsoares/vigil/internal/model"
)

// ApplySuppressions evaluates structured vigil.yaml suppression rules against active findings
// at reference time now. Active rules (today <= expires) move matching findings into suppressed
// (excluding them from policy failures). Expired rules (today > expires) do NOT suppress findings
// and emit explicit ExpiredSuppressionWarning entries.
func ApplySuppressions(findings []model.Finding, rules []config.SuppressionRule, now time.Time) (active []model.Finding, suppressed []model.SuppressedFinding, expired []model.ExpiredSuppressionWarning) {
	if len(rules) == 0 {
		return findings, nil, nil
	}

	today := now.UTC().Format("2006-01-02")
	var activeRules []config.SuppressionRule
	for _, r := range rules {
		exp := strings.TrimSpace(r.Expires)
		if exp != "" && today > exp {
			msg := fmt.Sprintf("suppression for %s expired on %s and is no longer suppressing findings", strings.TrimSpace(r.ID), exp)
			if strings.TrimSpace(r.Package) != "" {
				msg = fmt.Sprintf("suppression for %s (package %s) expired on %s and is no longer suppressing findings", strings.TrimSpace(r.ID), strings.TrimSpace(r.Package), exp)
			}
			expired = append(expired, model.ExpiredSuppressionWarning{
				ID:      strings.TrimSpace(r.ID),
				Package: strings.TrimSpace(r.Package),
				Reason:  strings.TrimSpace(r.Reason),
				Author:  strings.TrimSpace(r.Author),
				Expires: exp,
				Message: msg,
			})
			continue
		}
		activeRules = append(activeRules, r)
	}

	sort.Slice(expired, func(i, j int) bool {
		if expired[i].Expires != expired[j].Expires {
			return expired[i].Expires < expired[j].Expires
		}
		if expired[i].ID != expired[j].ID {
			return expired[i].ID < expired[j].ID
		}
		return expired[i].Package < expired[j].Package
	})

	if len(activeRules) == 0 {
		return findings, nil, expired
	}

	active = make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		var matched *config.SuppressionRule
		for i := range activeRules {
			if suppressionMatchesFinding(activeRules[i], f) {
				matched = &activeRules[i]
				break
			}
		}
		if matched != nil {
			suppressed = append(suppressed, model.SuppressedFinding{
				Finding: f,
				RuleID:  strings.TrimSpace(matched.ID),
				Package: strings.TrimSpace(matched.Package),
				Reason:  strings.TrimSpace(matched.Reason),
				Author:  strings.TrimSpace(matched.Author),
				Expires: strings.TrimSpace(matched.Expires),
			})
			continue
		}
		active = append(active, f)
	}

	return active, suppressed, expired
}

func suppressionMatchesFinding(r config.SuppressionRule, f model.Finding) bool {
	targetID := strings.ToUpper(strings.TrimSpace(r.ID))
	if targetID == "" {
		return false
	}
	idMatched := strings.ToUpper(f.Advisory.ID) == targetID
	if !idMatched {
		for _, al := range f.Advisory.Aliases {
			if strings.ToUpper(strings.TrimSpace(al)) == targetID {
				idMatched = true
				break
			}
		}
	}
	if !idMatched {
		return false
	}

	pkgFilter := strings.TrimSpace(r.Package)
	if pkgFilter == "" {
		return true
	}
	if idx := strings.IndexByte(pkgFilter, ':'); idx > 0 {
		ecoPart := strings.ToLower(strings.TrimSpace(pkgFilter[:idx]))
		namePart := strings.TrimSpace(pkgFilter[idx+1:])
		return strings.EqualFold(string(f.Package.Ecosystem), ecoPart) && strings.EqualFold(f.Package.Name, namePart)
	}
	return strings.EqualFold(f.Package.Name, pkgFilter)
}
