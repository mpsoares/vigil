package fix

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/mpsoares/vigil/internal/model"
)

// VerificationScan keeps fresh inventory coordinates as well as advisory results:
// a missing finding is not proof of remediation if its project was not assessed.
// Report.Findings must contain unfiltered findings, independent of display policy.
type VerificationScan struct {
	Report      model.AssessmentReport
	Occurrences []model.PackageOccurrence
}

func verificationProject(root, project string) string {
	project = projectRelative(root, project)
	if runtime.GOOS == "windows" {
		project = strings.ToLower(project)
	}
	return filepath.Clean(project)
}

func sameVerificationPackage(eco model.Ecosystem, a, b string) bool {
	if eco == model.EcosystemNuGet {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func verifyRemediation(root string, original model.AssessmentReport, changes []Change, projects map[string]bool, scan VerificationScan) error {
	if scan.Report.AssessmentStatus != model.AssessmentComplete || len(scan.Report.OperationalErrors) > 0 {
		return fmt.Errorf("post-fix assessment is incomplete (%s)", scan.Report.AssessmentStatus)
	}
	assessed := map[string]bool{}
	for _, c := range scan.Report.Coverage.Items {
		if c.Status == model.CoverageAssessed {
			assessed[verificationProject(root, c.ProjectPath)] = true
		}
	}
	selectedProjects := map[string]bool{}
	for project := range projects {
		selectedProjects[verificationProject(root, project)] = true
	}
	remaining := append([]model.Finding(nil), scan.Report.Findings...)
	for _, suppressed := range scan.Report.SuppressedFindings {
		remaining = append(remaining, suppressed.Finding)
	}
	targets := 0
	for _, f := range original.Findings {
		edited := false
		for _, change := range changes {
			if change.Applied && change.Ecosystem == f.Package.Ecosystem && sameVerificationPackage(change.Ecosystem, change.Package, f.Package.Name) {
				edited = true
				break
			}
		}
		if !edited {
			continue
		}
		ids := map[string]bool{strings.ToUpper(f.Advisory.ID): true}
		for _, id := range f.Advisory.Aliases {
			ids[strings.ToUpper(id)] = true
		}
		for _, loc := range f.Locations {
			project := verificationProject(root, loc.ProjectPath)
			if !selectedProjects[project] {
				continue
			}
			targets++
			if !assessed[project] {
				return fmt.Errorf("post-fix scan did not assess target project %s", loc.ProjectPath)
			}
			for _, excluded := range scan.Report.Coverage.ExcludedPackages {
				if excluded.Ecosystem == f.Package.Ecosystem && sameVerificationPackage(excluded.Ecosystem, excluded.Name, f.Package.Name) && verificationProject(root, excluded.ProjectPath) == project {
					return fmt.Errorf("post-fix scan excluded target package %s", f.Package.Name)
				}
			}
			for _, id := range scan.Report.Coverage.ExcludedAdvisories {
				if ids[strings.ToUpper(id)] {
					return fmt.Errorf("post-fix scan excluded target advisory %s", id)
				}
			}
			for _, item := range scan.Report.Coverage.UnresolvedItems {
				if strings.EqualFold(item.Ecosystem, string(f.Package.Ecosystem)) && sameVerificationPackage(f.Package.Ecosystem, item.Name, f.Package.Name) && verificationProject(root, item.ProjectPath) == project {
					return fmt.Errorf("post-fix scan could not resolve target package %s", f.Package.Name)
				}
			}
			for _, occ := range scan.Occurrences {
				if occ.Ecosystem == f.Package.Ecosystem && sameVerificationPackage(occ.Ecosystem, occ.Name, f.Package.Name) && occ.ResolvedVersion == f.Package.ResolvedVersion && verificationProject(root, occ.ProjectPath) == project {
					return fmt.Errorf("post-fix inventory still contains %s@%s in %s", occ.Name, occ.ResolvedVersion, loc.ProjectPath)
				}
			}
			for _, now := range remaining {
				if now.Package.Ecosystem != f.Package.Ecosystem || !sameVerificationPackage(now.Package.Ecosystem, now.Package.Name, f.Package.Name) {
					continue
				}
				matches := ids[strings.ToUpper(now.Advisory.ID)]
				for _, id := range now.Advisory.Aliases {
					matches = matches || ids[strings.ToUpper(id)]
				}
				if !matches {
					continue
				}
				for _, where := range now.Locations {
					if verificationProject(root, where.ProjectPath) == project {
						return fmt.Errorf("target advisory %s still affects %s@%s in %s", now.Advisory.ID, now.Package.Name, now.Package.ResolvedVersion, loc.ProjectPath)
					}
				}
			}
		}
	}
	if targets == 0 {
		return fmt.Errorf("post-fix scan had no identifiable remediation targets")
	}
	return nil
}
