package org

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mpsoares/vigil/internal/glob"
	"github.com/mpsoares/vigil/internal/model"
	"github.com/mpsoares/vigil/internal/render"
)

const (
	DefaultGitHubAPIBase = "https://api.github.com"
	DefaultADOAPIBase    = "https://dev.azure.com"
)

// RepoTarget describes one repository to assess in org-wide mode.
type RepoTarget struct {
	Name      string `json:"name"`
	LocalPath string `json:"localPath,omitempty"`
	CloneURL  string `json:"cloneUrl,omitempty"`
	WebURL    string `json:"webUrl,omitempty"`
}

// RepoResult summarizes one scanned repository inside an OrgReport.
type RepoResult struct {
	Name              string                 `json:"name"`
	WebURL            string                 `json:"webUrl,omitempty"`
	Slug              string                 `json:"slug"`
	HTMLReport        string                 `json:"htmlReport,omitempty"`
	JSONReport        string                 `json:"jsonReport,omitempty"`
	AssessmentStatus  model.AssessmentStatus `json:"assessmentStatus"`
	PolicyStatus      model.PolicyStatus     `json:"policyStatus"`
	CoveragePercent   float64                `json:"coveragePercent"`
	Critical          int                    `json:"critical"`
	High              int                    `json:"high"`
	Medium            int                    `json:"medium"`
	Low               int                    `json:"low"`
	Unknown           int                    `json:"unknown"`
	TotalFindings     int                    `json:"totalFindings"`
	KEVCount          int                    `json:"kevCount"`
	MaliciousCount    int                    `json:"maliciousCount"`
	LicenseViolations int                    `json:"licenseViolations"`
	SupplyChainCount  int                    `json:"supplyChainSignals"`
	Error             string                 `json:"error,omitempty"`
}

// TrendPoint captures an org-wide historical snapshot for trend charts and deltas.
type TrendPoint struct {
	Timestamp         string  `json:"timestamp"`
	TotalRepos        int     `json:"totalRepos"`
	FailingRepos      int     `json:"failingRepos"`
	Critical          int     `json:"critical"`
	High              int     `json:"high"`
	Medium            int     `json:"medium"`
	Low               int     `json:"low"`
	TotalFindings     int     `json:"totalFindings"`
	KEVCount          int     `json:"kevCount"`
	MaliciousCount    int     `json:"maliciousCount"`
	LicenseViolations int     `json:"licenseViolations"`
	AvgCoverage       float64 `json:"avgCoverage"`
}

// TrendDelta compares the current org scan against the immediately preceding historical snapshot.
type TrendDelta struct {
	PreviousTimestamp string `json:"previousTimestamp"`
	DeltaCritical     int    `json:"deltaCritical"`
	DeltaHigh         int    `json:"deltaHigh"`
	DeltaTotal        int    `json:"deltaTotal"`
	DeltaKEV          int    `json:"deltaKev"`
	DeltaFailingRepos int    `json:"deltaFailingRepos"`
}

// OrgReport is the root aggregated summary written to org-summary.json and rendered to index.html.
type OrgReport struct {
	Scope             string       `json:"scope"`
	ScanTimestamp     string       `json:"scanTimestamp"`
	TotalRepos        int          `json:"totalRepos"`
	ScannedRepos      int          `json:"scannedRepos"`
	FailedRepos       int          `json:"failedRepos"`
	PassingRepos      int          `json:"passingRepos"`
	FailingRepos      int          `json:"failingRepos"`
	TotalCritical     int          `json:"totalCritical"`
	TotalHigh         int          `json:"totalHigh"`
	TotalMedium       int          `json:"totalMedium"`
	TotalLow          int          `json:"totalLow"`
	TotalFindings     int          `json:"totalFindings"`
	TotalKEV          int          `json:"totalKev"`
	TotalMalicious    int          `json:"totalMalicious"`
	LicenseViolations int          `json:"licenseViolations"`
	AvgCoverage       float64      `json:"avgCoverage"`
	Repos             []RepoResult `json:"repos"`
	Delta             *TrendDelta  `json:"delta,omitempty"`
	History           []TrendPoint `json:"history,omitempty"`
}

// RepoScanner runs a single-repository assessment against localDir.
type RepoScanner func(ctx context.Context, localDir string) (model.AssessmentReport, error)

// Cloner shallow-clones a remote repository URL into destDir.
type Cloner func(ctx context.Context, cloneURL, destDir string) error

// Options configures an org-wide assessment run.
type Options struct {
	ReposDir        string
	RepoPaths       []string
	GitHubOrg       string
	GitHubToken     string
	GitHubAPIBase   string
	ADOOrg          string
	ADOProject      string
	ADOToken        string
	ADOAPIBase      string
	IncludeArchived bool
	RepoFilter      string
	OutputDir       string
	HistoryDir      string
	Concurrency     int
	HTTPClient      *http.Client
	Scanner         RepoScanner
	Cloner          Cloner
	Clock           func() time.Time
}

var nonSlugRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// Run discovers repositories, scans them with bounded concurrency, writes per-repo reports,
// updates historical trend snapshots, and generates org-summary.json + index.html.
func Run(ctx context.Context, opts Options) (OrgReport, error) {
	nowFn := opts.Clock
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	ts := model.NewUTCString(now)

	targets, scopeLabel, err := DiscoverTargets(ctx, opts)
	if err != nil {
		return OrgReport{}, err
	}
	if len(targets) == 0 {
		return OrgReport{}, fmt.Errorf("no repositories discovered for org scan (%s)", scopeLabel)
	}
	if opts.Scanner == nil {
		return OrgReport{}, fmt.Errorf("repo scanner callback is required")
	}

	outDir := strings.TrimSpace(opts.OutputDir)
	if outDir == "" {
		outDir = "vigil-org-report"
	}
	reposOutDir := filepath.Join(outDir, "repos")
	if err := os.MkdirAll(reposOutDir, 0o755); err != nil {
		return OrgReport{}, fmt.Errorf("create output dir %q: %w", reposOutDir, err)
	}

	conc := opts.Concurrency
	if conc <= 0 {
		conc = 4
	}

	cloner := opts.Cloner
	if cloner == nil {
		cloner = defaultGitCloner(opts)
	}

	results := make([]RepoResult, len(targets))
	usedSlugs := make(map[string]int)
	slugs := make([]string, len(targets))
	for i, t := range targets {
		sl := safeRepoSlug(t.Name)
		if n := usedSlugs[sl]; n > 0 {
			sl = fmt.Sprintf("%s-%d", sl, n+1)
		}
		usedSlugs[sl]++
		slugs[i] = sl
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, conc)

	for i, tgt := range targets {
		i, tgt := i, tgt
		slug := slugs[i]
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			rr := RepoResult{
				Name:   tgt.Name,
				WebURL: tgt.WebURL,
				Slug:   slug,
			}

			scanDir := tgt.LocalPath
			if scanDir == "" && tgt.CloneURL != "" {
				tmpDir, mkErr := os.MkdirTemp("", "vigil-org-clone-*")
				if mkErr != nil {
					rr.AssessmentStatus = model.AssessmentFailed
					rr.PolicyStatus = model.PolicyNotEvaluated
					rr.Error = mkErr.Error()
					results[i] = rr
					return
				}
				defer os.RemoveAll(tmpDir)
				if cErr := cloner(ctx, tgt.CloneURL, tmpDir); cErr != nil {
					rr.AssessmentStatus = model.AssessmentFailed
					rr.PolicyStatus = model.PolicyNotEvaluated
					rr.Error = fmt.Sprintf("clone failed: %v", cErr)
					results[i] = rr
					return
				}
				scanDir = tmpDir
			}

			rep, sErr := opts.Scanner(ctx, scanDir)
			if sErr != nil {
				rr.AssessmentStatus = model.AssessmentFailed
				rr.PolicyStatus = model.PolicyNotEvaluated
				rr.Error = sErr.Error()
				results[i] = rr
				return
			}

			// Write per-repo JSON & HTML reports atomically
			if jBytes, jErr := render.FormatJSON(rep); jErr == nil {
				jRel := "repos/" + slug + ".json"
				if render.WriteFileAtomic(filepath.Join(outDir, filepath.FromSlash(jRel)), jBytes) == nil {
					rr.JSONReport = jRel
				}
			}
			hBytes := render.FormatHTML(rep)
			hRel := "repos/" + slug + ".html"
			if render.WriteFileAtomic(filepath.Join(outDir, filepath.FromSlash(hRel)), hBytes) == nil {
				rr.HTMLReport = hRel
			}

			rr.AssessmentStatus = rep.AssessmentStatus
			rr.PolicyStatus = rep.PolicyStatus
			rr.CoveragePercent = rep.Coverage.CoveragePercent
			rr.Critical = rep.Metrics.BySeverity.Critical
			rr.High = rep.Metrics.BySeverity.High
			rr.Medium = rep.Metrics.BySeverity.Medium
			rr.Low = rep.Metrics.BySeverity.Low
			rr.Unknown = rep.Metrics.BySeverity.Unknown
			rr.TotalFindings = len(rep.Findings)
			rr.KEVCount = rep.Metrics.KnownExploitedFindings
			rr.MaliciousCount = rep.Metrics.MaliciousFindings
			rr.SupplyChainCount = len(rep.SupplyChainSignals)
			if rep.Licenses != nil {
				rr.LicenseViolations = len(rep.Licenses.PolicyViolations)
			}
			results[i] = rr
		}()
	}
	wg.Wait()

	// Sort repositories by risk urgency: Malicious -> KEV -> Critical -> High -> Policy Fail -> Name
	sort.Slice(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if a.MaliciousCount != b.MaliciousCount {
			return a.MaliciousCount > b.MaliciousCount
		}
		if a.KEVCount != b.KEVCount {
			return a.KEVCount > b.KEVCount
		}
		if a.Critical != b.Critical {
			return a.Critical > b.Critical
		}
		if a.High != b.High {
			return a.High > b.High
		}
		af := a.PolicyStatus == model.PolicyFail
		bf := b.PolicyStatus == model.PolicyFail
		if af != bf {
			return af
		}
		return a.Name < b.Name
	})

	orgRep := OrgReport{
		Scope:         scopeLabel,
		ScanTimestamp: ts,
		TotalRepos:    len(results),
		Repos:         results,
	}

	var covSum float64
	for _, r := range results {
		if r.AssessmentStatus == model.AssessmentFailed {
			orgRep.FailedRepos++
		} else {
			orgRep.ScannedRepos++
			covSum += r.CoveragePercent
		}
		if r.PolicyStatus == model.PolicyFail {
			orgRep.FailingRepos++
		} else if r.PolicyStatus == model.PolicyPass {
			orgRep.PassingRepos++
		}
		orgRep.TotalCritical += r.Critical
		orgRep.TotalHigh += r.High
		orgRep.TotalMedium += r.Medium
		orgRep.TotalLow += r.Low
		orgRep.TotalFindings += r.TotalFindings
		orgRep.TotalKEV += r.KEVCount
		orgRep.TotalMalicious += r.MaliciousCount
		orgRep.LicenseViolations += r.LicenseViolations
	}
	if orgRep.ScannedRepos > 0 {
		orgRep.AvgCoverage = float64(int(covSum*10/float64(orgRep.ScannedRepos)+0.5)) / 10.0
	}

	// Historical trend tracking
	currentPoint := TrendPoint{
		Timestamp:         ts,
		TotalRepos:        orgRep.TotalRepos,
		FailingRepos:      orgRep.FailingRepos,
		Critical:          orgRep.TotalCritical,
		High:              orgRep.TotalHigh,
		Medium:            orgRep.TotalMedium,
		Low:               orgRep.TotalLow,
		TotalFindings:     orgRep.TotalFindings,
		KEVCount:          orgRep.TotalKEV,
		MaliciousCount:    orgRep.TotalMalicious,
		LicenseViolations: orgRep.LicenseViolations,
		AvgCoverage:       orgRep.AvgCoverage,
	}

	if histDir := strings.TrimSpace(opts.HistoryDir); histDir != "" {
		history := loadHistory(histDir)
		if len(history) > 0 {
			prev := history[len(history)-1]
			orgRep.Delta = &TrendDelta{
				PreviousTimestamp: prev.Timestamp,
				DeltaCritical:     currentPoint.Critical - prev.Critical,
				DeltaHigh:         currentPoint.High - prev.High,
				DeltaTotal:        currentPoint.TotalFindings - prev.TotalFindings,
				DeltaKEV:          currentPoint.KEVCount - prev.KEVCount,
				DeltaFailingRepos: currentPoint.FailingRepos - prev.FailingRepos,
			}
		}
		history = append(history, currentPoint)
		orgRep.History = history
		_ = saveHistoryPoint(histDir, now, currentPoint)
	}

	// Write org-summary.json & index.html atomically
	sumBytes, err := json.MarshalIndent(orgRep, "", "  ")
	if err != nil {
		return orgRep, err
	}
	sumBytes = append(sumBytes, '\n')
	if err := render.WriteFileAtomic(filepath.Join(outDir, "org-summary.json"), sumBytes); err != nil {
		return orgRep, fmt.Errorf("write org-summary.json: %w", err)
	}
	htmlBytes := RenderOrgDashboardHTML(orgRep)
	if err := render.WriteFileAtomic(filepath.Join(outDir, "index.html"), htmlBytes); err != nil {
		return orgRep, fmt.Errorf("write index.html: %w", err)
	}

	return orgRep, nil
}

// DiscoverTargets resolves repositories from local directories, explicit paths, GitHub org, or ADO org.
func DiscoverTargets(ctx context.Context, opts Options) ([]RepoTarget, string, error) {
	var targets []RepoTarget
	var labels []string

	for _, rp := range opts.RepoPaths {
		abs, err := filepath.Abs(rp)
		if err != nil {
			return nil, "", err
		}
		targets = append(targets, RepoTarget{
			Name:      filepath.Base(abs),
			LocalPath: abs,
		})
	}
	if len(opts.RepoPaths) > 0 {
		labels = append(labels, fmt.Sprintf("%d local repo(s)", len(opts.RepoPaths)))
	}

	if dir := strings.TrimSpace(opts.ReposDir); dir != "" {
		absDir, err := filepath.Abs(dir)
		if err != nil {
			return nil, "", err
		}
		entries, err := os.ReadDir(absDir)
		if err != nil {
			return nil, "", fmt.Errorf("read repos dir %q: %w", dir, err)
		}
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if opts.RepoFilter != "" && !glob.MatchPackage(opts.RepoFilter, e.Name(), true) {
				continue
			}
			targets = append(targets, RepoTarget{
				Name:      e.Name(),
				LocalPath: filepath.Join(absDir, e.Name()),
			})
		}
		labels = append(labels, "dir:"+absDir)
	}

	if ghOrg := strings.TrimSpace(opts.GitHubOrg); ghOrg != "" {
		ghTargets, err := listGitHubOrgRepos(ctx, opts)
		if err != nil {
			return nil, "", err
		}
		targets = append(targets, ghTargets...)
		labels = append(labels, "github:"+ghOrg)
	}

	if adoOrg := strings.TrimSpace(opts.ADOOrg); adoOrg != "" {
		adoTargets, err := listADORepos(ctx, opts)
		if err != nil {
			return nil, "", err
		}
		targets = append(targets, adoTargets...)
		labels = append(labels, "ado:"+adoOrg)
	}

	sort.Slice(targets, func(i, j int) bool {
		return targets[i].Name < targets[j].Name
	})
	return targets, strings.Join(labels, " + "), nil
}

func listGitHubOrgRepos(ctx context.Context, opts Options) ([]RepoTarget, error) {
	base := strings.TrimRight(strings.TrimSpace(opts.GitHubAPIBase), "/")
	if base == "" {
		base = DefaultGitHubAPIBase
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	nextURL := fmt.Sprintf("%s/orgs/%s/repos?per_page=100&type=all", base, url.PathEscape(opts.GitHubOrg))
	type ghRepo struct {
		Name     string `json:"name"`
		CloneURL string `json:"clone_url"`
		HTMLURL  string `json:"html_url"`
		Archived bool   `json:"archived"`
	}

	var out []RepoTarget
	for nextURL != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, nextURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "github.com/mpsoares/vigil/2.0")
		if tok := strings.TrimSpace(opts.GitHubToken); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("list GitHub org repos: %w", err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("GitHub API returned HTTP %d for org %q", resp.StatusCode, opts.GitHubOrg)
		}
		var page []ghRepo
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("decode GitHub org repos: %w", err)
		}
		for _, r := range page {
			if r.Archived && !opts.IncludeArchived {
				continue
			}
			if opts.RepoFilter != "" && !glob.MatchPackage(opts.RepoFilter, r.Name, true) {
				continue
			}
			out = append(out, RepoTarget{
				Name:     r.Name,
				CloneURL: r.CloneURL,
				WebURL:   r.HTMLURL,
			})
		}
		nextURL = parseLinkNextHeader(resp.Header.Get("Link"))
	}
	return out, nil
}

func listADORepos(ctx context.Context, opts Options) ([]RepoTarget, error) {
	base := strings.TrimRight(strings.TrimSpace(opts.ADOAPIBase), "/")
	if base == "" {
		base = DefaultADOAPIBase
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	endpoint := fmt.Sprintf("%s/%s/_apis/git/repositories?api-version=7.1", base, url.PathEscape(opts.ADOOrg))
	if proj := strings.TrimSpace(opts.ADOProject); proj != "" {
		endpoint = fmt.Sprintf("%s/%s/%s/_apis/git/repositories?api-version=7.1", base, url.PathEscape(opts.ADOOrg), url.PathEscape(proj))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if tok := strings.TrimSpace(opts.ADOToken); tok != "" {
		basic := base64.StdEncoding.EncodeToString([]byte(":" + tok))
		req.Header.Set("Authorization", "Basic "+basic)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list ADO repos: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("Azure DevOps API returned HTTP %d for org %q", resp.StatusCode, opts.ADOOrg)
	}

	var parsed struct {
		Value []struct {
			Name       string `json:"name"`
			RemoteURL  string `json:"remoteUrl"`
			WebURL     string `json:"webUrl"`
			IsDisabled bool   `json:"isDisabled"`
			Project    struct {
				Name string `json:"name"`
			} `json:"project"`
		} `json:"value"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode ADO repos: %w", err)
	}

	var out []RepoTarget
	for _, r := range parsed.Value {
		if r.IsDisabled {
			continue
		}
		name := r.Name
		if r.Project.Name != "" {
			name = r.Project.Name + "/" + r.Name
		}
		if opts.RepoFilter != "" && !glob.MatchPackage(opts.RepoFilter, name, true) && !glob.MatchPackage(opts.RepoFilter, r.Name, true) {
			continue
		}
		out = append(out, RepoTarget{
			Name:     name,
			CloneURL: r.RemoteURL,
			WebURL:   r.WebURL,
		})
	}
	return out, nil
}

func defaultGitCloner(opts Options) Cloner {
	return func(ctx context.Context, cloneURL, destDir string) error {
		args := []string{"clone", "--depth", "1", "--single-branch"}
		if tok := strings.TrimSpace(opts.GitHubToken); tok != "" && strings.Contains(strings.ToLower(cloneURL), "github.com") {
			hdr := "AUTHORIZATION: bearer " + tok
			args = append([]string{"-c", "http.extraHeader=" + hdr}, args...)
		} else if tok := strings.TrimSpace(opts.ADOToken); tok != "" && strings.Contains(strings.ToLower(cloneURL), "dev.azure.com") {
			basic := base64.StdEncoding.EncodeToString([]byte(":" + tok))
			args = append([]string{"-c", "http.extraHeader=AUTHORIZATION: Basic " + basic}, args...)
		}
		args = append(args, cloneURL, destDir)
		cmd := exec.CommandContext(ctx, "git", args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}

func loadHistory(dir string) []TrendPoint {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var points []TrendPoint
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var pt TrendPoint
		if json.Unmarshal(raw, &pt) == nil && pt.Timestamp != "" {
			points = append(points, pt)
		}
	}
	sort.Slice(points, func(i, j int) bool {
		return points[i].Timestamp < points[j].Timestamp
	})
	return points
}

func saveHistoryPoint(dir string, now time.Time, pt TrendPoint) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(pt, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	name := now.UTC().Format("2006-01-02T15-04-05Z") + ".json"
	return render.WriteFileAtomic(filepath.Join(dir, name), data)
}

func safeRepoSlug(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = strings.ReplaceAll(s, "/", "-")
	s = nonSlugRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-.")
	if s == "" {
		return "repo"
	}
	return s
}

func parseLinkNextHeader(linkHeader string) string {
	for _, part := range strings.Split(linkHeader, ",") {
		segs := strings.Split(strings.TrimSpace(part), ";")
		if len(segs) < 2 {
			continue
		}
		for _, s := range segs[1:] {
			if strings.Contains(strings.ToLower(s), `rel="next"`) {
				u := strings.TrimSpace(segs[0])
				if strings.HasPrefix(u, "<") && strings.HasSuffix(u, ">") {
					return u[1 : len(u)-1]
				}
			}
		}
	}
	return ""
}
