package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const SchemaHeader = "# yaml-language-server: $schema=https://raw.githubusercontent.com/mpsoares/vigil/main/schemas/config.v1.schema.json\n"

// AppendSuppression appends a structured, time-bounded suppression rule to path using yaml.Node
// so existing user comments, formatting, and unrelated keys are preserved intact.
// If path does not yet exist, a clean .vigil.yaml with schema header is created atomically.
func AppendSuppression(path string, rule SuppressionRule) error {
	rule.ID = strings.TrimSpace(rule.ID)
	rule.Package = strings.TrimSpace(rule.Package)
	rule.Reason = strings.TrimSpace(rule.Reason)
	rule.Author = strings.TrimSpace(rule.Author)
	rule.Expires = strings.TrimSpace(rule.Expires)

	if rule.ID == "" {
		return fmt.Errorf("suppression id is required")
	}
	if rule.Reason == "" {
		return fmt.Errorf("suppression reason is required")
	}
	if _, err := time.Parse("2006-01-02", rule.Expires); err != nil {
		return fmt.Errorf("suppression expires %q must use YYYY-MM-DD format", rule.Expires)
	}

	doc, err := loadOrInitDocumentNode(path)
	if err != nil {
		return err
	}
	root := ensureRootMapping(doc)
	seq := ensureMappingChild(root, "suppressions", yaml.SequenceNode)

	entry := &yaml.Node{Kind: yaml.MappingNode}
	addScalarPair(entry, "id", rule.ID, "!!str")
	if rule.Package != "" {
		addScalarPair(entry, "package", rule.Package, "!!str")
	}
	addScalarPair(entry, "reason", rule.Reason, "!!str")
	if rule.Author != "" {
		addScalarPair(entry, "author", rule.Author, "!!str")
	}
	addScalarPair(entry, "expires", rule.Expires, "!!str")
	seq.Content = append(seq.Content, entry)

	return writeYAMLNodeAtomic(path, doc)
}

// SaveConfigPreservingComments updates non-empty/explicit fields from cfg into path using yaml.Node,
// preserving existing user comments, suppressions, and custom formatting.
func SaveConfigPreservingComments(path string, cfg File) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	doc, err := loadOrInitDocumentNode(path)
	if err != nil {
		return err
	}
	root := ensureRootMapping(doc)

	if cfg.Ecosystem != "" {
		setMappingScalar(root, "ecosystem", cfg.Ecosystem, "!!str")
	}
	if len(cfg.Sources) > 0 {
		setMappingStringSlice(root, "sources", cfg.Sources)
	}
	if len(cfg.Enrich) > 0 {
		setMappingStringSlice(root, "enrich", cfg.Enrich)
	}
	if len(cfg.ExcludePaths) > 0 {
		setMappingStringSlice(root, "exclude_paths", cfg.ExcludePaths)
	}
	if len(cfg.ExcludePackages) > 0 {
		setMappingStringSlice(root, "exclude_packages", cfg.ExcludePackages)
	}
	if len(cfg.ExcludeAdvisories) > 0 {
		setMappingStringSlice(root, "exclude_advisories", cfg.ExcludeAdvisories)
	}
	if cfg.AllowRestore != nil {
		setMappingScalar(root, "allow_restore", strconv.FormatBool(*cfg.AllowRestore), "!!bool")
	}
	if cfg.Timeout != nil && *cfg.Timeout > 0 {
		setMappingScalar(root, "timeout", strconv.Itoa(*cfg.Timeout), "!!int")
	}
	if cfg.Baseline != "" {
		setMappingScalar(root, "baseline", cfg.Baseline, "!!str")
	}

	// Filters block (only materialize if at least one field is set)
	f := cfg.Filters
	if f.MinSeverity != "" || f.ProdOnly != nil || f.ExcludeTestProjects != nil || f.QuickWinsOnly != nil ||
		f.DirectOnly != nil || f.ExcludeOptional != nil || f.FixableOnly != nil || f.UnfixableOnly != nil ||
		f.KEVOnly != nil || f.MinEPSS != nil || f.GroupBy != "" || f.Sort != "" {
		fNode := ensureMappingChild(root, "filters", yaml.MappingNode)
		if f.MinSeverity != "" {
			setMappingScalar(fNode, "min_severity", f.MinSeverity, "!!str")
		}
		if f.ProdOnly != nil {
			setMappingScalar(fNode, "prod_only", strconv.FormatBool(*f.ProdOnly), "!!bool")
		}
		if f.ExcludeTestProjects != nil {
			setMappingScalar(fNode, "exclude_test_projects", strconv.FormatBool(*f.ExcludeTestProjects), "!!bool")
		}
		if f.QuickWinsOnly != nil {
			setMappingScalar(fNode, "quick_wins_only", strconv.FormatBool(*f.QuickWinsOnly), "!!bool")
		}
		if f.DirectOnly != nil {
			setMappingScalar(fNode, "direct_only", strconv.FormatBool(*f.DirectOnly), "!!bool")
		}
		if f.ExcludeOptional != nil {
			setMappingScalar(fNode, "exclude_optional", strconv.FormatBool(*f.ExcludeOptional), "!!bool")
		}
		if f.FixableOnly != nil {
			setMappingScalar(fNode, "fixable_only", strconv.FormatBool(*f.FixableOnly), "!!bool")
		}
		if f.UnfixableOnly != nil {
			setMappingScalar(fNode, "unfixable_only", strconv.FormatBool(*f.UnfixableOnly), "!!bool")
		}
		if f.KEVOnly != nil {
			setMappingScalar(fNode, "kev_only", strconv.FormatBool(*f.KEVOnly), "!!bool")
		}
		if f.MinEPSS != nil && *f.MinEPSS > 0 {
			setMappingScalar(fNode, "min_epss", strconv.FormatFloat(*f.MinEPSS, 'f', -1, 64), "!!float")
		}
		if f.GroupBy != "" {
			setMappingScalar(fNode, "group_by", f.GroupBy, "!!str")
		}
		if f.Sort != "" {
			setMappingScalar(fNode, "sort", f.Sort, "!!str")
		}
	}

	// Policy block
	p := cfg.Policy
	if p.FailOn != "" || p.FailOnUnknown != nil || p.FailOnFixableOnly != nil || p.FailOnKEV != nil ||
		p.FailOnEPSS != nil || p.IgnoreDevInPolicy != nil || p.FailOnUnassessed != nil ||
		p.MinCoverage != nil || p.FilterAffectsPolicy != nil || p.FailOnNewOnly != nil {
		pNode := ensureMappingChild(root, "policy", yaml.MappingNode)
		if p.FailOn != "" {
			setMappingScalar(pNode, "fail_on", p.FailOn, "!!str")
		}
		if p.FailOnUnknown != nil {
			setMappingScalar(pNode, "fail_on_unknown", strconv.FormatBool(*p.FailOnUnknown), "!!bool")
		}
		if p.FailOnFixableOnly != nil {
			setMappingScalar(pNode, "fail_on_fixable_only", strconv.FormatBool(*p.FailOnFixableOnly), "!!bool")
		}
		if p.FailOnKEV != nil {
			setMappingScalar(pNode, "fail_on_kev", strconv.FormatBool(*p.FailOnKEV), "!!bool")
		}
		if p.FailOnEPSS != nil && *p.FailOnEPSS > 0 {
			setMappingScalar(pNode, "fail_on_epss", strconv.FormatFloat(*p.FailOnEPSS, 'f', -1, 64), "!!float")
		}
		if p.IgnoreDevInPolicy != nil {
			setMappingScalar(pNode, "ignore_dev_in_policy", strconv.FormatBool(*p.IgnoreDevInPolicy), "!!bool")
		}
		if p.FailOnUnassessed != nil {
			setMappingScalar(pNode, "fail_on_unassessed", strconv.FormatBool(*p.FailOnUnassessed), "!!bool")
		}
		if p.MinCoverage != nil && *p.MinCoverage > 0 {
			setMappingScalar(pNode, "min_coverage", strconv.FormatFloat(*p.MinCoverage, 'f', -1, 64), "!!float")
		}
		if p.FilterAffectsPolicy != nil {
			setMappingScalar(pNode, "filter_affects_policy", strconv.FormatBool(*p.FilterAffectsPolicy), "!!bool")
		}
		if p.FailOnNewOnly != nil {
			setMappingScalar(pNode, "fail_on_new_only", strconv.FormatBool(*p.FailOnNewOnly), "!!bool")
		}
	}

	// Licenses block
	if cfg.Licenses.Enabled != nil || len(cfg.Licenses.FailOn) > 0 {
		lNode := ensureMappingChild(root, "licenses", yaml.MappingNode)
		if cfg.Licenses.Enabled != nil {
			setMappingScalar(lNode, "enabled", strconv.FormatBool(*cfg.Licenses.Enabled), "!!bool")
		}
		if len(cfg.Licenses.FailOn) > 0 {
			setMappingStringSlice(lNode, "fail_on", cfg.Licenses.FailOn)
		}
	}

	return writeYAMLNodeAtomic(path, doc)
}

func loadOrInitDocumentNode(path string) (*yaml.Node, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			doc := &yaml.Node{
				Kind: yaml.DocumentNode,
				Content: []*yaml.Node{{
					Kind:        yaml.MappingNode,
					HeadComment: strings.TrimSpace(SchemaHeader),
				}},
			}
			return doc, nil
		}
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var doc yaml.Node
	if len(bytes.TrimSpace(raw)) == 0 {
		doc = yaml.Node{
			Kind: yaml.DocumentNode,
			Content: []*yaml.Node{{
				Kind:        yaml.MappingNode,
				HeadComment: strings.TrimSpace(SchemaHeader),
			}},
		}
		return &doc, nil
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse existing config %q: %w", path, err)
	}
	return &doc, nil
}

func ensureRootMapping(doc *yaml.Node) *yaml.Node {
	if doc.Kind != yaml.DocumentNode {
		doc.Kind = yaml.DocumentNode
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		doc.Content = []*yaml.Node{{Kind: yaml.MappingNode}}
	}
	return doc.Content[0]
}

func ensureMappingChild(m *yaml.Node, key string, kind yaml.Kind) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			if m.Content[i+1].Kind != kind {
				m.Content[i+1] = &yaml.Node{Kind: kind}
			}
			return m.Content[i+1]
		}
	}
	kNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	vNode := &yaml.Node{Kind: kind}
	m.Content = append(m.Content, kNode, vNode)
	return vNode
}

func setMappingScalar(m *yaml.Node, key, val, tag string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1].Kind = yaml.ScalarNode
			m.Content[i+1].Tag = tag
			m.Content[i+1].Value = val
			return
		}
	}
	addScalarPair(m, key, val, tag)
}

func addScalarPair(m *yaml.Node, key, val, tag string) {
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: val},
	)
}

func setMappingStringSlice(m *yaml.Node, key string, vals []string) {
	seq := ensureMappingChild(m, key, yaml.SequenceNode)
	seq.Style = 0
	seq.Content = make([]*yaml.Node, 0, len(vals))
	for _, v := range vals {
		seq.Content = append(seq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v})
	}
}

func writeYAMLNodeAtomic(path string, doc *yaml.Node) error {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		_ = enc.Close()
		return fmt.Errorf("encode YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("close YAML encoder: %w", err)
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".vigil-cfg-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config file in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("atomically save config %q: %w", path, err)
	}
	cleanup = false
	return nil
}
