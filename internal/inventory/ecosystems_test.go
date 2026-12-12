package inventory

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mpsoares/vigil/internal/model"
)

func TestParsePackagesConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "packages.config")
	xmlData := `<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="Newtonsoft.Json" version="12.0.3.0" targetFramework="net48" />
  <package id="xunit" version="2.4.2" targetFramework="net48" developmentDependency="true" />
</packages>`
	if err := os.WriteFile(p, []byte(xmlData), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := ParsePackagesConfig(p, "legacy/packages.config", "legacy/packages.config")
	if err != nil {
		t.Fatalf("ParsePackagesConfig failed: %v", err)
	}
	if len(res.Occurrences) != 2 {
		t.Fatalf("expected 2 occurrences, got %d", len(res.Occurrences))
	}
	if res.Occurrences[0].Name != "Newtonsoft.Json" || res.Occurrences[0].ResolvedVersion != "12.0.3" {
		t.Fatalf("unexpected first package: %+v", res.Occurrences[0])
	}
	if res.Occurrences[1].IsDev == nil || !*res.Occurrences[1].IsDev {
		t.Fatalf("expected xunit to have IsDev=true: %+v", res.Occurrences[1])
	}
}

func TestParseYarnLock_ClassicAndBerry(t *testing.T) {
	dir := t.TempDir()
	pkgJSON := filepath.Join(dir, "package.json")
	_ = os.WriteFile(pkgJSON, []byte(`{"name":"app","dependencies":{"express":"^4.18.0"},"devDependencies":{"jest":"^29.0.0"}}`), 0o644)

	yarnV1 := filepath.Join(dir, "yarn.lock")
	_ = os.WriteFile(yarnV1, []byte(`# yarn lockfile v1

express@^4.18.0:
  version "4.18.2"
  resolved "https://registry.yarnpkg.com/express/-/express-4.18.2.tgz"
  dependencies:
    qs "6.11.0"

qs@6.11.0:
  version "6.11.0"
  resolved "https://registry.yarnpkg.com/qs/-/qs-6.11.0.tgz"

jest@^29.0.0:
  version "29.7.0"
  resolved "https://registry.yarnpkg.com/jest/-/jest-29.7.0.tgz"
`), 0o644)

	res, err := ParseYarnLock(yarnV1, pkgJSON, "package.json", "yarn.lock")
	if err != nil {
		t.Fatalf("ParseYarnLock v1 failed: %v", err)
	}
	if len(res.Occurrences) != 3 {
		t.Fatalf("expected 3 yarn v1 occurrences, got %d: %+v", len(res.Occurrences), res.Occurrences)
	}
	byName := make(map[string]model.PackageOccurrence)
	for _, o := range res.Occurrences {
		byName[o.Name] = o
	}
	if byName["express"].DependencyContext != model.DepDirect || *byName["express"].IsDev {
		t.Fatalf("expected express direct prod, got %+v", byName["express"])
	}
	if byName["qs"].DependencyContext != model.DepTransitive || len(byName["qs"].DependencyPath) < 3 {
		t.Fatalf("expected qs transitive with chain, got %+v", byName["qs"])
	}
	if byName["jest"].IsDev == nil || !*byName["jest"].IsDev {
		t.Fatalf("expected jest dev-only, got %+v", byName["jest"])
	}

	// Yarn Berry v2/v4 YAML format
	yarnBerry := filepath.Join(dir, "yarn-berry.lock")
	_ = os.WriteFile(yarnBerry, []byte(`__metadata:
  version: 8

"express@npm:^4.18.0":
  version: 4.18.2
  resolution: "express@npm:4.18.2"
  dependencies:
    qs: "npm:6.11.0"

"qs@npm:6.11.0":
  version: 6.11.0
  resolution: "qs@npm:6.11.0"
`), 0o644)

	resBerry, err := ParseYarnLock(yarnBerry, pkgJSON, "package.json", "yarn.lock")
	if err != nil {
		t.Fatalf("ParseYarnLock Berry failed: %v", err)
	}
	if len(resBerry.Occurrences) != 2 {
		t.Fatalf("expected 2 yarn berry occurrences, got %d: %+v", len(resBerry.Occurrences), resBerry.Occurrences)
	}
}

func TestParsePnpmLock_V9WithWorkspaces(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "pnpm-lock.yaml")
	data := `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      express:
        specifier: ^4.18.0
        version: 4.18.2
  packages/ui:
    devDependencies:
      vitest:
        specifier: ^1.0.0
        version: 1.6.0
packages:
  express@4.18.2:
    resolution: {integrity: sha512-abc}
  qs@6.11.0:
    resolution: {integrity: sha512-def}
  vitest@1.6.0:
    resolution: {integrity: sha512-ghi}
snapshots:
  express@4.18.2:
    dependencies:
      qs: 6.11.0
  qs@6.11.0: {}
  vitest@1.6.0: {}
`
	_ = os.WriteFile(lockPath, []byte(data), 0o644)

	res, err := ParsePnpmLock(lockPath, "package.json", "pnpm-lock.yaml")
	if err != nil {
		t.Fatalf("ParsePnpmLock failed: %v", err)
	}
	if len(res.Occurrences) != 3 {
		t.Fatalf("expected 3 pnpm occurrences, got %d: %+v", len(res.Occurrences), res.Occurrences)
	}
	if len(res.WorkspaceDirs) != 1 {
		t.Fatalf("expected 1 pnpm workspace dir, got %+v", res.WorkspaceDirs)
	}
	byName := make(map[string]model.PackageOccurrence)
	for _, o := range res.Occurrences {
		byName[o.Name] = o
	}
	if byName["qs"].DependencyContext != model.DepTransitive || len(byName["qs"].DependencyPath) < 3 {
		t.Fatalf("expected qs transitive with chain, got %+v", byName["qs"])
	}
	if byName["vitest"].Context != "packages/ui" || byName["vitest"].IsDev == nil || !*byName["vitest"].IsDev {
		t.Fatalf("expected vitest in packages/ui dev=true, got %+v", byName["vitest"])
	}
}

func TestParseContainerImage_AlpineAndDebianTarballs(t *testing.T) {
	dir := t.TempDir()

	// Build synthetic Alpine docker-save tarball
	alpineLayer := makeTarGz(t, map[string]string{
		"etc/alpine-release":   "3.19.1\n",
		"lib/apk/db/installed": "P:libssl3\nV:3.1.4-r5\no:openssl\nL:Apache-2.0\n\nP:busybox\nV:1.36.1-r15\no:busybox\nL:GPL-2.0-only\n\n",
	})
	manifestJSON, _ := json.Marshal([]dockerManifestEntry{{Layers: []string{"layer1.tar.gz"}}})
	alpineTar := filepath.Join(dir, "alpine-app.tar")
	writeTar(t, alpineTar, map[string][]byte{
		"manifest.json": manifestJSON,
		"layer1.tar.gz": alpineLayer,
	})

	aRes, err := ParseContainerImage(alpineTar)
	if err != nil {
		t.Fatalf("ParseContainerImage(alpine) failed: %v", err)
	}
	if aRes.Ecosystem != "Alpine:v3.19" {
		t.Fatalf("expected Alpine:v3.19, got %q", aRes.Ecosystem)
	}
	if len(aRes.Occurrences) != 2 {
		t.Fatalf("expected 2 alpine packages, got %d: %+v", len(aRes.Occurrences), aRes.Occurrences)
	}
	if aRes.Occurrences[0].Name != "openssl" || aRes.Occurrences[0].LocalAlias != "libssl3" || aRes.Occurrences[0].License != "Apache-2.0" {
		t.Fatalf("unexpected alpine openssl entry: %+v", aRes.Occurrences[0])
	}

	// Build synthetic Debian rootfs
	debRoot := filepath.Join(dir, "debian-rootfs")
	_ = os.MkdirAll(filepath.Join(debRoot, "etc"), 0o755)
	_ = os.MkdirAll(filepath.Join(debRoot, "var", "lib", "dpkg"), 0o755)
	_ = os.WriteFile(filepath.Join(debRoot, "etc", "os-release"), []byte("ID=debian\nVERSION_ID=\"12\"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(debRoot, "var", "lib", "dpkg", "status"), []byte("Package: libssl3\nStatus: install ok installed\nSource: openssl (3.0.11-1~deb12u2)\nVersion: 3.0.11-1~deb12u2\n\n"), 0o644)

	dRes, err := ParseContainerImage(debRoot)
	if err != nil {
		t.Fatalf("ParseContainerImage(debian) failed: %v", err)
	}
	if dRes.Ecosystem != "Debian:12" || len(dRes.Occurrences) != 1 || dRes.Occurrences[0].Name != "openssl" {
		t.Fatalf("unexpected debian result: %+v", dRes)
	}
}

func makeTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func writeTar(t *testing.T, path string, files map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	for name, content := range files {
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
}
