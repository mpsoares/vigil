package inventory

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/mpsoares/vigil/internal/model"
)

// ContainerParseResult holds OS packages extracted from a Debian or Alpine container image tarball or rootfs.
type ContainerParseResult struct {
	InventoryFile model.InventoryFile
	Ecosystem     model.Ecosystem
	Distro        string
	Occurrences   []model.PackageOccurrence
}

// ParseContainerImage inspects a Docker save tarball, OCI layout tarball, or extracted rootfs
// directory for Debian (/var/lib/dpkg/status) or Alpine (/lib/apk/db/installed) package inventories.
func ParseContainerImage(imagePath string) (ContainerParseResult, error) {
	st, err := os.Stat(imagePath)
	if err != nil {
		return ContainerParseResult{}, fmt.Errorf("stat container image %q: %w", imagePath, err)
	}
	if st.IsDir() {
		return parseContainerRootfs(imagePath)
	}
	return parseContainerTarball(imagePath)
}

func parseContainerRootfs(rootDir string) (ContainerParseResult, error) {
	osRelease, _ := os.ReadFile(filepath.Join(rootDir, "etc", "os-release"))
	alpineRel, _ := os.ReadFile(filepath.Join(rootDir, "etc", "alpine-release"))
	debianVer, _ := os.ReadFile(filepath.Join(rootDir, "etc", "debian_version"))

	apkPath := filepath.Join(rootDir, "lib", "apk", "db", "installed")
	if raw, err := os.ReadFile(apkPath); err == nil {
		eco := resolveAlpineEcosystem(string(alpineRel), string(osRelease))
		return buildAlpineResult(rootDir, apkPath, raw, eco), nil
	}
	dpkgPath := filepath.Join(rootDir, "var", "lib", "dpkg", "status")
	if raw, err := os.ReadFile(dpkgPath); err == nil {
		eco := resolveDebianEcosystem(string(osRelease), string(debianVer))
		return buildDebianResult(rootDir, dpkgPath, raw, eco), nil
	}
	return ContainerParseResult{}, fmt.Errorf("no Alpine (/lib/apk/db/installed) or Debian (/var/lib/dpkg/status) package DB found in %q", rootDir)
}

type dockerManifestEntry struct {
	Layers []string `json:"Layers"`
}

func parseContainerTarball(tarPath string) (ContainerParseResult, error) {
	rawArchive, hash, err := ReadFileWithHash(tarPath)
	if err != nil {
		return ContainerParseResult{}, fmt.Errorf("read container archive %q: %w", tarPath, err)
	}

	topFiles, err := extractTarEntries(rawArchive)
	if err != nil {
		return ContainerParseResult{}, fmt.Errorf("read tar archive %q: %w", tarPath, err)
	}

	// Collect virtual filesystem of the key OS/package-DB files across layers.
	vfs := make(map[string][]byte)
	interesting := func(p string) bool {
		switch p {
		case "etc/os-release", "etc/alpine-release", "etc/debian_version", "lib/apk/db/installed", "var/lib/dpkg/status":
			return true
		default:
			return false
		}
	}

	// Check if top-level tar is itself a rootfs export (e.g., `docker export`)
	for k, v := range topFiles {
		if interesting(k) {
			vfs[k] = v
		}
	}

	// Check Docker save manifest.json layers in order (base -> top)
	if manBytes, ok := topFiles["manifest.json"]; ok {
		var manifests []dockerManifestEntry
		if err := json.Unmarshal(manBytes, &manifests); err != nil || len(manifests) == 0 {
			return ContainerParseResult{}, fmt.Errorf("invalid Docker image manifest")
		}
		for _, layerPath := range manifests[0].Layers {
			layerData, exists := topFiles[cleanTarPath(layerPath)]
			if !exists {
				return ContainerParseResult{}, fmt.Errorf("missing Docker layer %q", layerPath)
			}
			if err := applyLayerInteresting(vfs, layerData, interesting); err != nil {
				return ContainerParseResult{}, fmt.Errorf("read Docker layer %q: %w", layerPath, err)
			}
		}
	} else if index, ok := topFiles["index.json"]; ok {
		layers, err := ociImageLayers(topFiles, index, 0)
		if err != nil {
			return ContainerParseResult{}, err
		}
		for _, descriptor := range layers {
			layer, err := readOCIBlob(topFiles, descriptor)
			if err != nil {
				return ContainerParseResult{}, err
			}
			if err := applyLayerInteresting(vfs, layer, interesting); err != nil {
				return ContainerParseResult{}, fmt.Errorf("read OCI layer %q: %w", descriptor.Digest, err)
			}
		}
	}

	if raw, ok := vfs["lib/apk/db/installed"]; ok {
		eco := resolveAlpineEcosystem(string(vfs["etc/alpine-release"]), string(vfs["etc/os-release"]))
		res := buildAlpineResult(filepath.ToSlash(tarPath), filepath.ToSlash(tarPath)+":/lib/apk/db/installed", raw, eco)
		res.InventoryFile.SHA256 = hash
		return res, nil
	}
	if raw, ok := vfs["var/lib/dpkg/status"]; ok {
		eco := resolveDebianEcosystem(string(vfs["etc/os-release"]), string(vfs["etc/debian_version"]))
		res := buildDebianResult(filepath.ToSlash(tarPath), filepath.ToSlash(tarPath)+":/var/lib/dpkg/status", raw, eco)
		res.InventoryFile.SHA256 = hash
		return res, nil
	}

	return ContainerParseResult{}, fmt.Errorf("no Alpine (/lib/apk/db/installed) or Debian (/var/lib/dpkg/status) package DB found in %q", tarPath)
}

func applyLayerInteresting(vfs map[string][]byte, layerBytes []byte, interesting func(string) bool) error {
	entries, err := extractTarEntries(layerBytes)
	if err != nil {
		return err
	}
	// Whiteouts remove lower-layer entries, never files added by this layer.
	// Process them first so map iteration order cannot change the final image.
	for k := range entries {
		base := path.Base(k)
		if strings.HasPrefix(base, ".wh.") {
			target := path.Join(path.Dir(k), strings.TrimPrefix(base, ".wh."))
			if base == ".wh..wh..opq" {
				target = path.Dir(k)
			}
			for existing := range vfs {
				if existing == target || target == "." || strings.HasPrefix(existing, target+"/") {
					delete(vfs, existing)
				}
			}
		}
	}
	for k, data := range entries {
		if !strings.HasPrefix(path.Base(k), ".wh.") && interesting(k) {
			vfs[k] = data
		}
	}
	return nil
}

func extractTarEntries(raw []byte) (map[string][]byte, error) {
	var r io.Reader = bytes.NewReader(raw)
	// Detect gzip magic bytes (0x1f 0x8b)
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		r = gz
	}

	tr := tar.NewReader(r)
	out := make(map[string][]byte)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, 64*1024*1024))
		if err != nil {
			return nil, err
		}
		out[cleanTarPath(hdr.Name)] = data
	}
	return out, nil
}

func cleanTarPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimPrefix(p, "/")
	return path.Clean(p)
}

func resolveAlpineEcosystem(alpineRelease, osRelease string) model.Ecosystem {
	ver := strings.TrimSpace(alpineRelease)
	if ver == "" {
		ver = parseOSReleaseField(osRelease, "VERSION_ID")
	}
	parts := strings.Split(ver, ".")
	if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
		return model.Ecosystem("Alpine:v" + parts[0] + "." + parts[1])
	}
	return model.Ecosystem("Alpine")
}

func resolveDebianEcosystem(osRelease, debianVersion string) model.Ecosystem {
	ver := parseOSReleaseField(osRelease, "VERSION_ID")
	if ver == "" {
		ver = strings.TrimSpace(debianVersion)
	}
	if dot := strings.IndexByte(ver, '.'); dot > 0 {
		ver = ver[:dot]
	}
	ver = strings.TrimSpace(ver)
	if ver != "" && isAllDigits(ver) {
		return model.Ecosystem("Debian:" + ver)
	}
	return model.Ecosystem("Debian")
}

func parseOSReleaseField(content, key string) string {
	sc := bufio.NewScanner(strings.NewReader(content))
	prefix := key + "="
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, prefix) {
			val := strings.TrimPrefix(line, prefix)
			return strings.Trim(val, `"'`)
		}
	}
	return ""
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ParseAlpineInstalledDB parses /lib/apk/db/installed content into PackageOccurrences.
func buildAlpineResult(projectPath, invPath string, raw []byte, eco model.Ecosystem) ContainerParseResult {
	sum := sha256.Sum256(raw)
	res := ContainerParseResult{
		InventoryFile: model.InventoryFile{
			Path:      invPath,
			SHA256:    hex.EncodeToString(sum[:]),
			Kind:      "apk-db",
			Ecosystem: eco,
		},
		Ecosystem:   eco,
		Distro:      string(eco),
		Occurrences: []model.PackageOccurrence{},
	}

	blocks := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n\n")
	seen := make(map[string]bool)
	for _, blk := range blocks {
		var pkg, ver, origin, lic string
		for _, line := range strings.Split(blk, "\n") {
			if len(line) < 2 || line[1] != ':' {
				continue
			}
			val := strings.TrimSpace(line[2:])
			switch line[0] {
			case 'P':
				pkg = val
			case 'V':
				ver = val
			case 'o':
				origin = val
			case 'L':
				lic = val
			}
		}
		if pkg == "" || ver == "" {
			continue
		}
		// OSV Alpine advisories key on the APK origin package name when present.
		canonical := pkg
		alias := ""
		if origin != "" && origin != pkg {
			canonical = origin
			alias = pkg
		}
		k := canonical + "@" + ver
		if seen[k] {
			continue
		}
		seen[k] = true
		res.Occurrences = append(res.Occurrences, model.PackageOccurrence{
			Ecosystem:         eco,
			Name:              canonical,
			ResolvedVersion:   ver,
			LocalAlias:        alias,
			ProjectPath:       projectPath,
			Context:           string(eco),
			InventoryPath:     invPath,
			DependencyContext: model.DepDirect,
			License:           lic,
		})
	}
	return res
}

// ParseDebianDpkgStatus parses /var/lib/dpkg/status content into PackageOccurrences.
func buildDebianResult(projectPath, invPath string, raw []byte, eco model.Ecosystem) ContainerParseResult {
	sum := sha256.Sum256(raw)
	res := ContainerParseResult{
		InventoryFile: model.InventoryFile{
			Path:      invPath,
			SHA256:    hex.EncodeToString(sum[:]),
			Kind:      "dpkg-status",
			Ecosystem: eco,
		},
		Ecosystem:   eco,
		Distro:      string(eco),
		Occurrences: []model.PackageOccurrence{},
	}

	blocks := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n\n")
	seen := make(map[string]bool)
	for _, blk := range blocks {
		var pkg, source, ver, status string
		for _, line := range strings.Split(blk, "\n") {
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				continue
			}
			colon := strings.IndexByte(line, ':')
			if colon <= 0 {
				continue
			}
			k := strings.TrimSpace(line[:colon])
			v := strings.TrimSpace(line[colon+1:])
			switch k {
			case "Package":
				pkg = v
			case "Source":
				// Source may be "openssl (3.0.11-1~deb12u2)" -> take name part
				if sp := strings.IndexByte(v, ' '); sp > 0 {
					source = strings.TrimSpace(v[:sp])
				} else {
					source = v
				}
			case "Version":
				ver = v
			case "Status":
				status = v
			}
		}
		if pkg == "" || ver == "" {
			continue
		}
		if status != "" && !strings.Contains(status, "installed") {
			continue
		}
		// OSV Debian advisories match on Debian source package name.
		canonical := pkg
		alias := ""
		if source != "" && source != pkg {
			canonical = source
			alias = pkg
		}
		k := canonical + "@" + ver
		if seen[k] {
			continue
		}
		seen[k] = true
		res.Occurrences = append(res.Occurrences, model.PackageOccurrence{
			Ecosystem:         eco,
			Name:              canonical,
			ResolvedVersion:   ver,
			LocalAlias:        alias,
			ProjectPath:       projectPath,
			Context:           string(eco),
			InventoryPath:     invPath,
			DependencyContext: model.DepDirect,
		})
	}
	return res
}

// InspectDockerfileBaseImages parses FROM directives in a Dockerfile / Containerfile.
func InspectDockerfileBaseImages(dockerfilePath string) ([]string, error) {
	raw, err := os.ReadFile(dockerfilePath)
	if err != nil {
		return nil, err
	}
	var bases []string
	sc := bufio.NewScanner(bytes.NewReader(stripUTF8BOM(raw)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		upper := strings.ToUpper(line)
		if !strings.HasPrefix(upper, "FROM ") {
			continue
		}
		fields := strings.Fields(line)
		for i := 1; i < len(fields); i++ {
			f := fields[i]
			if strings.HasPrefix(f, "--") {
				continue
			}
			if !strings.EqualFold(f, "scratch") {
				bases = append(bases, f)
			}
			break
		}
	}
	return bases, sc.Err()
}
