package fix

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mpsoares/vigil/internal/inventory"
	"github.com/mpsoares/vigil/internal/render"
)

type savedRestoreFile struct {
	data []byte
	mode os.FileMode
}
type restoreSnapshot struct {
	files    map[string]savedRestoreFile
	roots    map[string]bool
	explicit map[string]bool
}

// Capture manifests and restore-owned files before writing or running dotnet.
// Restore also visits ProjectReferences, and can write outside the default obj/.
func captureRestoreSnapshot(root string, projects map[string]bool, manifests []string) (*restoreSnapshot, error) {
	s := &restoreSnapshot{files: map[string]savedRestoreFile{}, roots: map[string]bool{}, explicit: map[string]bool{}}
	for _, file := range manifests {
		s.explicit[file] = true
	}
	visited := map[string]bool{}
	var visit func(string) error
	visit = func(project string) error {
		project = filepath.Clean(project)
		if visited[project] {
			return nil
		}
		visited[project] = true
		info, err := inventory.InspectNuGetProject(project, root)
		if err != nil {
			return err
		}
		assets := inventory.ResolveProjectAssetsPath(info)
		s.roots[filepath.Dir(assets)] = true
		s.roots[filepath.Join(info.ProjectDir, "obj")] = true
		s.explicit[filepath.Join(info.ProjectDir, "packages.lock.json")] = true
		refs := map[string]bool{}
		if raw, err := os.ReadFile(assets); err == nil {
			var doc struct {
				Project struct {
					Restore struct {
						OutputPath string `json:"outputPath"`
						Frameworks map[string]struct {
							ProjectReferences map[string]struct {
								ProjectPath string `json:"projectPath"`
							} `json:"projectReferences"`
						} `json:"frameworks"`
					} `json:"restore"`
				} `json:"project"`
			}
			if err := json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}), &doc); err != nil {
				return fmt.Errorf("parse restore metadata %q: %w", assets, err)
			}
			if doc.Project.Restore.OutputPath != "" {
				s.roots[projectRelative(info.ProjectDir, doc.Project.Restore.OutputPath)] = true
			}
			for _, fw := range doc.Project.Restore.Frameworks {
				for path, ref := range fw.ProjectReferences {
					if ref.ProjectPath != "" {
						path = ref.ProjectPath
					}
					refs[projectRelative(info.ProjectDir, path)] = true
				}
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		// Static project references cover lockfile-only projects too. Existing
		// assets supply evaluated references when the Include uses MSBuild properties.
		for _, file := range []string{project, info.DirectoryBuildPropsPath} {
			if file == "" {
				continue
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			var doc struct {
				PropertyGroups []struct {
					Lock       string `xml:"NuGetLockFilePath"`
					Extensions string `xml:"MSBuildProjectExtensionsPath"`
				} `xml:"PropertyGroup"`
				ItemGroups []struct {
					References []struct {
						Include string `xml:"Include,attr"`
					} `xml:"ProjectReference"`
				} `xml:"ItemGroup"`
			}
			if err := xml.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}), &doc); err != nil {
				return err
			}
			expand := func(value string) string {
				return strings.NewReplacer("$(MSBuildProjectDirectory)", info.ProjectDir, "$(MSBuildProjectName)", info.ProjectName, "$(MSBuildThisFileDirectory)", filepath.Dir(file)+string(filepath.Separator), "$(BaseIntermediateOutputPath)", filepath.Dir(assets)+string(filepath.Separator)).Replace(value)
			}
			for _, pg := range doc.PropertyGroups {
				for _, prop := range []struct {
					value     string
					directory bool
				}{{pg.Lock, false}, {pg.Extensions, true}} {
					if strings.TrimSpace(prop.value) == "" {
						continue
					}
					value := expand(strings.TrimSpace(prop.value))
					if strings.Contains(value, "$(") {
						return fmt.Errorf("cannot snapshot unresolved restore path %q in %s", value, file)
					}
					path := projectRelative(info.ProjectDir, value)
					if prop.directory {
						s.roots[path] = true
					} else {
						s.explicit[path] = true
					}
				}
			}
			for _, group := range doc.ItemGroups {
				for _, ref := range group.References {
					if strings.TrimSpace(ref.Include) == "" {
						continue
					}
					value := expand(ref.Include)
					if strings.Contains(value, "$(") {
						if len(refs) > 0 {
							continue
						}
						return fmt.Errorf("cannot snapshot unresolved project reference %q", value)
					}
					for _, value := range strings.Split(value, ";") {
						matches, err := filepath.Glob(projectRelative(info.ProjectDir, value))
						if err != nil {
							return err
						}
						for _, match := range matches {
							refs[match] = true
						}
					}
				}
			}
		}
		for ref := range refs {
			if err := visit(ref); err != nil {
				return err
			}
		}
		return nil
	}
	for project := range projects {
		if err := visit(project); err != nil {
			return nil, err
		}
	}
	paths, err := s.paths()
	if err != nil {
		return nil, err
	}
	for file := range paths {
		info, err := os.Lstat(file)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("restore snapshot requires a regular file: %q", file)
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		s.files[file] = savedRestoreFile{data: data, mode: info.Mode()}
	}
	return s, nil
}

func projectRelative(dir, path string) string {
	path = filepath.FromSlash(strings.ReplaceAll(path, "\\", "/"))
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	return filepath.Clean(path)
}

func isRestoreOutput(file string) bool {
	name := strings.ToLower(filepath.Base(file))
	return name == "project.assets.json" || name == "packages.lock.json" || strings.Contains(name, ".nuget.")
}

func (s *restoreSnapshot) paths() (map[string]bool, error) {
	paths := map[string]bool{}
	for file := range s.explicit {
		paths[file] = true
	}
	for root := range s.roots {
		info, err := os.Lstat(root)
		if os.IsNotExist(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("restore output directory must not be a symlink or file: %q", root)
		}
		if err := filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && isRestoreOutput(file) {
				paths[file] = true
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return paths, nil
}

func (s *restoreSnapshot) restore() error {
	paths, err := s.paths()
	if err != nil {
		return err
	}
	for file := range s.files {
		paths[file] = true
	}
	ordered := make([]string, 0, len(paths))
	for file := range paths {
		ordered = append(ordered, file)
	}
	sort.Strings(ordered)
	var errs []error
	for _, file := range ordered {
		if saved, ok := s.files[file]; ok {
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := render.WriteFileAtomic(file, saved.data); err != nil {
				errs = append(errs, fmt.Errorf("restore %q: %w", file, err))
				continue
			}
			if err := os.Chmod(file, saved.mode.Perm()); err != nil {
				errs = append(errs, err)
			}
		} else if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("remove new restore output %q: %w", file, err))
		}
	}
	return errors.Join(errs...)
}
