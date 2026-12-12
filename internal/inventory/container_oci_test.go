package inventory

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"testing"
)

func ociTestLayer(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := files[k]
		if err := tw.WriteHeader(&tar.Header{Name: k, Mode: 0o644, Size: int64(len(v))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func ociTestBlob(files map[string][]byte, data []byte, media string) map[string]any {
	h := sha256.Sum256(data)
	digest := hex.EncodeToString(h[:])
	files["blobs/sha256/"+digest] = data
	return map[string]any{"mediaType": media, "digest": "sha256:" + digest, "size": len(data)}
}

func ociTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ociTestArchive(t *testing.T) (map[string][]byte, string) {
	t.Helper()
	status := func(v string) string { return "Package: openssl\nStatus: install ok installed\nVersion: " + v + "\n\n" }
	base := ociTestLayer(t, map[string]string{"etc/os-release": "ID=debian\nVERSION_ID=11\n", "var/lib/dpkg/status": status("1.0.0")})
	baseHash := sha256.Sum256(base)
	var upper []byte
	for i := 0; i < 1000; i++ {
		upper = ociTestLayer(t, map[string]string{"var/lib/dpkg/status": status("2.0.0"), "nonce": fmt.Sprint(i)})
		h := sha256.Sum256(upper)
		if bytes.Compare(h[:], baseHash[:]) < 0 {
			break
		}
		if i == 999 {
			t.Fatal("could not reverse digest order")
		}
	}
	files := map[string][]byte{"oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`)}
	lo := ociTestBlob(files, base, "application/vnd.oci.image.layer.v1.tar")
	hi := ociTestBlob(files, upper, "application/vnd.oci.image.layer.v1.tar")
	config := ociTestBlob(files, []byte(`{"architecture":"amd64","os":"linux"}`), "application/vnd.oci.image.config.v1+json")
	manifest := ociTestBlob(files, ociTestJSON(t, map[string]any{"schemaVersion": 2, "config": config, "layers": []any{lo, hi}}), "application/vnd.oci.image.manifest.v1+json")
	// An index may itself reference another index (for multi-platform layouts).
	nested := ociTestBlob(files, ociTestJSON(t, map[string]any{"schemaVersion": 2, "manifests": []any{manifest}}), "application/vnd.oci.image.index.v1+json")
	files["index.json"] = ociTestJSON(t, map[string]any{"schemaVersion": 2, "manifests": []any{nested}})
	return files, "blobs/sha256/" + hi["digest"].(string)[len("sha256:"):]
}

func TestContainerOCIManifestLayerOrder(t *testing.T) {
	for _, orphan := range []bool{false, true} {
		t.Run(fmt.Sprint("orphan=", orphan), func(t *testing.T) {
			files, _ := ociTestArchive(t)
			if orphan {
				ociTestBlob(files, ociTestLayer(t, map[string]string{"var/lib/dpkg/status": "Package: openssl\nVersion: 9.0.0\n\n"}), "application/vnd.oci.image.layer.v1.tar")
			}
			file := filepath.Join(t.TempDir(), "image.tar")
			writeTar(t, file, files)
			got, err := ParseContainerImage(file)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Occurrences) != 1 || got.Occurrences[0].ResolvedVersion != "2.0.0" {
				t.Fatalf("expected top layer version 2.0.0, got %+v", got.Occurrences)
			}
		})
	}
}

func TestContainerOCIRejectsIncompleteLayers(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(fmt.Sprint("corrupt=", corrupt), func(t *testing.T) {
			files, upper := ociTestArchive(t)
			if corrupt {
				files[upper] = []byte("corrupt layer")
			} else {
				delete(files, upper)
			}
			file := filepath.Join(t.TempDir(), "image.tar")
			writeTar(t, file, files)
			if got, err := ParseContainerImage(file); err == nil {
				t.Fatalf("expected an error, not stale packages: %+v", got.Occurrences)
			}
		})
	}
}

func TestContainerLayerWhiteouts(t *testing.T) {
	for _, whiteout := range []string{"var/lib/.wh.dpkg", "var/lib/dpkg/.wh..wh..opq", "var/lib/dpkg/.wh.status"} {
		t.Run(whiteout, func(t *testing.T) {
			vfs := map[string][]byte{"var/lib/dpkg/status": []byte("old"), "etc/os-release": []byte("debian")}
			layer := ociTestLayer(t, map[string]string{whiteout: "", "var/lib/dpkg/status": "new"})
			if err := applyLayerInteresting(vfs, layer, func(p string) bool { return p == "var/lib/dpkg/status" }); err != nil {
				t.Fatal(err)
			}
			if string(vfs["var/lib/dpkg/status"]) != "new" || string(vfs["etc/os-release"]) != "debian" {
				t.Fatalf("whiteout removed same-layer content: %v", vfs)
			}
		})
	}
}
