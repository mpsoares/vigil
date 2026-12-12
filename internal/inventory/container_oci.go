package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type ociDescriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	ArtifactType string            `json:"artifactType"`
	Annotations  map[string]string `json:"annotations"`
}

type ociDocument struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	ArtifactType  string          `json:"artifactType"`
	Config        ociDescriptor   `json:"config"`
	Manifests     []ociDescriptor `json:"manifests"`
	Layers        []ociDescriptor `json:"layers"`
}

var errOCINoImage = errors.New("OCI index contains no supported image manifest")

// Select the first supported image in index order, like the first image in a
// Docker-save archive. Never merge platforms, unreferenced blobs or attestations.
func ociImageLayers(files map[string][]byte, data []byte, depth int) ([]ociDescriptor, error) {
	if depth > 32 {
		return nil, fmt.Errorf("OCI index nesting exceeds 32 levels")
	}
	var doc ociDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid OCI index/manifest: %w", err)
	}
	if doc.SchemaVersion != 2 {
		return nil, fmt.Errorf("unsupported OCI schema version %d", doc.SchemaVersion)
	}
	if doc.Manifests != nil {
		for _, d := range doc.Manifests {
			if d.ArtifactType != "" || d.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
				continue
			}
			switch d.MediaType {
			case "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json", "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json":
			default:
				continue
			}
			blob, err := readOCIBlob(files, d)
			if err != nil {
				return nil, err
			}
			// Artifact manifests can use an image-manifest media type; their config
			// distinguishes them from runnable container images.
			var child ociDocument
			if err := json.Unmarshal(blob, &child); err != nil {
				return nil, fmt.Errorf("invalid OCI manifest %q: %w", d.Digest, err)
			}
			if child.ArtifactType != "" {
				continue
			}
			if child.Manifests == nil && child.Config.MediaType != "application/vnd.oci.image.config.v1+json" && child.Config.MediaType != "application/vnd.docker.container.image.v1+json" {
				continue
			}
			layers, err := ociImageLayers(files, blob, depth+1)
			if errors.Is(err, errOCINoImage) {
				continue
			}
			return layers, err
		}
		return nil, errOCINoImage
	}
	if doc.Layers == nil {
		return nil, fmt.Errorf("OCI image manifest has no layers")
	}
	if _, err := readOCIBlob(files, doc.Config); err != nil {
		return nil, fmt.Errorf("read OCI image config: %w", err)
	}
	for _, d := range doc.Layers {
		switch d.MediaType {
		case "application/vnd.oci.image.layer.v1.tar", "application/vnd.oci.image.layer.v1.tar+gzip", "application/vnd.oci.image.layer.nondistributable.v1.tar", "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip", "application/vnd.docker.image.rootfs.diff.tar", "application/vnd.docker.image.rootfs.diff.tar.gzip", "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip":
		default:
			return nil, fmt.Errorf("unsupported OCI layer media type %q", d.MediaType)
		}
	}
	return doc.Layers, nil
}

func readOCIBlob(files map[string][]byte, d ociDescriptor) ([]byte, error) {
	algorithm, digest, ok := strings.Cut(d.Digest, ":")
	if decoded, err := hex.DecodeString(digest); !ok || algorithm != "sha256" || err != nil || len(decoded) != sha256.Size {
		return nil, fmt.Errorf("unsupported or invalid OCI digest %q", d.Digest)
	}
	data, ok := files["blobs/sha256/"+digest]
	if !ok {
		return nil, fmt.Errorf("missing OCI blob %q", d.Digest)
	}
	hash := sha256.Sum256(data)
	if hex.EncodeToString(hash[:]) != digest {
		return nil, fmt.Errorf("OCI blob digest mismatch for %q", d.Digest)
	}
	if d.Size < 0 || (d.Size > 0 && int64(len(data)) != d.Size) {
		return nil, fmt.Errorf("OCI blob size mismatch for %q", d.Digest)
	}
	return data, nil
}
