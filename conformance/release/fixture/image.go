package fixture

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
)

// Image is a fixture of the image a relay-shape-oci-image archive holds:
// an OCI image layout of one image manifest, whose one layer holds /relay.
// Its fields are what the conforming image has, and each fault changes one.
// A fixture is never pulled or pushed, so it names no registry.
type Image struct {
	// Relay is /relay's content, and Arch the platform's architecture.
	Relay []byte
	OS    string
	Arch  string
	// Mode, UID and GID are /relay's in its layer.
	Mode     int64
	UID, GID int
	// Extra are further regular files of the layer, by path.
	Extra map[string][]byte
	// User, Entrypoint and Cmd are the image configuration's.
	User       string
	Entrypoint []string
	Cmd        []string
	// Gzip compresses the layer, as docker save writes it.
	Gzip bool
	// DockerManifest puts docker's own manifest.json beside the layout,
	// as docker save does.
	DockerManifest bool
}

// ConformingImage is the image of relay for linux/arch, as
// relay-shape-oci-image/v1.md has it, laid out as docker save writes one.
func ConformingImage(relay []byte, arch string) Image {
	return Image{
		Relay: relay, OS: "linux", Arch: arch, Mode: 0o555,
		User: "65532:65532", Entrypoint: []string{"/relay"}, Gzip: true, DockerManifest: true,
	}
}

// The media types of an OCI image layout's documents and layers.
const (
	MediaIndex      = "application/vnd.oci.image.index.v1+json"
	MediaManifest   = "application/vnd.oci.image.manifest.v1+json"
	MediaConfig     = "application/vnd.oci.image.config.v1+json"
	MediaLayer      = "application/vnd.oci.image.layer.v1.tar"
	MediaLayerGzip  = "application/vnd.oci.image.layer.v1.tar+gzip"
	layoutVersion   = `{"imageLayoutVersion":"1.0.0"}`
	blobDirectory   = "blobs/sha256/"
	descriptorField = "digest"
)

// Layout is the image's layout, its files by path, and the digest of its
// image manifest, "sha256:<hex>". A test changes the files before Tar
// writes them, for a fault of the layout itself.
func (im Image) Layout() (files map[string][]byte, manifest string, err error) {
	files = map[string][]byte{"oci-layout": []byte(layoutVersion)}
	blob := func(b []byte) map[string]any {
		sum := sha256.Sum256(b)
		h := hex.EncodeToString(sum[:])
		files[blobDirectory+h] = b
		return map[string]any{descriptorField: "sha256:" + h, "size": len(b)}
	}
	var layer bytes.Buffer
	tw := tar.NewWriter(&layer)
	entries := map[string][]byte{"relay": im.Relay}
	for p, b := range im.Extra {
		entries[p] = b
	}
	paths := make([]string, 0, len(entries))
	for p := range entries {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, p := range paths {
		h := &tar.Header{Name: p, Typeflag: tar.TypeReg, Mode: 0o444, Size: int64(len(entries[p]))}
		if p == "relay" {
			h.Mode, h.Uid, h.Gid = im.Mode, im.UID, im.GID
		}
		if err := tw.WriteHeader(h); err != nil {
			return nil, "", err
		}
		if _, err := tw.Write(entries[p]); err != nil {
			return nil, "", err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, "", err
	}
	diff := sha256.Sum256(layer.Bytes())
	layerBytes, layerType := layer.Bytes(), MediaLayer
	if im.Gzip {
		var z bytes.Buffer
		zw := gzip.NewWriter(&z)
		_, _ = zw.Write(layer.Bytes())
		if err := zw.Close(); err != nil {
			return nil, "", err
		}
		layerBytes, layerType = z.Bytes(), MediaLayerGzip
	}
	cfg := map[string]any{"User": im.User, "Entrypoint": im.Entrypoint, "WorkingDir": "/"}
	if im.Cmd != nil {
		cfg["Cmd"] = im.Cmd
	}
	config, err := json.Marshal(map[string]any{
		"architecture": im.Arch, "os": im.OS, "config": cfg,
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + hex.EncodeToString(diff[:])}},
	})
	if err != nil {
		return nil, "", err
	}
	c, l := blob(config), blob(layerBytes)
	c["mediaType"], l["mediaType"] = MediaConfig, layerType
	m, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": MediaManifest, "config": c, "layers": []any{l}})
	if err != nil {
		return nil, "", err
	}
	md := blob(m)
	md["mediaType"] = MediaManifest
	md["platform"] = map[string]any{"os": im.OS, "architecture": im.Arch}
	if files["index.json"], err = json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": MediaIndex, "manifests": []any{md}}); err != nil {
		return nil, "", err
	}
	if im.DockerManifest {
		// docker save's manifest.json, which names a tag of its own: a
		// launcher needs none of it (OCIIMAGE-6).
		cd, ld := c[descriptorField].(string)[len("sha256:"):], l[descriptorField].(string)[len("sha256:"):]
		if files["manifest.json"], err = json.Marshal([]any{map[string]any{
			"Config": blobDirectory + cd, "RepoTags": []string{"fixture-relay:fixture"}, "Layers": []string{blobDirectory + ld},
		}}); err != nil {
			return nil, "", err
		}
	}
	return files, md[descriptorField].(string), nil
}

// Archive is the image's layout as one tar file, and the digest of its
// image manifest.
func (im Image) Archive() ([]byte, string, error) {
	files, manifest, err := im.Layout()
	if err != nil {
		return nil, "", err
	}
	b, err := Tar(files)
	return b, manifest, err
}

// Tar writes files as one tar file, in the order of their paths, with the
// directories of blobs before them as docker save writes them.
func Tar(files map[string][]byte) ([]byte, error) {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	for _, d := range []string{"blobs/", blobDirectory} {
		if err := tw.WriteHeader(&tar.Header{Name: d, Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
			return nil, err
		}
	}
	for _, p := range paths {
		if err := tw.WriteHeader(&tar.Header{Name: p, Typeflag: tar.TypeReg, Mode: 0o444, Size: int64(len(files[p]))}); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if _, err := tw.Write(files[p]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
