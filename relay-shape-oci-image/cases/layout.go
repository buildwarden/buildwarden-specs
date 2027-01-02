package cases

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
)

// The media types relay-shape-oci-image/v1.md names (OCIIMAGE-3), from the
// OCI Image Format Specification.
const (
	mediaManifest  = "application/vnd.oci.image.manifest.v1+json"
	mediaLayer     = "application/vnd.oci.image.layer.v1.tar"
	mediaLayerGzip = "application/vnd.oci.image.layer.v1.tar+gzip"
)

// digestForm is a sha256 digest as a descriptor gives it.
var digestForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// descriptor is an OCI content descriptor, as far as the document reads one.
type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	Platform  *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
	} `json:"platform"`
}

// rootFile is a file of an image's root file system, once its layers are
// applied.
type rootFile struct {
	typeflag byte
	mode     int64
	uid, gid int
	sha256   string
}

// image is what an archive holds, as the document reads it: the digest of
// its one image manifest, its configuration and its root file system.
type image struct {
	manifest   string
	os, arch   string
	user       string
	entrypoint []string
	// cmd is the configuration's Cmd, nil when it has none.
	cmd  []string
	root map[string]rootFile
}

// readArchive reads an archive as OCIIMAGE-3 has it, for arch: an error
// names what of that requirement it does not meet.
func readArchive(b []byte, arch string) (*image, error) {
	blobs := map[string][]byte{}
	var layoutFile, index []byte
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("not a tar file: %v", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		p := path.Clean(strings.TrimPrefix(h.Name, "./"))
		// Any other file beside the layout's, such as docker's
		// manifest.json, is allowed and not read.
		if p != "oci-layout" && p != "index.json" && path.Dir(p) != "blobs/sha256" {
			continue
		}
		v, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %v", p, err)
		}
		switch p {
		case "oci-layout":
			layoutFile = v
		case "index.json":
			index = v
		default:
			blobs["sha256:"+path.Base(p)] = v
		}
	}
	return readLayout(layoutFile, index, func(d string) ([]byte, bool) { b, ok := blobs[d]; return b, ok }, arch)
}

// readLayout reads a layout from its oci-layout and index.json files and
// its blobs, by digest.
func readLayout(layoutFile, index []byte, blob func(string) ([]byte, bool), arch string) (*image, error) {
	var layout struct {
		Version string `json:"imageLayoutVersion"`
	}
	if err := json.Unmarshal(layoutFile, &layout); err != nil || layout.Version == "" {
		return nil, fmt.Errorf("no oci-layout file of an OCI image layout (%v)", err)
	}
	var idx struct {
		Manifests []descriptor `json:"manifests"`
	}
	if err := json.Unmarshal(index, &idx); err != nil {
		return nil, fmt.Errorf("no index.json of an OCI image layout: %v", err)
	}
	if len(idx.Manifests) != 1 {
		return nil, fmt.Errorf("its index.json names %d descriptors, not one", len(idx.Manifests))
	}
	md := idx.Manifests[0]
	if md.MediaType != mediaManifest {
		return nil, fmt.Errorf("its index.json names a %q, not an image manifest (%s)", md.MediaType, mediaManifest)
	}
	if p := md.Platform; p != nil && (p.OS != "linux" || p.Architecture != arch) {
		return nil, fmt.Errorf("its index.json's descriptor gives the platform %s/%s, not linux/%s", p.OS, p.Architecture, arch)
	}
	get := func(what string, d descriptor) ([]byte, error) {
		if !digestForm.MatchString(d.Digest) {
			return nil, fmt.Errorf("the %s's digest %q is not sha256:<64 hexadecimal digits>", what, d.Digest)
		}
		b, ok := blob(d.Digest)
		if !ok {
			return nil, fmt.Errorf("the %s, blobs/sha256/%s, is not in the layout", what, strings.TrimPrefix(d.Digest, "sha256:"))
		}
		sum := sha256.Sum256(b)
		if got := "sha256:" + hex.EncodeToString(sum[:]); got != d.Digest || int64(len(b)) != d.Size {
			return nil, fmt.Errorf("the %s, blobs/sha256/%s, is %d bytes with the digest %s, and its descriptor gives %d", what, strings.TrimPrefix(d.Digest, "sha256:"), len(b), got, d.Size)
		}
		return b, nil
	}
	mb, err := get("image manifest", md)
	if err != nil {
		return nil, err
	}
	var m struct {
		MediaType string       `json:"mediaType"`
		Config    descriptor   `json:"config"`
		Layers    []descriptor `json:"layers"`
	}
	if err := json.Unmarshal(mb, &m); err != nil {
		return nil, fmt.Errorf("the image manifest is not JSON: %v", err)
	}
	if m.MediaType != "" && m.MediaType != mediaManifest {
		return nil, fmt.Errorf("the image manifest's mediaType is %q, not %s", m.MediaType, mediaManifest)
	}
	cb, err := get("configuration", m.Config)
	if err != nil {
		return nil, err
	}
	var c struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Config       struct {
			User       string   `json:"User"`
			Entrypoint []string `json:"Entrypoint"`
			Cmd        []string `json:"Cmd"`
		} `json:"config"`
	}
	if err := json.Unmarshal(cb, &c); err != nil {
		return nil, fmt.Errorf("the configuration is not an image configuration: %v", err)
	}
	if c.OS != "linux" || c.Architecture != arch {
		return nil, fmt.Errorf("the configuration gives the platform %s/%s, not linux/%s", c.OS, c.Architecture, arch)
	}
	im := &image{manifest: md.Digest, os: c.OS, arch: c.Architecture, user: c.Config.User,
		entrypoint: c.Config.Entrypoint, cmd: c.Config.Cmd, root: map[string]rootFile{}}
	if len(im.cmd) == 0 {
		im.cmd = nil
	}
	for i, l := range m.Layers {
		what := fmt.Sprintf("layer %d", i+1)
		lb, err := get(what, l)
		if err != nil {
			return nil, err
		}
		var r io.Reader = bytes.NewReader(lb)
		switch l.MediaType {
		case mediaLayer:
		case mediaLayerGzip:
			if r, err = gzip.NewReader(r); err != nil {
				return nil, fmt.Errorf("%s is not gzip: %v", what, err)
			}
		default:
			return nil, fmt.Errorf("%s is a %q, neither %s nor %s", what, l.MediaType, mediaLayer, mediaLayerGzip)
		}
		if err := apply(im.root, r); err != nil {
			return nil, fmt.Errorf("%s: %v", what, err)
		}
	}
	return im, nil
}

// apply applies a layer's tar to root, with the OCI whiteouts: a file
// .wh.<name> removes <name>, and .wh..wh..opq what its directory held.
func apply(root map[string]rootFile, r io.Reader) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("not a tar file: %v", err)
		}
		p := path.Clean("/" + strings.TrimPrefix(h.Name, "./"))
		dir, base := path.Split(p)
		switch {
		case p == "/":
			continue
		case base == ".wh..wh..opq":
			for q := range root {
				if strings.HasPrefix(q, dir) {
					delete(root, q)
				}
			}
			continue
		case strings.HasPrefix(base, ".wh."):
			gone := dir + strings.TrimPrefix(base, ".wh.")
			for q := range root {
				if q == gone || strings.HasPrefix(q, gone+"/") {
					delete(root, q)
				}
			}
			continue
		}
		f := rootFile{typeflag: h.Typeflag, mode: h.Mode & 0o7777, uid: h.Uid, gid: h.Gid}
		if h.Typeflag == tar.TypeReg {
			s := sha256.New()
			if _, err := io.Copy(s, tr); err != nil {
				return fmt.Errorf("%s: %v", p, err)
			}
			f.sha256 = hex.EncodeToString(s.Sum(nil))
		}
		root[p] = f
	}
}
