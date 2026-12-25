package launch

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// imageRuntime is the one container runtime a release's image is started
// with. The harness looks for no other: a host without it is an error that
// names it.
const imageRuntime = "docker"

// imageOptions are the options of the runtime's run command that give a
// release's image what relay-shape-oci-image has its launcher give it: no
// capability and no new privilege, a read-only root, no restart, and the
// ports from 53 up for an ordinary user in its own network namespace.
var imageOptions = []string{
	"--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
	"--restart", "no", "--sysctl", "net.ipv4.ip_unprivileged_port_start=53",
}

// imageArgs are the relay's arguments in a container of a release's image:
// container mode on the launch interface, the claim address and the
// interface the sandbox gives.
var imageArgs = target.Argv{{Words: []string{"--mode=container"}}, {Words: []string{"--claim-addr={claim}"}}, {Words: []string{"--build-if={build_if}"}}}

// images counts the images this process loaded, so that each has a name of
// its own.
var images atomic.Int64

// image loads the release's file archive into the runtime under a name of
// the harness's own, and returns the runtime's path and that name. The
// caller removes the image (removeImage).
func (a *releaseAttachment) image(ctx context.Context, archive string) (rt, name string, err error) {
	if !a.declared.Containers {
		return "", "", fmt.Errorf("%s: this harness starts a release's image in the Linux sandbox, and this host is %s", a.name, runtime.GOOS)
	}
	if rt, err = exec.LookPath(imageRuntime); err != nil {
		return "", "", fmt.Errorf("%s: starting a release's image needs %s, the one runtime the harness starts it with: install it (on Debian and Ubuntu, `sudo apt-get install docker.io`): %w", a.name, imageRuntime, err)
	}
	local, err := a.local(ctx, archive)
	if err != nil {
		return "", "", err
	}
	f, err := os.Open(local)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	n := images.Add(1)
	// The runtime's full form of the name: docker's containerd image store
	// keeps a short one as it is, under which docker run then finds nothing.
	name = fmt.Sprintf("docker.io/library/bw-conformance-image-%d-%d:%s", os.Getpid(), n, newToken()[:12])
	layout, err := loadable(f, name)
	if err != nil {
		return "", "", fmt.Errorf("%s: the image %s: %w", a.name, archive, err)
	}
	ctx, cancel := context.WithTimeout(ctx, CommandLimit)
	defer cancel()
	load := exec.CommandContext(ctx, rt, "load")
	load.Stdin = bytes.NewReader(layout)
	if out, err := load.CombinedOutput(); err != nil {
		return "", "", fmt.Errorf("%s: %s load of the image %s: %w\n%s", a.name, imageRuntime, archive, err, out)
	}
	return rt, name, nil
}

// loadable is the archive's OCI image layout as a tar file whose one image
// manifest is named name, with a manifest.json of the harness's own that
// gives the same image the same name, and nothing else of the archive: the
// runtime then loads every conforming archive, whether or not it would take
// the archive as it is, and replaces no tag of the host's with one the
// archive names. Docker reads one of the two by where it stores its images:
// its containerd image store the layout, and its classic store, the default
// before docker 29 and of many hosts, manifest.json alone, without which it
// refuses the layout. An archive whose index.json names other than one
// manifest is an error.
func loadable(r io.Reader, name string) ([]byte, error) {
	files := map[string][]byte{}
	var order []string
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("not a tar file: %w", err)
		}
		p := path.Clean(strings.TrimPrefix(h.Name, "./"))
		keep := p == "oci-layout" || p == "index.json" || path.Dir(p) == "blobs/sha256"
		if h.Typeflag != tar.TypeReg || !keep {
			continue
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		if _, dup := files[p]; !dup {
			order = append(order, p)
		}
		files[p] = b
	}
	var index map[string]any
	if err := json.Unmarshal(files["index.json"], &index); err != nil {
		return nil, fmt.Errorf("no index.json of an OCI image layout: %v", err)
	}
	manifests, _ := index["manifests"].([]any)
	if len(manifests) != 1 {
		return nil, fmt.Errorf("its index.json names %d manifests, and an archive of relay-shape-oci-image holds one", len(manifests))
	}
	m, ok := manifests[0].(map[string]any)
	if !ok {
		return nil, errors.New("its index.json's manifest is not a descriptor")
	}
	_, tag, _ := strings.Cut(strings.TrimPrefix(name, "docker.io/library/"), ":")
	m["annotations"] = map[string]any{"io.containerd.image.name": name, "org.opencontainers.image.ref.name": tag}
	b, err := json.Marshal(index)
	if err != nil {
		return nil, err
	}
	files["index.json"] = b
	digest, _ := m["digest"].(string)
	if files["manifest.json"], err = dockerManifest(files, digest, name); err != nil {
		return nil, err
	}
	order = append(order, "manifest.json")
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	for _, d := range []string{"blobs/", "blobs/sha256/"} {
		if err := tw.WriteHeader(&tar.Header{Name: d, Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
			return nil, err
		}
	}
	for _, p := range order {
		if err := tw.WriteHeader(&tar.Header{Name: p, Typeflag: tar.TypeReg, Mode: 0o444, Size: int64(len(files[p]))}); err != nil {
			return nil, err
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

// dockerManifest is docker's own manifest.json for the image whose OCI
// manifest is the layout's blob digest: its one image, under name, and the
// layout's blobs of its configuration and its layers, in their order.
func dockerManifest(files map[string][]byte, digest, name string) ([]byte, error) {
	blob := func(digest string) string {
		return "blobs/" + strings.Replace(digest, ":", "/", 1)
	}
	type descriptor struct {
		Digest string `json:"digest"`
	}
	var m struct {
		Config descriptor   `json:"config"`
		Layers []descriptor `json:"layers"`
	}
	if err := json.Unmarshal(files[blob(digest)], &m); err != nil {
		return nil, fmt.Errorf("its image manifest %q is no JSON document of the layout: %w", digest, err)
	}
	layers := make([]string, 0, len(m.Layers))
	for _, l := range m.Layers {
		layers = append(layers, blob(l.Digest))
	}
	return json.Marshal([]any{map[string]any{"Config": blob(m.Config.Digest), "RepoTags": []string{name}, "Layers": layers}})
}

// removeImage removes the image name the harness loaded. One already gone
// is not an error.
func removeImage(rt, name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), CommandLimit)
	defer cancel()
	out, err := exec.CommandContext(ctx, rt, "image", "rm", name).CombinedOutput()
	if err != nil && !strings.Contains(strings.ToLower(string(out)), "no such image") {
		return fmt.Errorf("removing the image %s: %w: %s", name, err, out)
	}
	return nil
}

func (a *releaseAttachment) StartImage(ctx context.Context, archive string) (attach.Instance, attach.Network, error) {
	rt, name, err := a.image(ctx, archive)
	if err != nil {
		return nil, nil, err
	}
	f := target.File{
		Path: a.name, Role: "relay", OS: []string{"linux"}, Launcher: "oci",
		OCI: &target.OCI{Runtime: imageRuntime, Image: name, Args: imageArgs, Env: map[string]string{"WARDEN_CLAIM_TOKEN": "{token}"}},
		// The image holds no resolver configuration the relay reads, and
		// its relay needs its token: the oci target of a relay's image.
		Relay: &target.Relay{Mode: "container", Link: "ip", AddressByLauncher: true, NoResolverConfig: true, TokenRequired: true},
	}
	sa, err := newSandboxRelay(f, imageOptions...)
	if err != nil {
		return nil, nil, errors.Join(err, removeImage(rt, name))
	}
	unload := func() error { return errors.Join(sa.Close(), removeImage(rt, name)) }
	in, err := sa.Start(ctx, attach.Params{})
	if err != nil {
		return nil, nil, errors.Join(err, unload())
	}
	n, err := sa.Network(attach.Claim)
	if err != nil {
		return nil, nil, errors.Join(err, in.Stop(), unload())
	}
	return &closing{Instance: in, close: unload}, n, nil
}

func (a *releaseAttachment) RunImage(ctx context.Context, archive string) (int, []byte, error) {
	rt, name, err := a.image(ctx, archive)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = removeImage(rt, name) }()
	container := fmt.Sprintf("bw-conformance-run-%d-%d", os.Getpid(), images.Add(1))
	args, err := target.ExpandArgv(imageArgs, map[string]string{"claim": ociClaim, "build_if": "eth0"})
	if err != nil {
		return 0, nil, err
	}
	// Not --rm: the container's state, read after it exits, says whether
	// it ran at all, which the run command's own status cannot tell from
	// the runtime's failures.
	run := append([]string{"run", "--name", container, "--network", "none", "--pull", "never"}, imageOptions...)
	cmd := exec.Command(rt, append(append(run, name), args...)...)
	var log logBuffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		return 0, nil, fmt.Errorf("%s: starting %s: %w", a.name, imageRuntime, err)
	}
	defer func() { _ = removeContainer(rt, container) }()
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	// The runtime's own start is bounded as a target's command is, and the
	// relay's refusal as RunBinary bounds a binary's.
	limit := containerLimit + RefuseLimit
	select {
	case <-done:
	case <-time.After(limit):
		_ = removeContainer(rt, container)
		<-done
		return 0, log.Bytes(), fmt.Errorf("it did not exit within %s; it was removed", limit)
	case <-ctx.Done():
		_ = removeContainer(rt, container)
		<-done
		return 0, log.Bytes(), ctx.Err()
	}
	ictx, cancel := context.WithTimeout(context.Background(), CommandLimit)
	defer cancel()
	out, err := exec.CommandContext(ictx, rt, "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", container).CombinedOutput()
	status, code, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	if err != nil || status != "exited" {
		return 0, log.Bytes(), fmt.Errorf("%s: the container of the image %s never ran: %s inspect: %v %s\n%s", a.name, archive, imageRuntime, err, out, log.Bytes())
	}
	n, err := strconv.Atoi(code)
	if err != nil {
		return 0, log.Bytes(), fmt.Errorf("%s inspect gives the exit code %q: %w", imageRuntime, code, err)
	}
	return n, log.Bytes(), nil
}
