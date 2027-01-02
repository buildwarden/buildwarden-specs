package target

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The disk collector's and the Go relay's target files as the format has
// them, which the error cases below each break in one way.
const (
	collectorDisk = `
role = "collector"
os = ["linux", "darwin", "windows"]
launcher = "exec"

[exec]
argv = ["../../dist/conformance/collector", "--relay", "{claim}", "--dir", "{out}",
        ["--context", "{context}"], ["--script", "{script}"], "--capture", "{capture}"]
env = { WARDEN_CLAIM_TOKEN = "{token}" }
pass_env = ["PATH", "SYSTEMROOT"]

[collector]
attachment = "claims"
forms = { no_script = true, no_context = true }
read_back = { dir = "{out}" }
`
	relayHost = `
role = "relay"
os = ["linux"]
launcher = "exec"

[exec]
argv = ["relay", "-mode", "host", "-claim-addr", "{claim}"]
env = { WARDEN_CLAIM_TOKEN = "{token}" }

[relay]
mode = "host"
link = "frames"
build_link = { prefix = "192.0.2.0/30", relay = "192.0.2.1", guest = "192.0.2.2" }
`
	relayExternal = `
role = "relay"
os = ["linux"]
launcher = "external"

[external]
claim = "127.0.0.1:8301"
token = "secret"
upstream = "198.51.100.1"

[relay]
mode = "vm"
link = "ip"
build_link = { prefix = "192.0.2.0/30", relay = "192.0.2.1", guest = "192.0.2.2" }
`
	relayQEMU = `
role = "relay"
os = ["linux"]
launcher = "qemu"

[qemu]
binary = "qemu-system-x86_64"
machine = "q35"
kernel = "appliance/vmlinuz"
initrd = "appliance/initramfs"
memory_mib = 256
append = "console=ttyS0 warden.nat_ip={upstream_addr} warden.nat_prefix={upstream_prefix} warden.nat_gw={upstream_gw} warden.claim_token={token}"
ready = '^relay: listening'

[relay]
mode = "vm"
link = "ip"
build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }
pre_claim_address = false
no_resolver_config = true
token_required = true
`
	relayVZ = `
role = "relay"
os = ["darwin"]
launcher = "vz"

[vz]
runner = "bin/vzrun"
kernel = "appliance/vmlinuz"
initrd = "appliance/initramfs"
memory_mib = 512
append = "console=hvc0 warden.nat_ip={upstream_addr} warden.nat_prefix={upstream_prefix} warden.nat_gw={upstream_gw} warden.claim_token={token}"
ready = '^relay: listening'

[relay]
mode = "vm"
link = "frames"
kernel_interface = true
build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }
pre_claim_address = false
no_resolver_config = true
token_required = true
`
	relayFirecracker = `
role = "relay"
os = ["linux"]
launcher = "firecracker"

[firecracker]
binary = "bin/firecracker"
kernel = "appliance/vmlinuz"
initrd = "appliance/initramfs"
memory_mib = 512
append = "console=ttyS0 reboot=k warden.nat_ip={upstream_addr} warden.nat_prefix={upstream_prefix} warden.nat_gw={upstream_gw} warden.claim_token={token}"
ready = '^relay: listening'

[relay]
mode = "vm"
link = "ip"
build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }
pre_claim_address = false
no_resolver_config = true
token_required = true
`
	releaseDir = `
role = "release"

[release]
source = "dist/relay"
`
	registryDir = `
role = "registry"

[registry]
base = "public"
`
	clientFull = `
role = "client"
os = ["linux", "darwin", "windows"]

[client]
fetch = ["bin/warden", "driver", "install", "{name}"]
fetch_version = ["bin/warden", "driver", "install", "{name}@{version}"]
env = { REGISTRIES = "{registries}", DRIVERS = "{dir}", CA = "{ca}" }
pass_env = ["PATH"]
separator = ","
spec_version = [1, 2]
prerelease = true
timeout = "30s"
`

	executorFull = `
name = "my-agent"
role = "executor"
os = ["linux"]

[executor]
binary = "dist/agent"
runtime = "docker"
`
)

// clientTable is clientFull's own table, as it is decoded.
func clientTable() *Client {
	sep := ","
	return &Client{
		Fetch:        []string{"bin/warden", "driver", "install", "{name}"},
		FetchVersion: []string{"bin/warden", "driver", "install", "{name}@{version}"},
		Env:          map[string]string{"REGISTRIES": "{registries}", "DRIVERS": "{dir}", "CA": "{ca}"},
		PassEnv:      []string{"PATH"},
		Separator:    &sep, SpecVersion: []int{1, 2}, Prerelease: true, Timeout: "30s",
	}
}

func TestParse(t *testing.T) {
	tests := []struct {
		name string
		text string
		want Declared
	}{
		{
			name: "the disk collector",
			text: collectorDisk,
			want: Declared{
				Role: "collector", Launcher: "exec", Attachment: "claims",
				Forms: Forms{NoScript: true, NoContext: true}, Capture: true, ReadBack: true, FreshInstances: true,
			},
		},
		{
			name: "a host-mode relay",
			text: relayHost,
			want: Declared{
				Role: "relay", Launcher: "exec", Mode: "host", Link: "frames",
				BuildLink:      &BuildLink{Prefix: "192.0.2.0/30", Relay: "192.0.2.1", Guest: "192.0.2.2"},
				ResolverConfig: true, ClaimToken: true, NoClaimToken: true, FreshInstances: true,
			},
		},
		{
			name: "a relay whose token is a required argument",
			text: strings.Replace(relayHost, `"{claim}"]`, `"{claim}", "-token", "{token}"]`, 1),
			want: Declared{
				Role: "relay", Launcher: "exec", Mode: "host", Link: "frames",
				BuildLink:      &BuildLink{Prefix: "192.0.2.0/30", Relay: "192.0.2.1", Guest: "192.0.2.2"},
				ResolverConfig: true, ClaimToken: true, FreshInstances: true,
			},
		},
		{
			name: "a host-mode relay started with a segment",
			text: relayHost + `segment = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }
`,
			want: Declared{
				Role: "relay", Launcher: "exec", Mode: "host", Link: "frames",
				BuildLink:      &BuildLink{Prefix: "192.0.2.0/30", Relay: "192.0.2.1", Guest: "192.0.2.2"},
				Segment:        &BuildLink{Prefix: "10.100.0.0/30", Relay: "10.100.0.1", Guest: "10.100.0.2"},
				ResolverConfig: true, ClaimToken: true, NoClaimToken: true, FreshInstances: true,
			},
		},
		{
			name: "an external relay",
			text: relayExternal,
			want: Declared{
				Role: "relay", Launcher: "external", Mode: "vm", Link: "ip",
				BuildLink:  &BuildLink{Prefix: "192.0.2.0/30", Relay: "192.0.2.1", Guest: "192.0.2.2"},
				ClaimToken: true,
			},
		},
		{
			name: "an external relay asked for on demand, with its address assigned",
			text: `role = "relay"
os = ["linux"]
launcher = "external"
[external]
request = ["new-relay", "--json"]
address = "203.0.113.7"
upstream = "198.51.100.1"
[relay]
mode = "container"
link = "ip"
address_by_launcher = true
`,
			want: Declared{
				Role: "relay", Launcher: "external", Mode: "container", Link: "ip",
				AddressByLauncher: true, Address: "203.0.113.7", NoClaimToken: true, FreshInstances: true,
			},
		},
		{
			name: "an oci relay",
			text: `role = "relay"
os = ["linux"]
launcher = "oci"
[oci]
runtime = "docker"
image = "buildwarden-relay:conformance"
env = { WARDEN_CLAIM_TOKEN = "{token}" }
[relay]
mode = "container"
link = "ip"
address_by_launcher = true
`,
			want: Declared{
				Role: "relay", Launcher: "oci", Mode: "container", Link: "ip", AddressByLauncher: true,
				ResolverConfig: true, ClaimToken: true, NoClaimToken: true, FreshInstances: true,
			},
		},
		{
			name: "a relay that reads no resolver configuration and requires its token",
			text: `role = "relay"
os = ["linux"]
launcher = "exec"
[exec]
argv = ["relay", "--mode=vm", "--claim-addr={claim}", "--build-if={build_if}"]
env = { WARDEN_CLAIM_TOKEN = "{token}" }
[relay]
mode = "vm"
link = "ip"
build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }
no_resolver_config = true
token_required = true
`,
			want: Declared{
				Role: "relay", Launcher: "exec", Mode: "vm", Link: "ip",
				BuildLink:        &BuildLink{Prefix: "10.100.0.0/30", Relay: "10.100.0.1", Guest: "10.100.0.2"},
				NoResolverConfig: true, ClaimToken: true, FreshInstances: true,
			},
		},
		{
			name: "an external relay that reads no resolver configuration",
			text: relayExternal + "no_resolver_config = true\n",
			want: Declared{
				Role: "relay", Launcher: "external", Mode: "vm", Link: "ip",
				BuildLink:        &BuildLink{Prefix: "192.0.2.0/30", Relay: "192.0.2.1", Guest: "192.0.2.2"},
				NoResolverConfig: true, ClaimToken: true,
			},
		},
		{
			name: "a qemu relay",
			text: relayQEMU,
			want: Declared{
				Role: "relay", Launcher: "qemu", Mode: "vm", Link: "ip",
				BuildLink:        &BuildLink{Prefix: "10.100.0.0/30", Relay: "10.100.0.1", Guest: "10.100.0.2"},
				NoResolverConfig: true, ClaimToken: true, NoPreClaimAddress: true, FreshInstances: true,
			},
		},
		{
			name: "a qemu relay on frames, with every key of its own",
			text: strings.NewReplacer(`link = "ip"`, `link = "frames"`,
				"memory_mib = 256", "memory_mib = 256\ninitrd_addr = 0x48000000",
				"console=ttyS0", "mask={upstream_mask} mac={build_mac}").Replace(relayQEMU),
			want: Declared{
				Role: "relay", Launcher: "qemu", Mode: "vm", Link: "frames",
				BuildLink:        &BuildLink{Prefix: "10.100.0.0/30", Relay: "10.100.0.1", Guest: "10.100.0.2"},
				NoResolverConfig: true, ClaimToken: true, NoPreClaimAddress: true, FreshInstances: true,
			},
		},
		{
			name: "a qemu relay on frames that serves its kernel's interface",
			text: strings.Replace(relayQEMU, `link = "ip"`, "link = \"frames\"\nkernel_interface = true", 1),
			want: Declared{
				Role: "relay", Launcher: "qemu", Mode: "vm", Link: "frames",
				BuildLink:        &BuildLink{Prefix: "10.100.0.0/30", Relay: "10.100.0.1", Guest: "10.100.0.2"},
				NoResolverConfig: true, ClaimToken: true, NoPreClaimAddress: true, KernelInterface: true, FreshInstances: true,
			},
		},
		{
			name: "a firecracker relay",
			text: relayFirecracker,
			want: Declared{
				Role: "relay", Launcher: "firecracker", Mode: "vm", Link: "ip",
				BuildLink:        &BuildLink{Prefix: "10.100.0.0/30", Relay: "10.100.0.1", Guest: "10.100.0.2"},
				NoResolverConfig: true, ClaimToken: true, NoPreClaimAddress: true, FreshInstances: true,
			},
		},
		{
			name: "a vz relay",
			text: relayVZ,
			want: Declared{
				Role: "relay", Launcher: "vz", Mode: "vm", Link: "frames",
				BuildLink:        &BuildLink{Prefix: "10.100.0.0/30", Relay: "10.100.0.1", Guest: "10.100.0.2"},
				NoResolverConfig: true, ClaimToken: true, NoPreClaimAddress: true, KernelInterface: true, FreshInstances: true,
			},
		},
		{
			name: "an exec relay whose build interface holds no address before the claim",
			text: `role = "relay"
os = ["linux"]
launcher = "exec"
[exec]
argv = ["relay", "--mode=vm", "--claim-addr={claim}", "--build-if={build_if}"]
[relay]
mode = "vm"
link = "ip"
build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }
pre_claim_address = false
`,
			want: Declared{
				Role: "relay", Launcher: "exec", Mode: "vm", Link: "ip",
				BuildLink:      &BuildLink{Prefix: "10.100.0.0/30", Relay: "10.100.0.1", Guest: "10.100.0.2"},
				ResolverConfig: true, NoClaimToken: true, NoPreClaimAddress: true, FreshInstances: true,
			},
		},
		{
			name: "a vm-mode relay that declares its pre-claim address",
			text: relayExternal + "pre_claim_address = true\n",
			want: Declared{
				Role: "relay", Launcher: "external", Mode: "vm", Link: "ip",
				BuildLink:  &BuildLink{Prefix: "192.0.2.0/30", Relay: "192.0.2.1", Guest: "192.0.2.2"},
				ClaimToken: true,
			},
		},
		{
			name: "a release at a path",
			text: releaseDir,
			want: Declared{Role: "release", FreshInstances: true},
		},
		{
			name: "a release at an https URL",
			text: strings.Replace(releaseDir, `"dist/relay"`, `"https://releases.example/relay/v1/"`, 1),
			want: Declared{Role: "release", FreshInstances: true},
		},
		{
			name: "a registry in a directory",
			text: registryDir,
			want: Declared{Role: "registry", FreshInstances: true},
		},
		{
			name: "a registry at an https URL",
			text: strings.Replace(registryDir, `"public"`, `"https://drivers.example/v1/"`, 1),
			want: Declared{Role: "registry", FreshInstances: true},
		},
		{
			name: "a client",
			text: clientFull,
			want: Declared{Role: "client", Launcher: "exec", Client: clientTable(), FreshInstances: true},
		},
		{
			// Each default: one registry, a released client, no timeout, and
			// an environment of nothing.
			name: "a client that declares no more than it must",
			text: `role = "client"
os = ["linux"]
[client]
fetch = ["c", "{registries}", "{dir}", "{ca}", "{name}"]
fetch_version = ["c", "{registries}", "{dir}", "{ca}", "{name}", "{version}"]
spec_version = [1]
`,
			want: Declared{Role: "client", Launcher: "exec", FreshInstances: true, Client: &Client{
				Fetch:        []string{"c", "{registries}", "{dir}", "{ca}", "{name}"},
				FetchVersion: []string{"c", "{registries}", "{dir}", "{ca}", "{name}", "{version}"},
				SpecVersion:  []int{1},
			}},
		},
		{
			// Its launcher is the runtime of its guests.
			name: "an executor",
			text: executorFull,
			want: Declared{Role: "executor", Launcher: "docker", FreshInstances: true},
		},
		{
			name: "a collector that listens",
			text: `role = "collector"
os = ["linux"]
launcher = "external"
[external]
url = "https://collector.example/"
session_token = ["new-session"]
[collector]
attachment = "listens"
`,
			want: Declared{Role: "collector", Launcher: "external", Attachment: "listens"},
		},
		{
			name: "a collector with a read-back command and literal braces",
			text: `role = "collector"
os = ["windows"]
launcher = "exec"
[exec]
argv = ["c.exe", "--relay={claim}", "--context", "{context}", "--script", "{script}", "--json={{}}"]
[collector]
attachment = "claims"
read_back = { argv = ["export", "{out}", "{dir}"] }
`,
			want: Declared{Role: "collector", Launcher: "exec", Attachment: "claims", ReadBack: true, FreshInstances: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := Parse("t.toml", tt.text)
			if err != nil {
				t.Fatal(err)
			}
			if got := f.Declared(); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Declared() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestName: any target may have a name, and one without has none, so that a
// report calls it by its file.
func TestName(t *testing.T) {
	for text, want := range map[string]string{executorFull: "my-agent", "name = \"ours\"\n" + clientFull: "ours", clientFull: ""} {
		f, err := Parse("t.toml", text)
		if err != nil {
			t.Fatal(err)
		}
		if f.Name != want {
			t.Errorf("Name = %q, want %q", f.Name, want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name    string
		text    string
		wantErr string
	}{
		{name: "not TOML", text: "role = relay\n", wantErr: "target file t.toml: toml:"},
		// The roles named are every one the harness knows, executor now
		// among them.
		{name: "no role", text: "", wantErr: "role is missing; it is one of relay, collector, release, registry, client, executor"},
		{name: "unknown role", text: `role = "driver"`, wantErr: `role "driver" is not one this harness knows (relay, collector, release, registry, client, executor)`},
		{name: "a release without [release]", text: `role = "release"`, wantErr: "a release target needs the table [release]"},
		{name: "a release without a source", text: "role = \"release\"\n[release]\n", wantErr: "release.source is missing"},
		{name: "a release at an http URL", text: strings.Replace(releaseDir, `"dist/relay"`, `"http://releases.example/relay/"`, 1), wantErr: `release.source "http://releases.example/relay/" is a URL that is not https`},
		{name: "a release with os", text: "os = [\"linux\"]\n" + releaseDir, wantErr: "a release target has no os"},
		{name: "a release with a launcher", text: "launcher = \"exec\"\n" + releaseDir, wantErr: "a release target has no launcher"},
		{name: "a release with [relay]", text: releaseDir + "[relay]\nmode = \"host\"\n", wantErr: "the tables [relay] and [collector] are for a running component"},
		{name: "a release naming a digest", text: releaseDir + "sha256 = \"00\"\n", wantErr: `key "release.sha256" is not one the target-file format names`},
		{name: "a registry without [registry]", text: `role = "registry"`, wantErr: "registry.base is missing"},
		{name: "a registry without a base", text: "role = \"registry\"\n[registry]\n", wantErr: "registry.base is missing"},
		{name: "a registry at an http URL", text: strings.Replace(registryDir, `"public"`, `"http://drivers.example/"`, 1), wantErr: `registry.base "http://drivers.example/" is a URL that is not https`},
		{name: "a registry at a URL with a query", text: strings.Replace(registryDir, `"public"`, `"https://drivers.example/?v=1"`, 1), wantErr: "has a query or a fragment"},
		{name: "a registry at a URL with a fragment", text: strings.Replace(registryDir, `"public"`, `"https://drivers.example/#v1"`, 1), wantErr: "has a query or a fragment"},
		{name: "a registry with os", text: "os = [\"linux\"]\n" + registryDir, wantErr: "a registry target has no os"},
		{name: "a registry with a launcher", text: "launcher = \"exec\"\n" + registryDir, wantErr: "a registry target has no launcher"},
		{name: "a registry with [collector]", text: registryDir + "[collector]\nattachment = \"claims\"\n", wantErr: "the tables [relay] and [collector] are for a running component, and this target's role is registry"},
		{name: "a registry with a key the format does not name", text: registryDir + "roots = \"ca.pem\"\n", wantErr: `key "registry.roots" is not one the target-file format names`},
		{name: "a relay with [registry]", text: relayHost + "[registry]\nbase = \"x\"\n", wantErr: "the table [registry] is for a registry target, and this target's role is relay"},
		{name: "a client without [client]", text: "role = \"client\"\nos = [\"linux\"]\n", wantErr: "a client target needs the table [client]"},
		{name: "a client without os", text: strings.Replace(clientFull, "os = [", "#", 1), wantErr: "os is missing"},
		{name: "a client with a launcher", text: "launcher = \"exec\"\n" + clientFull, wantErr: "a client target has no launcher"},
		{name: "a client with [registry]", text: clientFull + "[registry]\nbase = \"x\"\n", wantErr: "the table [registry] is for a registry target, and this target's role is client"},
		{name: "a client without fetch", text: strings.Replace(clientFull, "fetch = [", "#", 1), wantErr: "client.fetch is missing"},
		{name: "a client without fetch_version", text: strings.Replace(clientFull, "fetch_version = [", "#", 1), wantErr: "client.fetch_version is missing"},
		{name: "a client whose program is a placeholder", text: strings.Replace(clientFull, `"bin/warden"`, `"{dir}"`, 1), wantErr: "client.fetch: its first element is the program, a plain string"},
		{name: "a client that is not told the driver", text: strings.Replace(clientFull, `"{name}"]`, `"x"]`, 1), wantErr: "target file t.toml: [client] fetch and env hold no {name}"},
		{name: "a client that is not told the version", text: strings.Replace(clientFull, `@{version}`, ``, 1), wantErr: "[client] fetch_version and env hold no {version}"},
		{name: "a client that is not told the registries", text: strings.Replace(clientFull, `"{registries}"`, `"x"`, 1), wantErr: "[client] fetch and env hold no {registries}"},
		{name: "a client that is not told the directory", text: strings.Replace(clientFull, `"{dir}"`, `"x"`, 1), wantErr: "[client] fetch and env hold no {dir}"},
		{name: "a client that is not told the authority", text: strings.Replace(clientFull, `"{ca}"`, `"x"`, 1), wantErr: "[client] fetch and env hold no {ca}"},
		{name: "a client told the authority by one command alone", text: strings.Replace(strings.Replace(clientFull, `"{ca}"`, `"x"`, 1), `"{name}"]`, `"{name}", "{ca}"]`, 1), wantErr: "[client] fetch_version and env hold no {ca}"},
		{name: "a client whose fetch holds {version}", text: strings.Replace(clientFull, `"{name}"]`, `"{name}@{version}"]`, 1), wantErr: "client.fetch: {version} is not a placeholder here"},
		{name: "a client whose env holds {version}", text: strings.Replace(clientFull, `"{ca}"`, `"{ca}{version}"`, 1), wantErr: "client.env.CA: {version} is not a placeholder here"},
		{name: "a client with an empty separator", text: strings.Replace(clientFull, `separator = ","`, `separator = ""`, 1), wantErr: "client.separator is empty"},
		{name: "a client without spec_version", text: strings.Replace(clientFull, "spec_version = [1, 2]", "", 1), wantErr: "client.spec_version is missing"},
		{name: "a client with a spec_version twice", text: strings.Replace(clientFull, "[1, 2]", "[1, 1]", 1), wantErr: "client.spec_version holds 1: it lists positive integers, each once"},
		{name: "a client with a timeout of no unit", text: strings.Replace(clientFull, `"30s"`, `"30"`, 1), wantErr: `client.timeout "30" is not a duration above zero`},
		{name: "a client with a timeout of a case's limit", text: strings.Replace(clientFull, `"30s"`, `"2m0s"`, 1), wantErr: "target file t.toml: [client] timeout 2m0s is not below a case's limit of 2m0s"},
		{name: "a client with a key the format does not name", text: clientFull + "registries = [\"x\"]\n", wantErr: `key "client.registries" is not one the target-file format names`},
		{name: "an executor without [executor]", text: "role = \"executor\"\nos = [\"linux\"]\n", wantErr: "an executor target needs the table [executor]"},
		{name: "an executor without a binary", text: strings.Replace(executorFull, `binary = "dist/agent"`, "", 1), wantErr: "executor.binary is missing"},
		{name: "an executor without a runtime", text: strings.Replace(executorFull, `runtime = "docker"`, "", 1), wantErr: "executor.runtime is missing: an executor target names the container runtime that runs its guests, and the harness has no default"},
		{name: "an executor without os", text: strings.Replace(executorFull, `os = ["linux"]`, "", 1), wantErr: "os is missing"},
		{name: "an executor for more than Linux", text: strings.Replace(executorFull, `["linux"]`, `["linux", "darwin"]`, 1), wantErr: `an executor's os is ["linux"] alone`},
		{name: "an executor with a launcher", text: "launcher = \"exec\"\n" + executorFull, wantErr: "an executor target has no launcher"},
		{name: "an executor with [relay]", text: executorFull + "[relay]\nmode = \"host\"\n", wantErr: "the tables [relay] and [collector] are for a running component, and this target's role is executor"},
		{name: "a relay with [executor]", text: relayHost + "[executor]\nbinary = \"x\"\n", wantErr: "the table [executor] is for an executor target, and this target's role is relay"},
		{name: "an executor with a key the format does not name", text: executorFull + "image = \"x\"\n", wantErr: `key "executor.image" is not one the target-file format names`},
		{name: "a relay with [release]", text: relayHost + "[release]\nsource = \"x\"\n", wantErr: "the table [release] is for a release target, and this target's role is relay"},
		{name: "role of the wrong type", text: "role = 1\n", wantErr: "target file t.toml: toml:"},
		{name: "a version", text: "version = \"v0.1.0\"\n" + collectorDisk, wantErr: `key "version": a target file names no specification and no version`},
		{name: "a relay's version", text: strings.Replace(relayHost, "[relay]\n", "[relay]\nversion = \"v1\"\n", 1), wantErr: `key "relay.version": a target file names no specification and no version`},
		{name: "a specification", text: "specification = \"relay-claim\"\n" + collectorDisk, wantErr: `key "specification": a target file names no specification and no version`},
		{name: "an unknown key", text: strings.Replace(collectorDisk, "pass_env", "passenv", 1), wantErr: `key "exec.passenv" is not one the target-file format names`},
		{name: "no os", text: strings.Replace(collectorDisk, `os = ["linux", "darwin", "windows"]`, "", 1), wantErr: "os is missing"},
		{name: "an unknown os", text: strings.Replace(collectorDisk, `"darwin"`, `"plan9"`, 1), wantErr: `os "plan9" is not one this harness knows (linux, darwin, windows)`},
		{name: "an os twice", text: strings.Replace(collectorDisk, `"darwin"`, `"linux"`, 1), wantErr: `os names "linux" twice`},
		// The launchers named are every one the harness knows, firecracker
		// now among them.
		{name: "no launcher", text: strings.Replace(collectorDisk, `launcher = "exec"`, "", 1), wantErr: "launcher is missing; it is one of exec, oci, qemu, vz, firecracker, external"},
		{name: "an unknown launcher", text: strings.Replace(collectorDisk, `launcher = "exec"`, `launcher = "vm-image"`, 1), wantErr: `launcher "vm-image" is not one this harness knows (exec, oci, qemu, vz, firecracker, external)`},
		{name: "a launcher without its table", text: relayHost[:strings.Index(relayHost, "[exec]")] + relayHost[strings.Index(relayHost, "[relay]"):], wantErr: `launcher "exec" needs the table [exec]`},
		{name: "another launcher's table", text: relayHost + "[oci]\nimage = \"x\"\n", wantErr: `the table [oci] is for launcher "oci", and this target's launcher is "exec"`},
		{name: "a relay without [relay]", text: relayHost[:strings.Index(relayHost, "[relay]")], wantErr: "a relay target needs the table [relay]"},
		{name: "a relay with [collector]", text: relayHost + "[collector]\nattachment = \"claims\"\n", wantErr: "the table [collector] is for a collector target"},
		{name: "a collector with [relay]", text: collectorDisk + "[relay]\nmode = \"host\"\n", wantErr: "the table [relay] is for a relay target"},
		{name: "a collector without [collector]", text: collectorDisk[:strings.Index(collectorDisk, "[collector]")], wantErr: "a collector target needs the table [collector]"},
		{name: "no mode", text: strings.Replace(relayHost, `mode = "host"`, "", 1), wantErr: "relay.mode is missing; it is one of host, vm, container"},
		{name: "an unknown mode", text: strings.Replace(relayHost, `mode = "host"`, `mode = "bare"`, 1), wantErr: `relay.mode "bare" is not one this harness knows`},
		{name: "an unknown link", text: strings.Replace(relayHost, `link = "frames"`, `link = "vsock"`, 1), wantErr: `relay.link "vsock" is not one this harness knows (frames, ip)`},
		{name: "neither build_link nor address_by_launcher", text: relayHost[:strings.Index(relayHost, "build_link")], wantErr: "[relay] needs the table build_link"},
		{name: "both build_link and address_by_launcher", text: relayHost + "address_by_launcher = true\n", wantErr: "[relay] has both build_link and address_by_launcher"},
		{name: "a build_link prefix that is not one", text: strings.Replace(relayHost, `"192.0.2.0/30"`, `"192.0.2.0"`, 1), wantErr: `relay.build_link.prefix "192.0.2.0" is not a network in CIDR form`},
		{name: "a build_link address that is not one", text: strings.Replace(relayHost, `guest = "192.0.2.2"`, `guest = "guest"`, 1), wantErr: `relay.build_link.guest "guest" is not an IP address`},
		{name: "a build_link address outside the prefix", text: strings.Replace(relayHost, `relay = "192.0.2.1"`, `relay = "192.0.2.9"`, 1), wantErr: "relay.build_link.relay 192.0.2.9 is not inside prefix 192.0.2.0/30"},
		{name: "a segment prefix that is not one", text: relayHost + "segment = { prefix = \"10.100.0.0\", relay = \"10.100.0.1\", guest = \"10.100.0.2\" }\n", wantErr: `relay.segment.prefix "10.100.0.0" is not a network in CIDR form`},
		{name: "a segment address that is not one", text: relayHost + "segment = { prefix = \"10.100.0.0/30\", relay = \"relay\", guest = \"10.100.0.2\" }\n", wantErr: `relay.segment.relay "relay" is not an IP address`},
		{name: "a segment address outside the prefix", text: relayHost + "segment = { prefix = \"10.100.0.0/30\", relay = \"10.100.0.1\", guest = \"10.100.0.9\" }\n", wantErr: "relay.segment.guest 10.100.0.9 is not inside prefix 10.100.0.0/30"},
		{name: "a segment without a guest", text: relayHost + "segment = { prefix = \"10.100.0.0/30\", relay = \"10.100.0.1\" }\n", wantErr: "relay.segment.guest is missing"},
		{name: "a segment in vm mode", text: relayExternal + "segment = { prefix = \"10.100.0.0/30\", relay = \"10.100.0.1\", guest = \"10.100.0.2\" }\n", wantErr: `relay.segment is a host-mode relay's, and this relay's mode is "vm"`},
		{name: "kernel_interface on an ip link", text: strings.Replace(relayQEMU, `link = "ip"`, "link = \"ip\"\nkernel_interface = true", 1), wantErr: `relay.kernel_interface = true is for a relay on a "frames" link whose own kernel reads the frames, and this relay's relay.link is "ip"`},
		{name: "pre_claim_address in host mode", text: relayHost + "pre_claim_address = false\n", wantErr: `relay.pre_claim_address is a vm-mode relay's, and this relay's mode is "host"`},
		{name: "pre_claim_address with no build_link", text: strings.Replace(relayExternal, `build_link = { prefix = "192.0.2.0/30", relay = "192.0.2.1", guest = "192.0.2.2" }`, "address_by_launcher = true\npre_claim_address = false", 1), wantErr: "relay.pre_claim_address = false is for a relay on an \"ip\" link with a build_link"},
		{name: "a qemu relay without [qemu]", text: relayQEMU[:strings.Index(relayQEMU, "[qemu]")] + relayQEMU[strings.Index(relayQEMU, "[relay]"):], wantErr: `launcher "qemu" needs the table [qemu]`},
		{name: "a qemu relay without a machine", text: strings.Replace(relayQEMU, `machine = "q35"`, "", 1), wantErr: "qemu.machine is missing; every key of [qemu] is required, with no default"},
		{name: "a qemu relay without a ready pattern", text: strings.Replace(relayQEMU, `ready = '^relay: listening'`, "", 1), wantErr: "qemu.ready is missing"},
		{name: "a qemu relay without memory", text: strings.Replace(relayQEMU, "memory_mib = 256", "", 1), wantErr: "qemu.memory_mib is missing"},
		{name: "a qemu relay with no memory", text: strings.Replace(relayQEMU, "memory_mib = 256", "memory_mib = 0", 1), wantErr: "qemu.memory_mib is missing"},
		{name: "a qemu relay with an unknown key", text: strings.Replace(relayQEMU, "memory_mib = 256", "memory_mib = 256\ncpu = \"max\"", 1), wantErr: `key "qemu.cpu" is not one the target-file format names`},
		{name: "a qemu relay given {claim}", text: strings.Replace(relayQEMU, "console=ttyS0", "console=ttyS0 claim={claim}", 1), wantErr: "qemu.append holds {claim}, which a qemu relay's init sets itself"},
		{name: "a qemu relay given {build_if}", text: strings.Replace(relayQEMU, "console=ttyS0", "console=ttyS0 if={build_if}", 1), wantErr: "qemu.append holds {build_if}"},
		{name: "a qemu relay given an unknown placeholder", text: strings.Replace(relayQEMU, "console=ttyS0", "console={tty}", 1), wantErr: "qemu.append: {tty} is not a placeholder here, which takes {token}, {upstream_addr}, {upstream_prefix}, {upstream_mask}, {upstream_gw}, {build_mac}"},
		{name: "a qemu relay with a bad ready pattern", text: strings.Replace(relayQEMU, `'^relay: listening'`, `'(relay'`, 1), wantErr: `qemu.ready "(relay" is not a regular expression`},
		{name: "a qemu binary with a placeholder", text: strings.Replace(relayQEMU, `"qemu-system-x86_64"`, `"{token}"`, 1), wantErr: "qemu.binary: {token} is not a placeholder here, which takes none"},
		{name: "a qemu relay on frames with a pre-claim address", text: strings.Replace(strings.Replace(relayQEMU, `link = "ip"`, `link = "frames"`, 1), "pre_claim_address = false\n", "", 1), wantErr: "a qemu relay declares relay.pre_claim_address = false"},
		{name: "an exec relay on frames with no pre-claim address", text: strings.Replace(relayHost, `mode = "host"`, `mode = "vm"`, 1) + "pre_claim_address = false\n", wantErr: `relay.pre_claim_address = false is for a relay on an "ip" link`},
		{name: "a qemu relay whose initrd_addr is no address", text: strings.Replace(relayQEMU, "memory_mib = 256", "memory_mib = 256\ninitrd_addr = 0", 1), wantErr: "qemu.initrd_addr 0 is not a guest address"},
		{name: "a qemu relay with its address by the launcher", text: strings.Replace(strings.Replace(relayQEMU, `build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }`, "address_by_launcher = true", 1), "pre_claim_address = false\n", "", 1), wantErr: "a qemu relay needs relay.build_link"},
		{name: "a qemu relay with a pre-claim address", text: strings.Replace(relayQEMU, "pre_claim_address = false\n", "", 1), wantErr: "a qemu relay declares relay.pre_claim_address = false"},
		{name: "a qemu relay with a resolver configuration", text: strings.Replace(relayQEMU, "no_resolver_config = true\n", "", 1), wantErr: "a qemu relay declares relay.no_resolver_config = true"},
		{name: "a qemu relay that requires a token it is not given", text: strings.Replace(relayQEMU, " warden.claim_token={token}", "", 1), wantErr: "qemu.append holds no {token}"},
		{name: "no argv", text: strings.Replace(relayHost, `argv = ["relay", "-mode", "host", "-claim-addr", "{claim}"]`, "", 1), wantErr: "exec.argv is missing"},
		{name: "a program that is a placeholder", text: strings.Replace(relayHost, `["relay",`, `["{claim}",`, 1), wantErr: "exec.argv: its first element is the program, a plain string"},
		{name: "a program that is a group", text: strings.Replace(relayHost, `["relay",`, `[["relay", "{token}"],`, 1), wantErr: "exec.argv: its first element is the program, a plain string"},
		{name: "a command line that is not an array", text: strings.Replace(relayHost, `argv = [`, `argv = "relay" #`, 1), wantErr: "a command line is an array of strings and of arrays of strings"},
		{name: "a command line holding a number", text: strings.Replace(relayHost, `"host", "-claim-addr"`, `"host", 4, "-claim-addr"`, 1), wantErr: "element 4 of a command line is a int64"},
		{name: "a group holding a number", text: strings.Replace(relayHost, `"-claim-addr", "{claim}"]`, `["-claim-addr", 1]]`, 1), wantErr: "element 4 of a command line: an optional group holds strings only"},
		{name: "an empty group", text: strings.Replace(relayHost, `"{claim}"]`, `"{claim}", []]`, 1), wantErr: "exec.argv: element 6 is an empty optional group"},
		{name: "a group with no placeholder", text: strings.Replace(relayHost, `"{claim}"]`, `"{claim}", ["-v"]]`, 1), wantErr: "exec.argv: element 6 is an optional group with no placeholder"},
		{name: "an unknown placeholder", text: strings.Replace(relayHost, `"{claim}"]`, `"{claim}", "{out}"]`, 1), wantErr: "exec.argv: {out} is not a placeholder here, which takes {claim}, {token}"},
		{name: "a placeholder that is not a name", text: strings.Replace(relayHost, `"{claim}"]`, `"{Claim}"]`, 1), wantErr: `exec.argv: "{Claim}" holds {Claim}, which is not a placeholder name`},
		{name: "a brace left open", text: strings.Replace(relayHost, `"{claim}"]`, `"{claim"]`, 1), wantErr: `exec.argv: "{claim" has a { with no }; write {{ for a literal {`},
		{name: "a brace never opened", text: strings.Replace(relayHost, `"{claim}"]`, `"claim}"]`, 1), wantErr: `exec.argv: "claim}" has a } with no {; write }} for a literal }`},
		{name: "an unknown placeholder in env", text: strings.Replace(relayHost, `"{token}"`, `"{script}"`, 1), wantErr: "exec.env.WARDEN_CLAIM_TOKEN: {script} is not a placeholder here"},
		{name: "an env name that is not one", text: strings.Replace(relayHost, `WARDEN_CLAIM_TOKEN =`, `"A=B" =`, 1), wantErr: `exec.env: "A=B" is not an environment variable name`},
		{name: "oci without a runtime", text: "role = \"relay\"\nos = [\"linux\"]\nlauncher = \"oci\"\n[oci]\nimage = \"i\"\n[relay]\nmode = \"container\"\nlink = \"ip\"\naddress_by_launcher = true\n", wantErr: "oci.runtime is missing: an oci target names the container runtime that runs it"},
		{name: "oci without an image", text: "role = \"relay\"\nos = [\"linux\"]\nlauncher = \"oci\"\n[oci]\nruntime = \"docker\"\n[relay]\nmode = \"container\"\nlink = \"ip\"\naddress_by_launcher = true\n", wantErr: "oci.image is missing"},
		{name: "an external relay with neither claim nor request", text: strings.Replace(relayExternal, `claim = "127.0.0.1:8301"`, "", 1), wantErr: "an external relay needs external.claim"},
		{name: "an external relay with both claim and request", text: strings.Replace(relayExternal, `token =`, "request = [\"r\"]\ntoken =", 1), wantErr: "external has both claim and request"},
		{name: "an external claim that is not host:port", text: strings.Replace(relayExternal, `"127.0.0.1:8301"`, `"127.0.0.1"`, 1), wantErr: `external.claim "127.0.0.1" is not host:port`},
		{name: "an external request with a placeholder", text: strings.Replace(relayExternal, `claim = "127.0.0.1:8301"`, `request = ["r", "{claim}"]`, 1), wantErr: "external.request: {claim} is not a placeholder here, which takes none"},
		{name: "an external relay on a frames link", text: strings.Replace(relayExternal, `link = "ip"`, `link = "frames"`, 1), wantErr: `an external relay's relay.link must be "ip"`},
		{name: "an external relay without upstream", text: strings.Replace(relayExternal, `upstream = "198.51.100.1"`, "", 1), wantErr: "external.upstream is missing"},
		{name: "an external relay with a collector's url", text: strings.Replace(relayExternal, `token =`, "url = \"u\"\ntoken =", 1), wantErr: "external.url and external.session_token are for a collector that listens"},
		{name: "an external relay assigned its address without naming it", text: strings.Replace(strings.Replace(relayExternal, `build_link = { prefix = "192.0.2.0/30", relay = "192.0.2.1", guest = "192.0.2.2" }`, "address_by_launcher = true", 1), "", "", 1), wantErr: "external.address is missing (an external relay with address_by_launcher names its own address)"},
		{name: "an external relay naming an address it was not assigned", text: strings.Replace(relayExternal, `token =`, "address = \"192.0.2.1\"\ntoken =", 1), wantErr: "external.address is for a relay with address_by_launcher"},
		{name: "build_if on a frames link", text: strings.Replace(relayHost, `"{claim}"]`, `"{claim}", "--build-if={build_if}"]`, 1), wantErr: `{build_if} names the relay's interface of an "ip" build link, and this relay's relay.link is "frames"`},
		{name: "build_if in an external request", text: strings.Replace(relayExternal, `claim = "127.0.0.1:8301"`, `request = ["r", "{build_if}"]`, 1), wantErr: "external.request: {build_if} is not a placeholder here, which takes none"},
		{name: "token_required without {token}", text: strings.Replace(relayHost, `WARDEN_CLAIM_TOKEN = "{token}"`, `RUST_LOG = "info"`, 1) + "token_required = true\n", wantErr: "relay.token_required is declared, and the command line and env hold no {token}"},
		{name: "token_required on an external relay", text: relayExternal + "token_required = true\n", wantErr: "relay.token_required is for a relay the harness starts"},
		{name: "a vz relay without [vz]", text: relayVZ[:strings.Index(relayVZ, "[vz]")] + relayVZ[strings.Index(relayVZ, "[relay]"):], wantErr: `launcher "vz" needs the table [vz]`},
		{name: "a vz relay without a runner", text: strings.Replace(relayVZ, `runner = "bin/vzrun"`, "", 1), wantErr: "vz.runner is missing; every key of [vz] is required, with no default"},
		{name: "a vz relay without a kernel", text: strings.Replace(relayVZ, `kernel = "appliance/vmlinuz"`, "", 1), wantErr: "vz.kernel is missing"},
		{name: "a vz relay without an initrd", text: strings.Replace(relayVZ, `initrd = "appliance/initramfs"`, "", 1), wantErr: "vz.initrd is missing"},
		{name: "a vz relay without memory", text: strings.Replace(relayVZ, "memory_mib = 512", "", 1), wantErr: "vz.memory_mib is missing"},
		{name: "a vz relay without a ready pattern", text: strings.Replace(relayVZ, `ready = '^relay: listening'`, "", 1), wantErr: "vz.ready is missing"},
		{name: "a vz relay with a qemu key", text: strings.Replace(relayVZ, "memory_mib = 512", "memory_mib = 512\nmachine = \"virt\"", 1), wantErr: `key "vz.machine" is not one the target-file format names`},
		{name: "a vz runner with a placeholder", text: strings.Replace(relayVZ, `"bin/vzrun"`, `"{token}"`, 1), wantErr: "vz.runner: {token} is not a placeholder here, which takes none"},
		{name: "a vz relay with a bad ready pattern", text: strings.Replace(relayVZ, `'^relay: listening'`, `'(relay'`, 1), wantErr: `vz.ready "(relay" is not a regular expression`},
		{name: "a vz relay given {claim}", text: strings.Replace(relayVZ, "console=hvc0", "console=hvc0 claim={claim}", 1), wantErr: "vz.append holds {claim}, which a vz relay's init sets itself"},
		{name: "a vz relay given an unknown placeholder", text: strings.Replace(relayVZ, "console=hvc0", "console={tty}", 1), wantErr: "vz.append: {tty} is not a placeholder here"},
		{name: "a vz relay on linux too", text: strings.Replace(relayVZ, `os = ["darwin"]`, `os = ["darwin", "linux"]`, 1), wantErr: `a vz relay's os is ["darwin"] alone`},
		{name: "a vz relay on an ip link", text: strings.Replace(strings.Replace(relayVZ, `link = "frames"`, `link = "ip"`, 1), "kernel_interface = true\n", "", 1), wantErr: `a vz relay's relay.link is "frames"`},
		{name: "a vz relay that reads the frames itself", text: strings.Replace(relayVZ, "kernel_interface = true\n", "", 1), wantErr: "a vz relay declares relay.kernel_interface = true"},
		{name: "a vz relay with its address by the launcher", text: strings.Replace(strings.Replace(relayVZ, `build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }`, "address_by_launcher = true", 1), "pre_claim_address = false\n", "", 1), wantErr: "a vz relay needs relay.build_link"},
		{name: "a vz relay with a pre-claim address", text: strings.Replace(relayVZ, "pre_claim_address = false\n", "", 1), wantErr: "a vz relay declares relay.pre_claim_address = false"},
		{name: "a vz relay with a resolver configuration", text: strings.Replace(relayVZ, "no_resolver_config = true\n", "", 1), wantErr: "a vz relay declares relay.no_resolver_config = true"},
		{name: "a vz relay that requires a token it is not given", text: strings.Replace(relayVZ, " warden.claim_token={token}", "", 1), wantErr: "vz.append holds no {token}"},
		{name: "a release with [vz]", text: releaseDir + "[vz]\nrunner = \"r\"\n", wantErr: "a release target has no launcher and no launcher's table"},
		{name: "a firecracker relay without [firecracker]", text: relayFirecracker[:strings.Index(relayFirecracker, "[firecracker]")] + relayFirecracker[strings.Index(relayFirecracker, "[relay]"):], wantErr: `launcher "firecracker" needs the table [firecracker]`},
		{name: "a firecracker relay without a binary", text: strings.Replace(relayFirecracker, `binary = "bin/firecracker"`, "", 1), wantErr: "firecracker.binary is missing; every key of [firecracker] is required, with no default"},
		{name: "a firecracker relay without a kernel", text: strings.Replace(relayFirecracker, `kernel = "appliance/vmlinuz"`, "", 1), wantErr: "firecracker.kernel is missing"},
		{name: "a firecracker relay without an initrd", text: strings.Replace(relayFirecracker, `initrd = "appliance/initramfs"`, "", 1), wantErr: "firecracker.initrd is missing"},
		{name: "a firecracker relay without memory", text: strings.Replace(relayFirecracker, "memory_mib = 512", "", 1), wantErr: "firecracker.memory_mib is missing"},
		{name: "a firecracker relay with no memory", text: strings.Replace(relayFirecracker, "memory_mib = 512", "memory_mib = 0", 1), wantErr: "firecracker.memory_mib is missing; every key of [firecracker] is required, with no default: the guest's memory in MiB, above 0"},
		{name: "a firecracker relay without an append", text: strings.Replace(relayFirecracker, `append = "console=ttyS0 reboot=k warden.nat_ip={upstream_addr} warden.nat_prefix={upstream_prefix} warden.nat_gw={upstream_gw} warden.claim_token={token}"`, "", 1), wantErr: "firecracker.append is missing"},
		{name: "a firecracker relay without a ready pattern", text: strings.Replace(relayFirecracker, `ready = '^relay: listening'`, "", 1), wantErr: "firecracker.ready is missing"},
		{name: "a firecracker relay with a qemu key", text: strings.Replace(relayFirecracker, "memory_mib = 512", "memory_mib = 512\nmachine = \"q35\"", 1), wantErr: `key "firecracker.machine" is not one the target-file format names`},
		{name: "a firecracker binary with a placeholder", text: strings.Replace(relayFirecracker, `"bin/firecracker"`, `"{token}"`, 1), wantErr: "firecracker.binary: {token} is not a placeholder here, which takes none"},
		{name: "a firecracker relay with a bad ready pattern", text: strings.Replace(relayFirecracker, `'^relay: listening'`, `'(relay'`, 1), wantErr: `firecracker.ready "(relay" is not a regular expression`},
		{name: "a firecracker relay given {build_if}", text: strings.Replace(relayFirecracker, "console=ttyS0", "console=ttyS0 if={build_if}", 1), wantErr: "firecracker.append holds {build_if}, which a firecracker relay's init sets itself"},
		{name: "a firecracker relay given an unknown placeholder", text: strings.Replace(relayFirecracker, "console=ttyS0", "console={tty}", 1), wantErr: "firecracker.append: {tty} is not a placeholder here"},
		{name: "a firecracker relay on darwin too", text: strings.Replace(relayFirecracker, `os = ["linux"]`, `os = ["linux", "darwin"]`, 1), wantErr: `a firecracker relay's os is ["linux"] alone, the one system firecracker runs on, and this target's is ["linux" "darwin"]`},
		{name: "a firecracker relay on a frames link", text: strings.Replace(relayFirecracker, `link = "ip"`, `link = "frames"`, 1), wantErr: `a firecracker relay's relay.link is "ip", firecracker opening its NICs as taps by name, and this relay's is "frames"`},
		{name: "a firecracker relay with its address by the launcher", text: strings.Replace(strings.Replace(relayFirecracker, `build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }`, "address_by_launcher = true", 1), "pre_claim_address = false\n", "", 1), wantErr: "a firecracker relay needs relay.build_link"},
		{name: "a firecracker relay with a pre-claim address", text: strings.Replace(relayFirecracker, "pre_claim_address = false\n", "", 1), wantErr: "a firecracker relay declares relay.pre_claim_address = false"},
		{name: "a firecracker relay with a resolver configuration", text: strings.Replace(relayFirecracker, "no_resolver_config = true\n", "", 1), wantErr: "a firecracker relay declares relay.no_resolver_config = true"},
		{name: "a firecracker relay that requires a token it is not given", text: strings.Replace(relayFirecracker, " warden.claim_token={token}", "", 1), wantErr: "firecracker.append holds no {token}"},
		{name: "a release with [firecracker]", text: releaseDir + "[firecracker]\nbinary = \"f\"\n", wantErr: "a release target has no launcher and no launcher's table"},
		{name: "no attachment", text: strings.Replace(collectorDisk, `attachment = "claims"`, "", 1), wantErr: "collector.attachment is missing; it is one of claims, listens"},
		{name: "an unknown attachment", text: strings.Replace(collectorDisk, `attachment = "claims"`, `attachment = "dials"`, 1), wantErr: `collector.attachment "dials" is not one this harness knows (claims, listens)`},
		{name: "a collector that claims, external", text: "role = \"collector\"\nos = [\"linux\"]\nlauncher = \"external\"\n[external]\nurl = \"u\"\n[collector]\nattachment = \"claims\"\n", wantErr: `a collector that claims is started against a claim address, so its launcher is "exec" or "oci"`},
		{name: "a collector that listens, launched", text: strings.Replace(collectorDisk, `attachment = "claims"`, `attachment = "listens"`, 1), wantErr: `a collector that listens is already serving, so its launcher is "external", not "exec"`},
		{name: "a collector that listens, without a url", text: "role = \"collector\"\nos = [\"linux\"]\nlauncher = \"external\"\n[external]\nsession_token = [\"s\"]\n[collector]\nattachment = \"listens\"\n", wantErr: "a collector that listens needs external.url"},
		{name: "a collector that listens, without session_token", text: "role = \"collector\"\nos = [\"linux\"]\nlauncher = \"external\"\n[external]\nurl = \"u\"\n[collector]\nattachment = \"listens\"\n", wantErr: "external.session_token is missing"},
		{name: "a collector that listens, with a relay's claim", text: "role = \"collector\"\nos = [\"linux\"]\nlauncher = \"external\"\n[external]\nurl = \"u\"\nsession_token = [\"s\"]\nclaim = \"h:1\"\n[collector]\nattachment = \"listens\"\n", wantErr: "external.claim, request, token, address and upstream are for a relay"},
		{name: "a collector that claims without {claim}", text: strings.Replace(collectorDisk, `"--relay", "{claim}", `, "", 1), wantErr: "a collector that claims is started against the harness's claim address, so its command line holds {claim}"},
		{name: "a collector without {script}", text: strings.Replace(collectorDisk, `["--script", "{script}"], `, "", 1), wantErr: "the command line holds no {script}, so the harness cannot give the collector a script"},
		{name: "no_script with {script} required", text: strings.Replace(collectorDisk, `["--script", "{script}"]`, `"--script", "{script}"`, 1), wantErr: "collector.forms.no_script is declared, so {script} is only in optional groups"},
		{name: "{context} in a group without no_context", text: strings.Replace(collectorDisk, "no_context = true", "no_context = false", 1), wantErr: "{context} is in an optional group, which is how a collector is started without one; declare collector.forms.no_context"},
		{name: "an unknown form", text: strings.Replace(collectorDisk, "no_context = true", "no_context = true, no_ledger = true", 1), wantErr: `key "collector.forms.no_ledger" is not one the target-file format names`},
		{name: "an empty read-back", text: strings.Replace(collectorDisk, `read_back = { dir = "{out}" }`, "read_back = {}", 1), wantErr: "collector.read_back needs dir"},
		{name: "a read-back with dir and argv", text: strings.Replace(collectorDisk, `read_back = { dir = "{out}" }`, `read_back = { dir = "{out}", argv = ["x"] }`, 1), wantErr: "collector.read_back has both dir and argv"},
		{name: "a read-back dir with an unknown placeholder", text: strings.Replace(collectorDisk, `dir = "{out}"`, `dir = "{dir}"`, 1), wantErr: "collector.read_back.dir: {dir} is not a placeholder here, which takes {out}"},
		{name: "a read-back command with an unknown placeholder", text: strings.Replace(collectorDisk, `dir = "{out}"`, `argv = ["x", "{claim}"]`, 1), wantErr: "collector.read_back.argv: {claim} is not a placeholder here, which takes {out}, {dir}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse("t.toml", tt.text)
			if err == nil {
				t.Fatalf("no error; want one containing %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %q, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "collector-disk.toml")
	if err := os.WriteFile(path, []byte(collectorDisk), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if f.Path != path || !f.RunsOn("windows") || f.RunsOn("freebsd") {
		t.Errorf("Read = %+v", f)
	}
	if r, err := Parse("r.toml", releaseDir); err != nil || !r.RunsOn("freebsd") {
		t.Errorf("a release target runs on every host: %v", err)
	}
	if r, err := Parse("r.toml", registryDir); err != nil || !r.RunsOn("freebsd") {
		t.Errorf("a registry target is read on every host: %v", err)
	}
	if c, err := Parse("c.toml", clientFull); err != nil || !c.RunsOn("darwin") || c.RunsOn("freebsd") || c.Client.Bound() != 30*time.Second {
		t.Errorf("a client target runs on the hosts it names, with its timeout: %v", err)
	}
	if _, err := Read(filepath.Join(t.TempDir(), "absent.toml")); err == nil || !strings.Contains(err.Error(), "absent.toml") {
		t.Fatalf("error %v for a missing file, want one naming it", err)
	}
}
