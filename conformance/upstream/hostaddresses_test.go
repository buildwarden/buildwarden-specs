package upstream_test

import (
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance/sandbox"
	"github.com/buildwarden/buildwarden-specs/conformance/upstream"
)

var ipv4 = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)

// HostAddresses are exactly the documentation addresses that the suites'
// cases name and the harness's own upstream address: one a case uses and
// the list lacks would be missing on darwin, and one nothing uses is an
// alias a test machine holds for nothing.
func TestHostAddressesAreTheOnesTheCasesUse(t *testing.T) {
	used := map[netip.Addr]string{sandbox.UpstreamHarness: "sandbox.UpstreamHarness"}
	root := filepath.Join("..", "..")
	dirs, err := filepath.Glob(filepath.Join(root, "*", "cases"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no suite's cases under %s: %v", root, err)
	}
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, s := range ipv4.FindAllString(string(b), -1) {
				if a, err := netip.ParseAddr(s); err == nil && upstream.CheckAddress(a) == nil {
					used[a] = path
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	listed := upstream.HostAddresses()
	if !slices.IsSortedFunc(listed, netip.Addr.Compare) {
		t.Errorf("the list is not in order: %v", listed)
	}
	for a, where := range used {
		if !slices.Contains(listed, a) {
			t.Errorf("%s uses %s, which upstream.HostAddresses does not list", where, a)
		}
	}
	for _, a := range listed {
		if _, ok := used[a]; !ok {
			t.Errorf("upstream.HostAddresses lists %s, which nothing uses", a)
		}
	}
}
