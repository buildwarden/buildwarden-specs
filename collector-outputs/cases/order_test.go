package cases

import (
	"net/http"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance/collector"
)

// TestBeforeLedger holds the ledger's order (COLLOUT-26) to the outputs of
// the build: an environment or a signal whose handler began before the
// ledger request's is no fault, an artifact, a capture or the console is,
// and nothing that began after it is.
func TestBeforeLedger(t *testing.T) {
	t.Parallel()
	led := collector.Request{Begin: 4, Method: http.MethodPut, Path: "/v1/ledger"}
	reqs := []collector.Request{
		{Begin: 1, Method: http.MethodPut, Path: "/v1/environment"},
		{Begin: 2, Method: http.MethodPost, Path: "/v1/ready"},
		{Begin: 3, Method: http.MethodPut, Path: "/v1/artifacts/early"},
		led,
		{Begin: 5, Method: http.MethodPut, Path: "/v1/artifacts/late"},
		{Begin: 6, Method: http.MethodPut, Path: "/v1/captures/late"},
		{Begin: 7, Method: http.MethodPost, Path: "/v1/output"},
	}
	early := beforeLedger(reqs, led)
	if len(early) != 1 || early[0].Path != "/v1/artifacts/early" {
		t.Errorf("beforeLedger = %v, want only /v1/artifacts/early", paths(early))
	}

	for _, p := range []string{"/v1/captures/early", "/v1/output"} {
		got := beforeLedger([]collector.Request{{Begin: 1, Path: p}, led}, led)
		if len(got) != 1 || got[0].Path != p {
			t.Errorf("beforeLedger with %s before the ledger = %v, want it", p, paths(got))
		}
	}
}

func paths(reqs []collector.Request) []string {
	var p []string
	for _, r := range reqs {
		p = append(p, r.Path)
	}
	return p
}
