// Command fixturerelay is the binary of the harness's fixture releases
// (package fixture): the harness's own relay stand-in (package relay), its
// claim endpoint only, started on the launch interface of
// relay-release-forms/v1.md. It takes --mode, --claim-addr and --build-if,
// each as --<name>=<value>, and its claim token from WARDEN_CLAIM_TOKEN; it
// refuses, on its standard error and with exit status 2, a value that is
// missing, empty or malformed and any other argument (FORM-29), and then
// serves its claim endpoint until it is interrupted (FORM-30), logging to its
// standard error (FORM-31). It has no build side and no upstream.
//
// A fixture of a faulty release is this command built with the fault set
// (go build -ldflags "-X main.fault=<fault>"):
//
//   - "token": it starts without a claim token and serves its claim
//     endpoint with none, so it accepts a request without one;
//   - "defaults": it detects nothing but defaults each missing value, the
//     mode container, the claim address 127.0.0.1:0 and the interface eth0,
//     and starts.
package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/relay"
)

// fault is the fault the binary was built with, or empty for the binary of
// the conforming fixture.
var fault string

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fixturerelay: %v\n", err)
		os.Exit(2)
	}
}

func run() error {
	v, err := values(os.Args[1:], os.Getenv("WARDEN_CLAIM_TOKEN"))
	if err != nil {
		return err
	}
	ap, err := netip.ParseAddrPort(v.claim)
	if err != nil {
		return fmt.Errorf("--claim-addr=%s: %v", v.claim, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r, err := relay.Start(ctx, relay.Config{Net: attach.Host(ap.Addr()), Address: v.claim, Token: v.token, Log: os.Stderr})
	if err != nil {
		return err
	}
	// The words "mode <mode>" are those a shape's document has a relay log
	// when it starts, as relay-shape-oci-image's OCIIMAGE-14.
	fmt.Fprintf(os.Stderr, "fixturerelay: mode %s, serving the claim endpoint at %s\n", v.mode, r.Claim().Address)
	select {
	case <-ctx.Done():
	case <-r.Done():
	}
	return r.Stop()
}

type launch struct {
	mode, claim, token string
}

// values reads the launch interface's values from args and the token,
// refusing what FORM-29 refuses unless the binary was built with a fault.
func values(args []string, token string) (launch, error) {
	var v launch
	given := map[string]string{}
	for _, a := range args {
		name, val, ok := strings.Cut(a, "=")
		if !ok || !strings.HasPrefix(name, "--") {
			return v, fmt.Errorf("the argument %q is not --<name>=<value>", a)
		}
		name = strings.TrimPrefix(name, "--")
		switch name {
		case "mode", "claim-addr", "build-if":
		default:
			return v, fmt.Errorf("the argument --%s is not one of the launch interface's", name)
		}
		if _, dup := given[name]; dup {
			return v, fmt.Errorf("the argument --%s is given twice", name)
		}
		if val == "" {
			return v, fmt.Errorf("the argument --%s is empty", name)
		}
		given[name] = val
	}
	if fault == "defaults" {
		for name, def := range map[string]string{"mode": "container", "claim-addr": "127.0.0.1:0", "build-if": "eth0"} {
			if _, ok := given[name]; !ok {
				given[name] = def
			}
		}
	}
	v.mode, v.claim, v.token = given["mode"], given["claim-addr"], token
	switch v.mode {
	case "":
		return v, fmt.Errorf("--mode is missing; it is container or vm")
	case "container", "vm":
	default:
		return v, fmt.Errorf("--mode=%s is not container or vm", v.mode)
	}
	if v.claim == "" {
		return v, fmt.Errorf("--claim-addr is missing; it is the claim endpoint's <address>:<port>")
	}
	if _, err := netip.ParseAddrPort(v.claim); err != nil {
		return v, fmt.Errorf("--claim-addr=%s is not <address>:<port>: %v", v.claim, err)
	}
	if _, ok := given["build-if"]; !ok {
		return v, fmt.Errorf("--build-if is missing; %s mode takes the build link's interface", v.mode)
	}
	switch {
	case fault == "token":
		v.token = ""
	case v.token == "":
		return v, fmt.Errorf("WARDEN_CLAIM_TOKEN is unset or empty; it is the claim token")
	}
	return v, nil
}
