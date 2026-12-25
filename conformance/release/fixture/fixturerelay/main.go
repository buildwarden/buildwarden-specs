// Command fixturerelay is the binary of the harness's fixture releases
// (package fixture): the harness's own relay stand-in (package relay), its
// claim endpoint only, started on the launch interface of
// relay-release-forms/v1.md. It takes --mode, --claim-addr and, by mode,
// --fd or --build-if, each as --<name>=<value>, and its claim token from
// WARDEN_CLAIM_TOKEN; it refuses, on its standard error and with exit
// status 2, a value that is missing, empty or malformed and an argument its
// mode does not take (FORM-29), and then serves its claim endpoint until it
// is interrupted (FORM-30), logging to its standard error (FORM-31). In host
// mode its build side is the stand-in's on the frame socket --fd names,
// started with no segment, as FORM-28 has it: a claim without a build_link
// is refused (relay-claim CLAIM-39). It has no upstream.
//
// A fixture of a faulty release is this command built with the fault set
// (go build -ldflags "-X main.fault=<fault>"):
//
//   - "token": it starts without a claim token and serves its claim
//     endpoint with none, so it accepts a request without one;
//   - "defaults": it detects nothing but defaults each missing value, the
//     mode host, the claim address 127.0.0.1:0, the descriptor 3 and the
//     interface eth0, and starts.
package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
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
	var build relay.Build
	if v.mode == "host" {
		f := os.NewFile(uintptr(v.fd), "frames")
		if f == nil {
			return fmt.Errorf("--fd=%d: not an open file descriptor", v.fd)
		}
		if _, err := f.Stat(); err != nil && fault == "" {
			return fmt.Errorf("--fd=%d: not an open file descriptor: %v", v.fd, err)
		}
		// A faulty fixture that defaulted --fd may have no socket there,
		// and then starts with no build side.
		frames, err := net.FileConn(f)
		switch {
		case err == nil:
			g, err := relay.NewGuest(relay.GuestConfig{Mode: relay.ModeHost, Frames: frames})
			if err != nil {
				return err
			}
			build = g
		case fault == "":
			return fmt.Errorf("--fd=%d: not a frame socket: %v", v.fd, err)
		}
	}
	ap, err := netip.ParseAddrPort(v.claim)
	if err != nil {
		return fmt.Errorf("--claim-addr=%s: %v", v.claim, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r, err := relay.Start(ctx, relay.Config{Net: attach.Host(ap.Addr()), Address: v.claim, Token: v.token, Build: build, Log: os.Stderr})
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
	mode, claim, buildIf, token string
	fd                          int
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
		case "mode", "claim-addr", "fd", "build-if":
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
		for name, def := range map[string]string{"mode": "host", "claim-addr": "127.0.0.1:0", "fd": "3", "build-if": "eth0"} {
			if _, ok := given[name]; !ok {
				given[name] = def
			}
		}
	}
	v.mode, v.claim, v.buildIf, v.token = given["mode"], given["claim-addr"], given["build-if"], token
	switch v.mode {
	case "":
		return v, fmt.Errorf("--mode is missing; it is host, container or vm")
	case "host", "container", "vm":
	default:
		return v, fmt.Errorf("--mode=%s is not host, container or vm", v.mode)
	}
	if v.claim == "" {
		return v, fmt.Errorf("--claim-addr is missing; it is the claim endpoint's <address>:<port>")
	}
	if _, err := netip.ParseAddrPort(v.claim); err != nil {
		return v, fmt.Errorf("--claim-addr=%s is not <address>:<port>: %v", v.claim, err)
	}
	fd, hasFD := given["fd"]
	switch {
	case v.mode == "host" && !hasFD:
		return v, fmt.Errorf("--fd is missing; host mode takes the frame socket's descriptor")
	case v.mode == "host":
		n, err := strconv.Atoi(fd)
		if err != nil || n < 0 {
			return v, fmt.Errorf("--fd=%s is not a file descriptor's number", fd)
		}
		v.fd = n
	case hasFD && fault == "":
		return v, fmt.Errorf("--fd is for host mode, and the mode is %s", v.mode)
	}
	_, hasIf := given["build-if"]
	switch {
	case (v.mode == "vm" || v.mode == "container") && !hasIf:
		return v, fmt.Errorf("--build-if is missing; %s mode takes the build link's interface", v.mode)
	case v.mode == "host" && hasIf && fault == "":
		return v, fmt.Errorf("--build-if is for vm and container mode, and the mode is %s", v.mode)
	}
	switch {
	case fault == "token":
		v.token = ""
	case v.token == "":
		return v, fmt.Errorf("WARDEN_CLAIM_TOKEN is unset or empty; it is the claim token")
	}
	return v, nil
}
