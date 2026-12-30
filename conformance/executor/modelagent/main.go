// Command modelagent is the model executor: an executor for Linux guests,
// written from executor-initialize and bootstrap-config, that the suites'
// executor cases are tested with. It shares no code with any executor.
//
// The variable MODEL_FAULT gives it one fault, so that a test sees the cases
// of the requirement it breaks fail. It is the stand-in relay's program too
// (package executor), for the tests that build it.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/executor"
)

var fault = os.Getenv("MODEL_FAULT")

const dataDir = "/etc/warden"

func main() {
	executor.Main()
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) > 0 {
		switch {
		case args[0] == "initialize", args[0] == "init" && fault != aliasUnknown:
			return initialize(args[1:])
		case args[0] == "fetch":
			return fetch(args[1:])
		case args[0] == "post":
			return post(args[1:])
		case args[0] == "trust":
			return trust()
		}
	}
	fmt.Fprintln(os.Stderr, "usage: model-agent initialize|fetch|post|trust")
	if fault == usageSucceeds {
		return 0
	}
	return 1
}

// say is a line of standard error.
func say(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "model-agent: "+format+"\n", a...)
}

type options struct {
	gateway, ip, script, workdir string
	hold                         bool
}

func parse(args []string) (o options, err error) {
	values := map[string]*string{"--gateway": &o.gateway, "--ip": &o.ip, "--script": &o.script, "--workdir": &o.workdir}
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--hold" {
			o.hold = true
			continue
		}
		name, value, given := strings.Cut(arg, "=")
		to := values[name]
		switch {
		case to == nil && fault == unknownIgnored:
			continue
		case to == nil:
			return o, fmt.Errorf("unknown argument %q", arg)
		case !given && len(args) == 0 && fault == noValueIgnored:
			continue
		case !given && len(args) == 0:
			return o, fmt.Errorf("%s needs a value", name)
		case !given:
			value, args = args[0], args[1:]
		}
		if fault == firstValue && *to != "" {
			continue
		}
		*to = value
	}
	if o.gateway == "" && fault != noEnvGateway {
		o.gateway = os.Getenv("WARDEN_GATEWAY")
	}
	if o.ip == "" {
		o.ip = os.Getenv("WARDEN_IP")
	}
	a, err := netip.ParseAddr(o.gateway)
	switch {
	case o.gateway == "" && fault != noGatewayGoesOn:
		return o, errors.New("no gateway")
	case o.gateway != "" && (err != nil || !a.Is4()) && fault != anyGateway:
		return o, fmt.Errorf("the gateway %q is not an IPv4 address", o.gateway)
	case o.ip != "" && fault != takesIP:
		return o, errors.New("a build address is for Windows guests")
	}
	if o.script == "" || fault == noScriptName {
		o.script = "build.sh"
	}
	if fault == noWorkdir {
		o.workdir = ""
	}
	return o, nil
}

func initialize(args []string) int {
	o, err := parse(args)
	if err != nil {
		say("arguments: %v", err)
		return 1
	}
	if err := resolver(o.gateway); err != nil {
		line := "model-agent: network: " + err.Error() + "\n"
		fmt.Fprint(os.Stderr, line)
		if (!o.hold || fault == resolverHeld) && fault != resolverQuiet {
			// The relay may still be starting.
			if fault == resolverEarly || wait(o.gateway) == nil || fault == resolverAnyway {
				report(o.gateway, line)
			}
		}
		return 1
	}
	if err := wait(o.gateway); err != nil {
		say("relay: %v", err)
		return 1
	}
	script, err := prepare(&o)
	if err != nil {
		line := "model-agent: setup: " + strings.ReplaceAll(err.Error(), "\n", "; ") + "\n"
		if fault != quietFailure {
			fmt.Fprint(os.Stderr, line)
		}
		if (!o.hold || fault == reportFromHold) && fault != noReport {
			report(o.gateway, line)
		}
		return 1
	}
	if script == "" {
		select {}
	}
	return build(script, o.gateway)
}

// report tells the relay of a failure before the script.
func report(gateway, line string) {
	c := &http.Client{Timeout: 10 * time.Second}
	if fault == reportEndless {
		c.Timeout = 0
	}
	exit := "http://" + gateway + ":8300/v1/complete?code=1"
	if fault == reportByName {
		exit = "http://artifacts/exit?code=1"
	}
	for _, r := range [][2]string{{"http://" + gateway + ":8300/v1/output", line}, {exit, ""}} {
		if resp, err := c.Post(r[0], "text/plain", strings.NewReader(r[1])); err == nil {
			resp.Body.Close()
		}
	}
}

func resolver(gateway string) error {
	const file = "/etc/resolv.conf"
	line := "nameserver " + gateway + "\n"
	if fault == resolverAdded {
		old, _ := os.ReadFile(file)
		line = string(old) + line
	}
	err := os.WriteFile(file, []byte(line), 0o644)
	if fault == resolverGoesOn {
		return nil
	}
	return err
}

func wait(gateway string) error {
	if fault == noWait {
		return nil
	}
	c := &http.Client{Timeout: 2 * time.Second}
	limit, pause := time.Minute, 500*time.Millisecond
	switch fault {
	case shortWait:
		limit = 20 * time.Second
	case resolverEndless:
		limit = time.Hour
	case fastWait:
		pause = 0
	}
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(pause) {
		resp, err := c.Get("http://" + gateway + ":8300/health")
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return nil
		}
	}
	return fmt.Errorf("%s did not answer in %s", gateway, limit)
}

// get is a 200's body.
func get(url string) ([]byte, int, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("%s: status %d", url, resp.StatusCode)
	}
	return b, resp.StatusCode, err
}

// prepare takes the steps from the CA to the script's file, or to the hold,
// for which it returns no file.
func prepare(o *options) (script string, err error) {
	if fault == configFirst {
		if _, err := config(); err != nil {
			return "", err
		}
	}
	ca, err := authority()
	if err != nil {
		return "", err
	}
	mode := ""
	if fault != configFirst {
		if mode, err = config(); err != nil {
			return "", err
		}
	}
	if err := install(ca, mode); err != nil {
		return "", err
	}
	vars, err := baseline()
	if err != nil {
		return "", err
	}
	if o.workdir != "" {
		if err := errors.Join(os.MkdirAll(o.workdir, 0o755), os.Chdir(o.workdir)); err != nil {
			return "", err
		}
	} else if fault == ownDirectory {
		_ = os.Chdir("/")
	}
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	searched := []string{filepath.Dir(self)}
	if p := os.Getenv("PATH"); p != "" {
		searched = append(searched, p)
	}
	if fault == pathLast {
		slices.Reverse(searched)
	}
	vars["PATH"] = strings.Join(searched, ":")
	if o.hold && fault != holdRuns {
		if fault == holdNoFile {
			return "", nil
		}
		return "", os.WriteFile(dataDir+"/shell.env", []byte(shellEnv(vars, o.workdir)), 0o644)
	}
	for k, v := range vars {
		os.Setenv(k, v)
	}
	text, _, err := get("http://artifacts/build-script")
	if err != nil {
		return "", err
	}
	name := path.Base(o.script)
	if fault == fetchedScriptMode {
		name = "script"
	}
	script = filepath.Join(os.TempDir(), name)
	return script, os.WriteFile(script, text, 0o755)
}

func shellEnv(vars map[string]string, workdir string) string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	names := make([]string, 0, len(vars))
	for n := range vars {
		names = append(names, n)
	}
	sort.Strings(names)
	out := ""
	for _, n := range names {
		out += "export " + n + "=" + quote(vars[n]) + "\n"
	}
	if workdir != "" {
		out += "cd " + quote(workdir) + "\n"
	}
	return out
}

func baseline() (map[string]string, error) {
	const store = dataDir + "/certs.jks"
	jks, _, err := get("http://artifacts/ca.jks")
	if err != nil && fault != truststoreGoesOn {
		return nil, err
	}
	if fault == truststoreMade {
		jks = []byte("made here")
	}
	options := "-Djavax.net.ssl.trustStore=" + store + " -Djavax.net.ssl.trustStorePassword=changeit"
	first, second, _ := strings.Cut(options, " ")
	bazel := "startup --host_jvm_args=" + first + " --host_jvm_args=" + second + "\n"
	err = errors.Join(os.MkdirAll(dataDir, 0o755), os.WriteFile(store, jks, 0o644))
	if fault != noBazel {
		err = errors.Join(err, os.WriteFile("/etc/bazel.bazelrc", []byte(bazel), 0o644))
	}
	vars := map[string]string{
		"SOURCE_DATE_EPOCH": "0", "UV_NATIVE_TLS": "1", "MAVEN_OPTS": options, "GRADLE_OPTS": options,
	}
	if b := systemBundle(); b != "" {
		for _, n := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
			"PIP_CERT", "CARGO_HTTP_CAINFO", "NIX_SSL_CERT_FILE", "HEX_CACERTS_PATH"} {
			vars[n] = b
		}
	}
	if fault == variableMissing {
		delete(vars, "SSL_CERT_FILE")
	}
	return vars, err
}

// build runs the script, with its output and heartbeats, and reports its end.
func build(script, gateway string) int {
	shell := "/bin/sh"
	if _, err := os.Stat("/bin/bash"); err == nil {
		shell = "/bin/bash"
	}
	cmd := exec.Command(shell, script)
	if fault != noInput {
		cmd.Stdin = os.Stdin
	}
	r, w := io.Pipe()
	console := io.Writer(os.Stdout)
	if fault == noConsole {
		console = io.Discard
	}
	out := io.MultiWriter(console, w)
	cmd.Stdout, cmd.Stderr = out, out
	if fault == errorsApart {
		cmd.Stderr = os.Stderr
	}
	sent := make(chan bool, 1)
	go func() { sent <- send(r, gateway) }()
	ctx, stop := context.WithCancel(context.Background())
	beat := make(chan bool, 1)
	go func() { beat <- heartbeats(ctx) }()

	code := 0
	if err := cmd.Run(); err != nil {
		code = 1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
			if ee.Sys().(syscall.WaitStatus).Signaled() && fault == signalZero {
				code = 0
			}
		}
	}
	stop()
	exit := func() bool {
		if fault == noExit {
			return true
		}
		resp, err := http.Post(fmt.Sprintf("http://artifacts/exit?code=%d", code), "", http.NoBody)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	reported := true
	if fault == exitFirst {
		reported = exit()
	}
	w.Close()
	outputDone, beatsDone := <-sent, <-beat
	if fault != exitFirst {
		reported = exit()
	}
	switch {
	case fault == exitZero:
		return 0
	case fault == exitFails && !reported, fault == outputFails && !outputDone, fault == heartbeatFails && !beatsDone:
		return 99
	}
	return code
}

// send posts what it reads in chunks, until one is refused, and says whether
// none was.
func send(r io.Reader, gateway string) bool {
	c := &http.Client{Timeout: 30 * time.Second}
	kind := "text/plain"
	if fault == chunkType {
		kind = "application/octet-stream"
	}
	post := func(b []byte) bool {
		resp, err := c.Post("http://"+gateway+":8300/v1/output", kind, bytes.NewReader(b))
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	switch fault {
	case outputAtOnce:
		all, _ := io.ReadAll(r)
		for b := range slices.Chunk(all, 32<<10) {
			post(b)
		}
		return true
	case largeChunks:
		b := make([]byte, 64<<10)
		for {
			n, err := io.ReadFull(r, b)
			if n > 0 {
				post(b[:n])
			}
			if err != nil {
				return true
			}
		}
	}
	b, good := make([]byte, 32<<10), true
	for {
		n, err := r.Read(b)
		if n > 0 && good && !post(b[:n]) {
			if fault != outputGoesOn {
				good = false
				say("the relay takes no more output")
			}
		}
		if err != nil {
			return good
		}
	}
}

func heartbeats(ctx context.Context) bool {
	if fault == noHeartbeat {
		return true
	}
	c, good := &http.Client{Timeout: 2 * time.Second}, true
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return good
		case <-tick.C:
		}
		resp, err := c.Get("http://artifacts/heartbeat")
		if err == nil {
			resp.Body.Close()
		}
		good = good && err == nil && resp.StatusCode == http.StatusOK
	}
}

func fetch(args []string) int {
	var paths []string
	to := ""
	for i := 0; i < len(args); i++ {
		if args[i] != "-o" {
			paths = append(paths, args[i])
			continue
		}
		if i++; i == len(args) {
			say("-o needs a value")
			return 1
		}
		to = args[i]
	}
	if len(paths) == 0 {
		say("fetch what?")
		return 1
	}
	status := 0
	for _, p := range paths {
		if err := fetchPath(p, to, len(paths) == 1); err != nil {
			say("fetch: %v", err)
			status = 1
			if fault == fetchStops {
				break
			}
		}
	}
	if fault == fetchSucceeds {
		return 0
	}
	return status
}

func fetchPath(p, to string, alone bool) error {
	if (p != "." && !strings.HasSuffix(p, "/")) || fault == fetchNoDirectory {
		dest := p
		switch {
		case to != "" && alone && !strings.HasSuffix(to, "/"):
			dest = to
		case to != "":
			dest = filepath.Join(to, path.Base(p))
		}
		return save(p, dest)
	}
	dir := strings.TrimPrefix(p, ".")
	list, _, err := get("http://cwd/" + dir)
	if err != nil {
		return err
	}
	for f := range strings.FieldsFuncSeq(string(list), func(r rune) bool { return r == '\n' }) {
		dest := f
		if to != "" {
			dest = filepath.Join(to, strings.TrimPrefix(f, dir))
		}
		if err := save(f, dest); err != nil {
			return err
		}
	}
	return nil
}

func save(p, dest string) error {
	b, _, err := get("http://cwd/" + p)
	if err != nil {
		return err
	}
	return errors.Join(os.MkdirAll(filepath.Dir(dest), 0o755), os.WriteFile(dest, b, 0o644))
}

func post(args []string) int {
	if len(args) == 0 {
		say("post what?")
		return 1
	}
	name := path.Base(args[0])
	if fault == postName {
		name = strings.TrimPrefix(args[0], "/")
	}
	if len(args) > 1 {
		name = args[1]
	}
	b, err := os.ReadFile(args[0])
	if err != nil {
		say("post: %v", err)
		return 1
	}
	resp, err := http.Post("http://artifacts/"+name, "application/octet-stream", bytes.NewReader(b))
	if err != nil {
		say("post: %v", err)
		return 1
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK && fault != postSucceeds {
		say("post: status %d: %s", resp.StatusCode, body)
		return 1
	}
	os.Stdout.Write(body)
	return 0
}
