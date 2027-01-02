package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode"
)

const (
	appendMode    = "append"
	exclusiveMode = "exclusive"
)

// config is the trust mode of the build's bootstrap config.
func config() (string, error) {
	body, status, err := get("http://artifacts/bootstrap")
	if fault == configTwice {
		_, _, _ = get("http://artifacts/bootstrap")
	}
	if status == http.StatusNotFound || fault == configStatus && status != 0 && status != http.StatusOK {
		return appendMode, nil
	}
	if err != nil {
		return "", err
	}
	mode, err := readConfig(body)
	switch {
	case err != nil:
		return "", fmt.Errorf("the bootstrap config: %w", err)
	case fault == alwaysExclusive:
		return exclusiveMode, nil
	case fault == alwaysAppend:
		return appendMode, nil
	}
	return mode, nil
}

// readConfig reads a config as bootstrap-config has an executor read one.
func readConfig(body []byte) (string, error) {
	space := func(r rune) bool { return strings.ContainsRune(" \t\r\n", r) }
	if fault == configBlank {
		space = unicode.IsSpace
	}
	if len(bytes.TrimFunc(body, space)) == 0 {
		if fault == configEmptyFails {
			return "", errors.New("it is empty")
		}
		return appendMode, nil
	}
	top, rest, err := object(body, "version", "trust")
	if err != nil {
		return "", err
	}
	if len(bytes.TrimSpace(rest)) > 0 && fault != configTrailing {
		return "", errors.New("something follows it")
	}
	if v := string(top["version"]); v != "1" && (fault != configVersion || v == "") {
		return "", fmt.Errorf("its version is %q", v)
	}
	trust := top["trust"]
	if trust == nil || string(trust) == "null" && fault != configNullFails {
		return appendMode, nil
	}
	inner, _, err := object(trust, "mode")
	if err != nil {
		if fault == configTypes {
			return appendMode, nil
		}
		return "", fmt.Errorf("trust: %w", err)
	}
	mode := inner["mode"]
	if mode == nil || string(mode) == "null" && fault != configNullFails {
		return appendMode, nil
	}
	var s string
	if err := json.Unmarshal(mode, &s); (err != nil || string(mode) == "null") && fault != configTypes {
		return "", errors.New("trust.mode is no string")
	}
	switch s {
	case "":
		return appendMode, nil
	case appendMode, exclusiveMode:
		return s, nil
	}
	if fault == configModes {
		return appendMode, nil
	}
	return "", fmt.Errorf("the trust mode %q is unknown", s)
}

// object reads one JSON object whose members are the known ones, each once,
// and what follows it.
func object(b []byte, known ...string) (members map[string]json.RawMessage, rest []byte, err error) {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, nil, errors.New("it is no JSON object")
	}
	members = map[string]json.RawMessage{}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, nil, err
		}
		name := t.(string)
		if fault == configNames {
			name = strings.ToLower(name)
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil, nil, err
		}
		found := false
		for _, k := range known {
			found = found || k == name
		}
		_, twice := members[name]
		switch {
		case !found && fault != configMembers:
			return nil, nil, fmt.Errorf("it has the member %q", name)
		case twice && fault != configDuplicates:
			return nil, nil, fmt.Errorf("it has the member %q twice", name)
		}
		members[name] = value
	}
	if _, err := d.Token(); err != nil {
		return nil, nil, err
	}
	rest, err = io.ReadAll(io.MultiReader(d.Buffered()))
	return members, rest, err
}
