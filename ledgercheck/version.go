package main

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/mod/semver"
)

const number = `(0|[1-9][0-9]*)`

var (
	// releaseRe is a release, vX.Y.Z, with its major and minor in its groups.
	releaseRe = regexp.MustCompile(`^v` + number + `\.` + number + `\.` + number + `$`)
	// preRe is a pre-release, vX.Y.Z-dev.N or -rc.N, N from 1, with the
	// release it comes before in its first group.
	preRe = regexp.MustCompile(`^(v` + number + `\.` + number + `\.` + number + `)-(?:dev|rc)\.[1-9][0-9]*$`)
)

// changelogHead is the version a CHANGELOG.md's first second-level heading
// names, which must be a release and nothing else.
func changelogHead(text string) (string, error) {
	for _, line := range strings.Split(text, "\n") {
		if head, ok := strings.CutPrefix(line, "## "); ok {
			if head = strings.TrimSpace(head); !releaseRe.MatchString(head) {
				return "", fmt.Errorf("the first version heading is %q, want ## vX.Y.Z", line)
			}
			return head, nil
		}
	}
	return "", errors.New("no version heading (## vX.Y.Z)")
}

// newestRelease is the highest release among versions, or "" with none.
// Pre-releases do not count.
func newestRelease(versions []string) string {
	newest := ""
	for _, v := range versions {
		if releaseRe.MatchString(v) && (newest == "" || semver.Compare(v, newest) > 0) {
			newest = v
		}
	}
	return newest
}

// nextMinor is the version a pre-release branch's change is of, given the newest
// release: the next minor, or v0.1.0 when there is no release.
func nextMinor(newest string) (string, error) {
	if newest == "" {
		return "v0.1.0", nil
	}
	m := releaseRe.FindStringSubmatch(newest)
	minor, err := strconv.Atoi(m[2])
	if err != nil {
		return "", fmt.Errorf("the release %s: %w", newest, err)
	}
	return fmt.Sprintf("v%s.%d.0", m[1], minor+1), nil
}
