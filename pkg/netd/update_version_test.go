/*
Copyright The k3sm Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package netd

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"k3sm.io/apis/buildversion"
)

// testSum is a well-formed archive digest for a payload no archive is read for.
var testSum = strings.Repeat("a", 64)

// checkPayloadVersion parses a payload naming version, with and without the
// downgrade permission, and requires both to be accepted when want is empty or
// to be refused with want in the reason.
func checkPayloadVersion(t *testing.T, version, want string) {
	t.Helper()
	for _, allowDowngrade := range []bool{false, true} {
		p, err := parseUpdatePayload(payloadJSON(t, version, testSum, "", allowDowngrade))
		if want == "" {
			if err != nil || p.Version != version {
				t.Errorf("payload version %q, allowDowngrade %t = %q, %v; want it accepted", version, allowDowngrade, p.Version, err)
			}
			continue
		}
		if !errors.Is(err, errUpdateRefused) || !strings.Contains(err.Error(), want) {
			t.Errorf("payload version %q, allowDowngrade %t: err = %v, want a refusal containing %q", version, allowDowngrade, err, want)
		}
		if p != (updatePayload{}) {
			t.Errorf("payload version %q: a refusal returned the payload %+v", version, p)
		}
	}
}

// TestPayloadGrammar is the gate on what a signed payload may name: a release
// tag or a cut candidate tag, and nothing else, whatever it allows.
func TestPayloadGrammar(t *testing.T) {
	cases := []struct {
		name, version string
		want          string // the reason, or empty when accepted
	}{
		{"a release", "v0.3.2", ""},
		{"a candidate", "v0.3.2-rc.1", ""},
		{"the highest candidate", "v0.3.2-rc.9999", ""},
		{"the largest numbers", "v999999999.999999999.999999999", ""},

		{"a release without the v", "0.3.2", "does not start with v"},
		{"a candidate without the v", "0.3.2-rc.1", "does not start with v"},
		{"candidate zero", "v0.3.2-rc.0", "its class is candidate-zero"},
		{"a roll build", "v0.3.2-rc.0.57", "its class is roll"},
		{"a roll build with a commit", "v0.3.2-rc.0.57+2eda966a1b2c", "its class is roll"},
		{"a full build", "v0.3.2-full.57", "its class is full"},
		{"a full build in the node spelling", "v0.3.2-full.57.2eda966a1b2c", "its class is full"},
		{"a test build", "v0.3.2-test.57", "its class is test"},
		{"a dirty roll build", "v0.3.2-rc.0.57+2eda966a1b2c.dirty", "modified tree"},
		{"a dirty full build", "v0.3.2-full.57+2eda966a1b2c.dirty", "modified tree"},
		{"a dirty test build", "v0.3.2-test.57+2eda966a1b2c.dirty", "modified tree"},

		{"an unstamped build", "dev", "not a release tag"},
		{"an old development build", "v0.1.0-dev.2eda966a1b2c", "not a release tag"},
		{"a snapshot", "v0.3.2-snapshot-2eda966", "not a release tag"},
		{"a pseudo-version", "v0.3.2-0.20261015120000-0123456789ab", "not a release tag"},
		{"another prerelease", "v0.3.2-alpha.1", "not a release tag"},
		{"a release with a tail", "v0.3.2+2eda966a1b2c", "not a release tag"},
		{"a candidate with a tail", "v0.3.2-rc.1+2eda966a1b2c", "not a release tag"},

		{"an empty string", "", "not a release tag"},
		{"a bare v", "v", "not a release tag"},
		{"two numbers", "v0.3", "not a release tag"},
		{"an uppercase V", "V0.3.2", "not a release tag"},
		{"a doubled v", "vv0.3.2", "not a release tag"},
		{"a leading zero", "v0.03.2", "not a release tag"},
		{"a leading space", " v0.3.2", "not a release tag"},
		{"a trailing space", "v0.3.2 ", "not a release tag"},
		{"a trailing newline", "v0.3.2\n", "not a release tag"},
		{"a trailing NUL", "v0.3.2\x00", "not a release tag"},
		{"a plus sign", "v0.+3.2", "not a release tag"},
		{"a minus sign", "v-0.3.2", "not a release tag"},
		{"a signed candidate number", "v0.3.2-rc.+1", "not a release tag"},
		{"a non-ASCII digit", "v0.\uff13.2", "not a release tag"},
		{"a non-ASCII candidate digit", "v0.3.2-rc.\uff11", "not a release tag"},
		{"a number over the limit", "v1000000000.0.0", "not a release tag"},
		{"a candidate number over the limit", "v0.3.2-rc.10000", "not a release tag"},
		{"an over-long string", "v0.3.2-rc." + strings.Repeat("1", 4096), "not a release tag"},
		{"a flag", "--allow-non-release", "not a release tag"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { checkPayloadVersion(t, tc.version, tc.want) })
	}

	t.Run("an over-long string is not echoed", func(t *testing.T) {
		_, err := parsePayloadVersion("v0.3.2-rc." + strings.Repeat("1", 4096))
		if err == nil || strings.Contains(err.Error(), "1111") {
			t.Fatalf("err = %v, want a refusal without the string", err)
		}
	})

	// Every shared case: accepted exactly when it is a release or a candidate
	// and is spelled as a tag.
	t.Run("corpus", func(t *testing.T) {
		accepted, refused := 0, 0
		for line := range strings.Lines(buildversion.Corpus) {
			line = strings.TrimSuffix(line, "\n")
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			cols := strings.SplitN(line, " ", 3)
			if len(cols) != 3 {
				t.Fatalf("corpus line %q does not have three columns", line)
			}
			class, version := cols[0], cols[2]
			if (class == "release" || class == "candidate") && strings.HasPrefix(version, "v") {
				accepted++
				checkPayloadVersion(t, version, "")
				continue
			}
			refused++
			checkPayloadVersion(t, version, "not a release tag")
		}
		if accepted == 0 || refused == 0 {
			t.Fatalf("the corpus gave %d accepted and %d refused cases, want both", accepted, refused)
		}
	})

	t.Run("a signed payload for a full build never reaches the archive", func(t *testing.T) {
		h := newUpdateHarness(t, selfUID())
		args := h.request(releaseMembers("ADHOC"), "v0.3.2-full.57", "", true)
		args.ArchivePath = filepath.Join(filepath.Dir(args.ArchivePath), "absent.tar.gz") // a read would fail differently
		h.mustRefuse(h.apply(args), "not a release tag")
	})

	t.Run("the payload signature is checked before its version", func(t *testing.T) {
		h := newUpdateHarness(t, selfUID())
		args := h.request(releaseMembers("ADHOC"), "v0.3.2-full.57", "", true)
		args.Signature = sign(t, newKey(t), args.Payload)
		h.mustRefuse(h.apply(args), "the payload signature does not verify")
	})
}

// TestCheckNotDowngrade holds the downgrade rule over the installed and payload
// classes: only a release or candidate at or above an installed release or
// candidate proceeds.
func TestCheckNotDowngrade(t *testing.T) {
	const (
		older     = "is below the installed"
		unordered = "cannot be ordered against the installed"
		notTag    = "is not a release tag"
	)
	cases := []struct {
		installed, payload string
		want               string // the reason, or empty when it proceeds
	}{
		// Release and candidate, each against each.
		{"v0.2.0", "v0.2.0", ""},
		{"0.2.0", "v0.2.0", ""},
		{"v0.2.0", "v0.2.1", ""},
		{"v0.2.0", "v0.10.0", ""},
		{"v0.10.0", "v0.2.0", older},
		{"v0.99.99", "v1.0.0", ""},
		{"v1.0.0", "v0.99.99", older},
		{"v0.2.0-rc.1", "v0.2.0", ""},
		{"v0.2.1-rc.1", "v0.2.0", older},
		{"v0.2.0", "v0.2.0-rc.1", older},
		{"v0.2.0", "v0.2.1-rc.1", ""},
		{"v0.2.0-rc.2", "v0.2.0-rc.2", ""},
		{"v0.2.0-rc.2", "v0.2.0-rc.10", ""},
		{"v0.2.0-rc.10", "v0.2.0-rc.2", older},

		// An installed build of any other class has no order, however low its
		// numbers are.
		{"v0.1.0-rc.0", "v0.2.0", unordered},
		{"v0.1.0-rc.0.57", "v0.2.0", unordered},
		{"v0.1.0-rc.0.57+2eda966a1b2c", "v0.2.0-rc.1", unordered},
		{"v0.1.0-full.57", "v0.2.0", unordered},
		{"v0.1.0-full.57+2eda966a1b2c", "v0.2.0-rc.1", unordered},
		{"v0.1.0-test.57", "v0.2.0", unordered},
		{"v0.1.0-test.57+2eda966a1b2c", "v0.2.0-rc.1", unordered},
		{"v0.1.0-full.57+2eda966a1b2c.dirty", "v0.2.0", unordered},
		{"dev", "v0.2.0", unordered},
		{"0.1.0-dev.2eda966a1b2c", "v0.2.0", unordered},
		{"v0.2.1-0.20261015120000-0123456789ab", "v0.2.0", unordered},
		{"v0.1.0-alpha", "v0.2.0", unordered},
		{"v0.1.0+build.5", "v0.2.0", unordered},
		{"v0.1", "v0.2.0", unordered},

		// A payload of any other class is refused here too, also over an
		// installed build of its own class.
		{"v0.1.0", "v0.2.0-rc.0", notTag},
		{"v0.1.0", "v0.2.0-rc.0.57", notTag},
		{"v0.2.0-rc.0.56", "v0.2.0-rc.0.57", notTag},
		{"v0.2.0-full.56", "v0.2.0-full.57", notTag},
		{"v0.2.0-test.56", "v0.2.0-test.57", notTag},
		{"dev", "dev", notTag},
	}
	for _, tc := range cases {
		t.Run(tc.payload+" over "+tc.installed, func(t *testing.T) {
			s := &Server{installedVersion: func(context.Context, string) (string, error) { return tc.installed, nil }}
			got, err := s.checkNotDowngrade(t.Context(), "installed-k3sm", tc.payload)
			if tc.want == "" {
				if err != nil || got != tc.installed {
					t.Fatalf("checkNotDowngrade = %q, %v; want %q to proceed", got, err, tc.installed)
				}
				return
			}
			if got != "" || !errors.Is(err, errUpdateRefused) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("checkNotDowngrade = %q, %v; want a refusal containing %q", got, err, tc.want)
			}
		})
	}

	t.Run("an installed version that cannot be read", func(t *testing.T) {
		probeErr := errors.New("probe failed")
		s := &Server{installedVersion: func(context.Context, string) (string, error) { return "", probeErr }}
		if _, err := s.checkNotDowngrade(t.Context(), "installed-k3sm", "v0.2.0"); !errors.Is(err, errUpdateRefused) || !errors.Is(err, probeErr) {
			t.Fatalf("err = %v, want a refusal wrapping the probe error", err)
		}
	})

	t.Run("the downgrade permission installs a release over an unordered build", func(t *testing.T) {
		h := newUpdateHarness(t, selfUID())
		h.version = "dev"
		if resp := h.apply(h.request(releaseMembers("ADHOC"), "v0.2.0", "", true)); !resp.OK {
			t.Fatalf("resp = %+v, want an install", resp)
		}
	})
}

// TestInstallerArgv holds the whole command line of the staged installer: the
// override for a build that is not a release never appears, and a payload that
// asks for it is refused.
func TestInstallerArgv(t *testing.T) {
	const override = "--allow-non-release"
	dir := filepath.Join("staging", "set")
	base := []string{filepath.Join(dir, "k3sm"), "install", "--from-staging", dir}
	for _, version := range []string{"v0.3.2", "v0.3.2-rc.1"} {
		for _, policy := range []string{"", "if-signed", "required"} {
			for _, allowDowngrade := range []bool{false, true} {
				p, err := parseUpdatePayload(payloadJSON(t, version, testSum, policy, allowDowngrade))
				if err != nil {
					t.Fatal(err)
				}
				want := slices.Clone(base)
				if allowDowngrade {
					want = append(want, "--allow-downgrade")
				}
				got := installerArgv(dir, p)
				if !slices.Equal(got, want) || slices.Contains(got, override) {
					t.Errorf("installerArgv(%s, policy %q, allowDowngrade %t) = %q, want %q", version, policy, allowDowngrade, got, want)
				}
			}
		}
	}

	for _, field := range []string{"allowNonRelease", "allow-non-release", "args"} {
		raw, err := json.Marshal(map[string]any{"version": "v0.3.2", "url": "", "sha256": testSum, "signature": "", field: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseUpdatePayload(raw); !errors.Is(err, errUpdateRefused) {
			t.Errorf("a payload with the field %q: err = %v, want a refusal", field, err)
		}
	}
}

// TestVersionOutputLineOne pins the "k3sm <tag>" first line of `k3sm version`
// and that no later line changes what is read.
func TestVersionOutputLineOne(t *testing.T) {
	cases := []struct {
		name, out, want string
		wantErr         bool
	}{
		{"the tag alone", "k3sm v0.2.0", "v0.2.0", false},
		{"the tag and the details", "k3sm v0.2.0\n  commit: abc\n", "v0.2.0", false},
		{"an unstamped build", "k3sm dev\n  commit: abc\n", "dev", false},
		{"a forged later version line", "k3sm v0.3.0\nk3sm v0.1.0\n", "v0.3.0", false},
		{"a forged later build tier", "k3sm v0.2.0-full.57\n  buildTier: release\n", "v0.2.0-full.57", false},
		{"another program", "something else\n", "", true},
		{"no tag", "k3sm\n", "", true},
		{"a third word", "k3sm v0.2.0 release\n", "", true},
		{"two spaces", "k3sm  v0.2.0\n", "", true},
		{"the version on the second line", "\nk3sm v0.2.0\n", "", true},
		{"nothing", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseVersionOutput(tc.out)
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("parseVersionOutput(%q) = %q, %v; want %q, error %t", tc.out, got, err, tc.want, tc.wantErr)
			}
		})
	}

	// The same through the decision: a later line makes no refused update pass.
	for _, out := range []string{
		"k3sm v0.3.0\nk3sm v0.1.0\n",
		"k3sm v0.1.0-full.57\n  buildTier: release\nk3sm v0.1.0\n",
	} {
		s := &Server{installedVersion: func(context.Context, string) (string, error) { return parseVersionOutput(out) }}
		if _, err := s.checkNotDowngrade(t.Context(), "installed-k3sm", "v0.2.0"); !errors.Is(err, errUpdateRefused) {
			t.Errorf("installed output %q: err = %v, want a refusal", out, err)
		}
	}
}
