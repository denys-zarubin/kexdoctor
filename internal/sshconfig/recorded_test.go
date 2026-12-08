package sshconfig

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The types below mirror testdata/record/main.go, which produced
// testdata/recorded/openssh.json by running the real ssh and sshd.

type recording struct {
	Version string         `json:"version"`
	Lists   []recordedList `json:"lists"`
	Client  []recordedCase `json:"client"`
	Server  []recordedCase `json:"server"`
}

type recordedList struct {
	Keyword   string   `json:"keyword"`
	Defaults  []string `json:"defaults"`
	Supported []string `json:"supported"`
	Cases     []struct {
		Spec     string   `json:"spec"`
		Want     []string `json:"want"`
		Rejected bool     `json:"rejected"`
	} `json:"cases"`
}

type recordedCase struct {
	Name     string              `json:"name"`
	Files    map[string]string   `json:"files"`
	Host     string              `json:"host"`
	Keys     []string            `json:"keys"`
	Want     map[string][]string `json:"want"`
	Default  []string            `json:"default"`
	Rejected bool                `json:"rejected"`
	Message  string              `json:"message"`
}

// recordedDir is where the files of a recorded case live in the tests.
const recordedDir = "/fx"

func loadRecording(t *testing.T) recording {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "recorded", "openssh.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec recording
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if len(rec.Lists) == 0 || len(rec.Client) == 0 || len(rec.Server) == 0 {
		t.Fatalf("recording is incomplete: %d lists, %d client cases, %d server cases",
			len(rec.Lists), len(rec.Client), len(rec.Server))
	}
	return rec
}

// files returns the case's files as they would sit in recordedDir.
func (c recordedCase) fileMap() map[string]string {
	out := map[string]string{}
	for name, content := range c.Files {
		out[recordedDir+"/"+name] = strings.ReplaceAll(content, "{{DIR}}", recordedDir)
	}
	return out
}

func (c recordedCase) isDefault(key string) bool {
	for _, k := range c.Default {
		if k == key {
			return true
		}
	}
	return false
}

// printed renders the values of a keyword the way `ssh -G` and `sshd -G`
// print them: one line per value, except that SetEnv prints one line per
// variable.
func printed(s Settings, key string) []string {
	var out []string
	for _, v := range s.All(key) {
		if key == "setenv" {
			out = append(out, v.Args...)
			continue
		}
		out = append(out, v.Value)
	}
	return out
}

// TestRecordedAlgorithmLists replays `ssh -G -o Keyword=spec` for every
// algorithm list keyword.
func TestRecordedAlgorithmLists(t *testing.T) {
	rec := loadRecording(t)
	for _, list := range rec.Lists {
		for _, c := range list.Cases {
			t.Run(list.Keyword+"="+c.Spec, func(t *testing.T) {
				got, err := AssembleAlgorithmList(list.Keyword, list.Defaults, list.Supported, c.Spec)
				switch {
				case c.Rejected && err == nil:
					t.Errorf("AssembleAlgorithmList accepted a value %s rejects; got %q", rec.Version, got)
				case !c.Rejected && err != nil:
					t.Errorf("AssembleAlgorithmList: %v; %s prints %q", err, rec.Version, c.Want)
				case !c.Rejected:
					wantStrings(t, "AssembleAlgorithmList", got, c.Want)
				}
				if c.Rejected || needsSupportedSet(c.Spec, list.Supported) {
					return
				}
				wantStrings(t, "ApplyAlgorithmList", ApplyAlgorithmList(list.Defaults, c.Spec), c.Want)
			})
		}
	}
}

// needsSupportedSet reports whether ssh's answer for spec depends on the set
// of supported algorithms, which ApplyAlgorithmList does not have: a
// wildcard to expand or an unsupported name to drop in the '+', '^' and
// plain forms.
func needsSupportedSet(spec string, supported []string) bool {
	if strings.HasPrefix(spec, "-") {
		return false
	}
	for _, name := range strings.Split(strings.TrimLeft(spec, "+^"), ",") {
		if name != "" && !contains(supported, name) {
			return true
		}
	}
	return false
}

// TestRecordedClientCases replays `ssh -G -F config host`.
func TestRecordedClientCases(t *testing.T) {
	rec := loadRecording(t)
	for _, c := range rec.Client {
		t.Run(c.Name, func(t *testing.T) {
			cfg, err := LoadClient(recordedDir+"/config", "", MapFS(c.fileMap(), "/home/nobody"))
			if err != nil {
				t.Fatalf("LoadClient: %v", err)
			}
			if c.Rejected {
				if len(cfg.Problems()) == 0 {
					t.Errorf("%s rejects this configuration (%s) but no problem was reported", rec.Version, c.Message)
				}
				return
			}
			if ps := cfg.Problems(); len(ps) != 0 {
				t.Errorf("%s accepts this configuration but problems were reported:\n%s", rec.Version, problemText(ps))
			}
			r := cfg.Resolve(c.Host)
			for _, key := range c.Keys {
				if key == "hostname" {
					want := strings.ToLower(c.Host)
					if !c.isDefault(key) {
						want = c.Want[key][0]
					}
					if got := r.HostName(); got != want {
						t.Errorf("HostName() = %q, ssh prints %q", got, want)
					}
					continue
				}
				if c.isDefault(key) {
					if r.Has(key) {
						t.Errorf("%s is set to %q, but ssh keeps its default", key, printed(r.Settings, key))
					}
					continue
				}
				wantStrings(t, key, printed(r.Settings, key), c.Want[key])
			}
		})
	}
}

// TestRecordedServerCases replays `sshd -G -f config`.
func TestRecordedServerCases(t *testing.T) {
	rec := loadRecording(t)
	for _, c := range rec.Server {
		t.Run(c.Name, func(t *testing.T) {
			cfg, err := LoadServer(recordedDir+"/config", MapFS(c.fileMap(), ""))
			if err != nil {
				t.Fatalf("LoadServer: %v", err)
			}
			if c.Rejected {
				if len(cfg.Problems()) == 0 {
					t.Errorf("%s rejects this configuration (%s) but no problem was reported", rec.Version, c.Message)
				}
				return
			}
			if ps := cfg.Problems(); len(ps) != 0 {
				t.Errorf("%s accepts this configuration but problems were reported:\n%s", rec.Version, problemText(ps))
			}
			global := cfg.Global()
			for _, key := range c.Keys {
				if c.isDefault(key) {
					if global.Has(key) {
						t.Errorf("%s is set to %q, but sshd keeps its default", key, printed(global, key))
					}
					continue
				}
				wantStrings(t, key, printed(global, key), c.Want[key])
			}
		})
	}
}
