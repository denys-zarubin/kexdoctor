package version

import (
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

func TestResolve(t *testing.T) {
	vcs := &debug.BuildInfo{
		Main: debug.Module{Version: "v0.3.1"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "0123456789abcdef0123456789abcdef01234567"},
			{Key: "vcs.time", Value: "2026-12-06T09:14:00Z"},
			{Key: "vcs.modified", Value: "true"},
		},
	}
	tests := []struct {
		name                  string
		version, commit, date string
		bi                    *debug.BuildInfo
		want                  Build
	}{
		{
			name: "no information at all",
			want: Build{Version: "dev"},
		},
		{
			name:    "link-time values win over the toolchain's",
			version: "v1.2.3", commit: "abc1234", date: "2026-12-01",
			bi:   vcs,
			want: Build{Version: "1.2.3", Commit: "abc1234", Date: "2026-12-01"},
		},
		{
			name:    "go install of a tagged version",
			version: "dev",
			bi:      vcs,
			want:    Build{Version: "0.3.1", Commit: "0123456789ab-dirty", Date: "2026-12-06T09:14:00Z"},
		},
		{
			name:    "build from a checkout without version control",
			version: "dev",
			bi:      &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}},
			want:    Build{Version: "dev"},
		},
		{
			name:    "clean checkout",
			version: "dev",
			bi: &debug.BuildInfo{Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "abcdef"},
				{Key: "vcs.modified", Value: "false"},
			}},
			want: Build{Version: "dev", Commit: "abcdef"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolve(tt.version, tt.commit, tt.date, tt.bi)
			tt.want.Go, tt.want.OS, tt.want.Arch = runtime.Version(), runtime.GOOS, runtime.GOARCH
			if got != tt.want {
				t.Errorf("resolve() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestString(t *testing.T) {
	b := Build{Version: "0.1.0", Commit: "1a2b3c4d5e6f", Date: "2026-12-06", Go: "go1.27.3", OS: "linux", Arch: "amd64"}
	if got, want := b.String(), "kexdoctor 0.1.0 (commit 1a2b3c4d5e6f, built 2026-12-06, go1.27.3, linux/amd64)"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	b = Build{Version: "dev", Go: "go1.27.3", OS: "darwin", Arch: "arm64"}
	if got, want := b.String(), "kexdoctor dev (go1.27.3, darwin/arm64)"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func TestInfoMatchesCurrent(t *testing.T) {
	info, cur := Info(), Current()
	if info.Name != Name || info.Version != cur.Version || info.Commit != cur.Commit {
		t.Errorf("Info() = %+v, Current() = %+v", info, cur)
	}
	if info.Version == "" {
		t.Error("the version is never empty")
	}
	if !strings.HasPrefix(String(), Name+" "+cur.Version) {
		t.Errorf("String() = %q", String())
	}
}
