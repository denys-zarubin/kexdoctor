package tlsscan

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// Name is the scanner's name on the command line and in Asset.Scanner.
const Name = "tls"

// Defaults for an Env that leaves these unset. scan.NewEnv sets the same.
const (
	defaultTimeout     = 10 * time.Second
	defaultConcurrency = 8
)

// Scanner probes the TLS servers the user listed.
type Scanner struct {
	// roots replaces the system trust store. Tests set it; it is nil in
	// production.
	roots *x509.CertPool
}

func init() { scan.Register(&Scanner{}) }

// Name implements scan.Scanner.
func (*Scanner) Name() string { return Name }

// Description implements scan.Scanner.
func (*Scanner) Description() string {
	return "TLS servers given as targets: key exchange groups, protocol versions and certificate chain (connects to each target)"
}

// job is one target to probe, or the reason it cannot be.
type job struct {
	target target
	err    error
}

// Scan probes every target, at most Options.Concurrency at a time, and
// returns one endpoint asset per target plus its certificates. A target that
// cannot be reached or parsed still yields an endpoint asset, with the error
// attr set; it never fails the scan.
func (s *Scanner) Scan(ctx context.Context, env *scan.Env) (scan.Result, error) {
	if len(env.Opts.TLSTargets) == 0 {
		return scan.Result{Skipped: "no TLS targets given"}, nil
	}
	p := &prober{timeout: env.Opts.Timeout, now: env.Now, roots: s.roots}
	if p.timeout <= 0 {
		p.timeout = defaultTimeout
	}
	if p.now.IsZero() {
		p.now = time.Now()
	}
	workers := env.Opts.Concurrency
	if workers <= 0 {
		workers = defaultConcurrency
	}

	jobs := parseTargets(env.Opts.TLSTargets)
	endpoints := make([]*endpoint, len(jobs))
	slots := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, j := range jobs {
		if j.err != nil {
			continue
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			endpoints[i] = p.run(ctx, j.target)
		})
	}
	wg.Wait()

	res := scan.Result{Network: true}
	failed := 0
	for i, j := range jobs {
		if j.err != nil {
			failed++
			env.Logf("tls: target %q: %v", printable(j.target.raw), j.err)
			res.Assets = append(res.Assets, invalidTargetAsset(j))
			continue
		}
		ep := endpoints[i]
		if ep.err != "" {
			failed++
			env.Logf("tls: %s: %s", j.target.addr(), ep.err)
		}
		res.Assets = append(res.Assets, ep.assets(p.now)...)
	}
	res.Partial = partialReason(failed, len(jobs), ctx.Err())
	return res, nil
}

// parseTargets parses the user's list, keeping its order and dropping exact
// repeats of a target.
func parseTargets(raw []string) []job {
	var jobs []job
	seen := map[string]bool{}
	for _, r := range raw {
		t, err := parseTarget(r)
		key := t.key()
		if err != nil {
			key = "invalid|" + r
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		jobs = append(jobs, job{target: t, err: err})
	}
	return jobs
}

// invalidTargetAsset records a target that could not be parsed, so that a
// typo shows up in the report instead of silently shrinking the scan.
func invalidTargetAsset(j job) model.Asset {
	shown := printable(j.target.raw)
	a := model.Asset{
		ID:       model.NewAssetID(model.KindTLSEndpoint, "invalid", j.target.raw),
		Kind:     model.KindTLSEndpoint,
		Name:     shown,
		Usage:    model.UsageKeyExchange,
		Location: model.Location{Host: shown},
		Scanner:  Name,
	}
	a.SetAttr(AttrTarget, shown)
	a.SetAttr(AttrError, "invalid target: "+j.err.Error())
	return a
}

func partialReason(failed, total int, ctxErr error) string {
	var parts []string
	if failed > 0 {
		parts = append(parts, fmt.Sprintf("%d of %d targets could not be probed", failed, total))
	}
	if ctxErr != nil {
		parts = append(parts, "the scan was cancelled before every probe finished")
	}
	return strings.Join(parts, "; ")
}
