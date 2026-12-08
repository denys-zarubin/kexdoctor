//go:build integration

package sshscan

import (
	"context"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// TestRealMachine runs the scanner against the machine at hand and checks
// only that it does not fail. It prints counts, never content.
//
//	go test -tags integration -run TestRealMachine ./internal/scan/sshscan
func TestRealMachine(t *testing.T) {
	env := scan.NewEnv(scan.Options{System: true, Timeout: 10 * time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := Scanner{}.Scan(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, a := range res.Assets {
		counts[string(a.Kind)]++
	}
	t.Logf("assets by kind: %v; partial: %t; skipped: %t", counts, res.Partial != "", res.Skipped != "")
}
