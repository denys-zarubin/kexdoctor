package sysrules

import (
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/algo"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

func TestRegistry(t *testing.T) {
	srcs, err := policy.Sources()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, r := range rules.All() {
		if !ownRule(r.ID) {
			continue
		}
		seen[r.ID]++
		if r.Title == "" || r.Summary == "" || r.Check == nil {
			t.Errorf("%s: incomplete rule", r.ID)
		}
		if len(r.Kinds) == 0 {
			t.Errorf("%s: no Kinds", r.ID)
		}
		if n := strings.Count(r.Summary, ". ") + 1; n < 2 || n > 4 {
			t.Errorf("%s: Summary has %d sentences, want two or three: %s", r.ID, n, r.Summary)
		}
		for _, s := range r.Sources {
			if _, ok := srcs[s]; !ok {
				t.Errorf("%s: source %q is not in sources.json", r.ID, s)
			}
		}
		if got, ok := rules.Get(strings.ToLower(r.ID)); !ok || got.ID != r.ID {
			t.Errorf("%s: not found through rules.Get", r.ID)
		}
		for _, w := range bannedWords {
			if w.MatchString(r.Title + "\n" + r.Summary) {
				t.Errorf("%s: banned word %q in rule title or summary", r.ID, w)
			}
		}
	}
	for _, id := range ownRuleIDs {
		if seen[id] != 1 {
			t.Errorf("rule %s registered %d times, want 1", id, seen[id])
		}
	}
}

// bannedWords come from docs/STYLE.md and the catalog's rule 4.
var bannedWords = func() []*regexp.Regexp {
	words := []string{
		"broken", "insecure", "vulnerable", "unsafe", "dangerous", "cracked", "compromised", "dead",
		"simply", "just", "easily", "quantum-safe", "quantum-proof", "military-grade", "future-proof",
		"bulletproof", "seamless", "robust", "powerful", "comprehensive", "cutting-edge", "leverage",
		"unlock", "elevate", "empower", "streamline", "effortless", "crucial", "vital", "essential",
		"of course", "note that", "it is important to",
	}
	out := make([]*regexp.Regexp, len(words))
	for i, w := range words {
		out[i] = regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(w) + `\b`)
	}
	return out
}()

// policyReasons returns every Reason text of a policy. Rules quote them
// verbatim in Why, and they are the policy author's words, not this
// package's, so the word check removes them first.
func policyReasons(p *policy.Policy) []string {
	var out []string
	for _, r := range p.AllRules() {
		if r.Reason != "" {
			out = append(out, strings.TrimSpace(r.Reason))
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// forEachFinding runs every scenario under every policy.
func forEachFinding(t *testing.T, fn func(scenario, policyID string, p *policy.Policy, assets []model.Asset, f model.Finding)) int {
	t.Helper()
	sc := scenarios()
	names := sortedKeys(sc)
	n := 0
	for _, pid := range allPolicies {
		p := loadPolicy(t, pid)
		for _, name := range names {
			for _, f := range eval(t, pid, sc[name], "") {
				n++
				fn(name, pid, p, sc[name], f)
			}
		}
	}
	return n
}

func TestNoBannedWords(t *testing.T) {
	n := forEachFinding(t, func(sc, pid string, p *policy.Policy, _ []model.Asset, f model.Finding) {
		text := findingText(f)
		for _, r := range policyReasons(p) {
			text = strings.ReplaceAll(text, r, "")
		}
		// The compat notes are data of another package, quoted with a label.
		for _, w := range bannedWords {
			if loc := w.FindStringIndex(text); loc != nil {
				lo, hi := max(0, loc[0]-60), min(len(text), loc[1]+60)
				t.Errorf("%s/%s %s: banned word %q near %q", sc, pid, f.RuleID, w, text[lo:hi])
			}
		}
		if strings.Contains(text, "!") {
			t.Errorf("%s/%s %s: exclamation mark in text", sc, pid, f.RuleID)
		}
		if strings.Contains(text, "—") {
			t.Errorf("%s/%s %s: em dash in text", sc, pid, f.RuleID)
		}
	})
	if n < 100 {
		t.Fatalf("only %d findings were checked; the scenarios are not producing output", n)
	}
}

var inventoryRules = map[string]bool{"WG-PSK-002": true, "SYS-INV-001": true, "TS-PEER-001": true}

func TestEveryFindingIsComplete(t *testing.T) {
	srcs, err := policy.Sources()
	if err != nil {
		t.Fatal(err)
	}
	tagRE := regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	forEachFinding(t, func(sc, pid string, _ *policy.Policy, assets []model.Asset, f model.Finding) {
		id := sc + "/" + pid + " " + f.RuleID + " " + f.Title
		if f.ID == "" || f.Title == "" || f.Why == "" || len(f.Evidence) == 0 {
			t.Errorf("%s: missing ID, title, why or evidence", id)
		}
		if strings.HasSuffix(f.Title, ".") || f.Title[0] < 'A' || f.Title[0] > 'Z' {
			if !strings.HasPrefix(f.Title, "age ") && !strings.HasPrefix(f.Title, "curl ") && !strings.HasPrefix(f.Title, "git ") &&
				!strings.HasPrefix(f.Title, "openssl ") && !strings.HasPrefix(f.Title, "python ") && !strings.HasPrefix(f.Title, "nginx ") &&
				!strings.HasPrefix(f.Title, "nodejs ") {
				t.Errorf("%s: title should start with a capital or a program name and have no final period", id)
			}
		}
		if len(f.AssetIDs) == 0 {
			t.Errorf("%s: no asset IDs", id)
		}
		known := map[string]bool{}
		for _, a := range assets {
			known[a.ID] = true
		}
		for _, aid := range f.AssetIDs {
			if !known[aid] {
				t.Errorf("%s: asset ID %s is not among the scanned assets", id, aid)
			}
		}
		if f.Location.String() == "" {
			t.Errorf("%s: empty location", id)
		}
		if len(f.Sources) == 0 {
			t.Errorf("%s: no sources", id)
		}
		for _, s := range f.Sources {
			if _, ok := srcs[s]; !ok {
				t.Errorf("%s: unknown source %q", id, s)
			}
		}
		if len(f.Tags) == 0 {
			t.Errorf("%s: no tags", id)
		}
		for _, tag := range f.Tags {
			if !tagRE.MatchString(tag) {
				t.Errorf("%s: tag %q is not a lower-case word", id, tag)
			}
		}
		if model.WaveRank(f.Wave) >= len(model.Waves) {
			t.Errorf("%s: bad wave %q", id, f.Wave)
		}
		if inventoryRules[f.RuleID] {
			if f.Severity != model.SeverityInfo || f.Wave != model.WaveWatch {
				t.Errorf("%s: inventory finding must be watch/info, got %s/%s", id, f.Wave, f.Severity)
			}
			if f.RuleID != "TS-PEER-001" && f.Fix != nil {
				t.Errorf("%s: inventory finding has a fix", id)
			}
			return
		}
		if f.Fix == nil {
			t.Errorf("%s: no fix", id)
			return
		}
		if !strings.HasSuffix(f.Fix.Summary, ".") || strings.Count(f.Fix.Summary, ". ") > 0 {
			t.Errorf("%s: fix summary must be one sentence: %q", id, f.Fix.Summary)
		}
		if len(f.Fix.Steps) == 0 {
			t.Errorf("%s: fix has no steps", id)
		}
		for _, s := range f.Fix.Steps {
			if s.Text == "" {
				t.Errorf("%s: step without text", id)
			}
			if bare := unquoted(s.Command); strings.ContainsAny(bare, "\n;") || strings.Contains(bare, "&&") {
				t.Errorf("%s: more than one command in a step: %q", id, s.Command)
			}
		}
		if strings.Contains(f.Fix.Verify, "\n") {
			t.Errorf("%s: verify must be one command: %q", id, f.Fix.Verify)
		}
		if f.Fix.Auto {
			t.Errorf("%s: nothing in this package is applied by kexdoctor fix", id)
		}
	})
}

// unquoted removes the quoted parts of a shell command, so that separators
// inside an argument (python3 -c "import ssl;print(...)") are not counted.
func unquoted(cmd string) string {
	var b strings.Builder
	quote := byte(0)
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		switch {
		case quote == 0 && (ch == '"' || ch == '\''):
			quote = ch
		case quote != 0 && ch == quote:
			quote = 0
		case quote == 0:
			b.WriteByte(ch)
		}
	}
	return b.String()
}

// TestCommandsUseSupportedAlgorithms checks that a fix command names an
// algorithm only when the scanned software lists it or the policy sets it as
// the target the fix is moving to.
func TestCommandsUseSupportedAlgorithms(t *testing.T) {
	tokenRE := regexp.MustCompile(`[A-Za-z0-9@._-]+`)
	schemes := []model.Scheme{model.SchemeSSHKex, model.SchemeSSHKey, model.SchemeTLSGroup, model.SchemeAge}
	checked := 0
	forEachFinding(t, func(sc, pid string, p *policy.Policy, assets []model.Asset, f model.Finding) {
		allowed := map[string]bool{strings.ToLower(p.Param("tls_target_group")): true}
		for _, a := range assets {
			for _, al := range a.Algorithms {
				if al.Role == model.RoleSupported {
					allowed[strings.ToLower(al.Raw)] = true
				}
			}
		}
		for _, cmd := range commands(f) {
			for _, tok := range tokenRE.FindAllString(cmd, -1) {
				for _, scheme := range schemes {
					if !algo.Parse(scheme, tok, 0).Known {
						continue
					}
					checked++
					if !allowed[strings.ToLower(tok)] {
						t.Errorf("%s/%s %s: command %q names %s, which no scanned program lists", sc, pid, f.RuleID, cmd, tok)
					}
					break
				}
			}
		}
	})
	if checked == 0 {
		t.Fatal("no command named an algorithm; the check is not exercising anything")
	}
}

func TestDeterministic(t *testing.T) {
	sc := scenarios()
	for _, pid := range allPolicies {
		for _, name := range sortedKeys(sc) {
			a := eval(t, pid, sc[name], "")
			b := eval(t, pid, sc[name], "")
			if !reflect.DeepEqual(a, b) {
				t.Errorf("%s/%s: two runs differ", name, pid)
			}
		}
	}
}

// TestRulesDoNotModifyAssets guards the contract of rules.Rule.Check.
func TestRulesDoNotModifyAssets(t *testing.T) {
	sc := scenarios()
	for _, name := range sortedKeys(sc) {
		before := scenarios()[name]
		eval(t, "nsa-2026-12", sc[name], "")
		if !reflect.DeepEqual(before, sc[name]) {
			t.Errorf("%s: assets changed during evaluation", name)
		}
	}
}

// TestNoFindingIsDropped makes sure no two findings of one rule share an ID,
// which rules.Evaluate would silently merge.
func TestNoFindingIsDropped(t *testing.T) {
	sc := scenarios()
	for _, pid := range allPolicies {
		p := loadPolicy(t, pid)
		for _, name := range sortedKeys(sc) {
			c := rules.NewContext(p, sc[name], testNow)
			for _, r := range rules.All() {
				if !ownRule(r.ID) {
					continue
				}
				ids := map[string]bool{}
				for _, f := range r.Check(c) {
					if f.RuleID != r.ID {
						t.Errorf("%s: finding carries rule ID %q", r.ID, f.RuleID)
					}
					f.Finish()
					if ids[f.ID] {
						t.Errorf("%s/%s %s: two findings share an ID (%s)", name, pid, r.ID, f.Title)
					}
					ids[f.ID] = true
				}
			}
		}
	}
}

func TestEmptyInputProducesNothing(t *testing.T) {
	for _, pid := range allPolicies {
		if got := eval(t, pid, nil, ""); len(got) != 0 {
			t.Errorf("%s: %d findings from no assets", pid, len(got))
		}
	}
}
