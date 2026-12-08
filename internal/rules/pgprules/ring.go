package pgprules

import (
	"fmt"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// checkKeyring is PGP-RING-001: one inventory finding for all keys of other
// people. It prints counts only; the scanner drops their user ids and this
// rule prints no key id or fingerprint either.
func checkKeyring(c *rules.Context) []model.Finding {
	type group struct {
		status  policy.Status
		sources []string
	}
	counts := map[string]int{}
	groups := map[string]*group{}
	byStatus := map[string]int{}
	var ids []string
	var first *model.Asset
	total, notValid, flagged := 0, 0, 0

	for _, a := range c.Of(model.KindPGPKey) {
		if isOwn(a) {
			continue
		}
		if first == nil {
			first = a
		}
		total++
		ids = append(ids, a.ID)
		if !isValid(a) {
			notValid++
			continue
		}
		alg, ok := keyAlgorithm(a)
		if !ok {
			byStatus[string(policy.StatusUnknown)]++
			continue
		}
		usages := usagesOf(a)
		v := policy.Verdict{Status: policy.StatusUnknown}
		use := "no stated use"
		if len(usages) > 0 {
			v = classifyKey(c, usages[0], alg)
			use = string(usages[0])
		}
		key := fmt.Sprintf("%s, %s: %s", algLabel(alg), use, v.Status)
		counts[key]++
		if groups[key] == nil {
			groups[key] = &group{status: v.Status, sources: v.Sources}
		}
		byStatus[string(v.Status)]++
		if v.Status.NeedsAction() {
			flagged++
		}
	}
	if total == 0 {
		return nil
	}

	f := model.Finding{
		RuleID: IDKeyring,
		Title: fmt.Sprintf("GnuPG keyring holds %d %s of other people, %d on algorithms the %s policy flags",
			total, plural(total, "key or subkey", "keys and subkeys"), flagged, c.Policy.ID),
		Severity: model.SeverityInfo,
		Wave:     model.WaveWatch,
		Usage:    model.UsageNone,
		AssetIDs: ids,
		Location: model.Location{Path: first.Location.Path, Detail: "other people's keys"},
		Tags:     []string{"openpgp", "gnupg", "inventory"},
	}
	f.Evidence = append(f.Evidence, fmt.Sprintf("%d %s of other people, counted from gpg --list-keys --with-colons", total, plural(total, "key or subkey", "keys and subkeys")))
	keys := sortedKeys(counts)
	for i, k := range keys {
		if i == maxExamples {
			rest := 0
			for _, r := range keys[i:] {
				rest += counts[r]
			}
			f.Evidence = append(f.Evidence, fmt.Sprintf("%d more in %d other groups", rest, len(keys)-i))
			break
		}
		f.Evidence = append(f.Evidence, fmt.Sprintf("%d x %s", counts[k], k))
		if groups[k].status.NeedsAction() {
			f.Sources = appendUnique(f.Sources, groups[k].sources...)
		}
	}
	for _, s := range sortedKeys(byStatus) {
		f.Evidence = append(f.Evidence, fmt.Sprintf("policy status %s: %d", s, byStatus[s]))
	}
	if notValid > 0 {
		f.Evidence = append(f.Evidence, fmt.Sprintf("%d revoked, expired, disabled or invalid, not classified", notValid))
	}
	f.Why = fmt.Sprintf("These keys belong to other people, and only their owners can replace them. "+
		"The counts show how many of the keys you hold use key types the %s policy flags, which gives an idea of how many correspondents a migration involves. "+
		"Nothing here is yours to change.", c.Policy.ID)
	return []model.Finding{f}
}
