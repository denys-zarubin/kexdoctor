package sysrules

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

func init() {
	rules.Register(rules.Rule{
		ID:    "HW-KEY-001",
		Title: "Hardware token limited to flagged key types",
		Summary: "Compares a connected hardware token's model and firmware with the key types that firmware can hold, and reports an interface (PIV, FIDO2, OpenPGP) on which every available type is one the policy flags. " +
			"Token firmware usually cannot be updated, so this is a purchase to plan, not a setting. " +
			"It does not list the keys stored on the token, and it is not a reason to move keys from hardware to disk.",
		Kinds: []model.AssetKind{model.KindHardwareKey},
		Check: checkHardwareKeys,
	})
}

// hwAlgorithm turns a key type from compat's hardware table ("RSA-2048",
// "ECDSA-P384", "Ed25519") into an algorithm the policy can classify. ok is
// false for key agreement types, which are not what a token is judged on
// here, and for empty input.
func hwAlgorithm(t string) (al model.Algorithm, ok bool) {
	t = strings.TrimSpace(t)
	if t == "" {
		return al, false
	}
	upper := strings.ToUpper(t)
	switch {
	case upper == "X25519" || upper == "X448" || strings.HasPrefix(upper, "ECDH") || strings.HasPrefix(upper, "ML-KEM"):
		return al, false
	case strings.HasPrefix(upper, "RSA-"):
		bits, err := strconv.Atoi(t[4:])
		if err != nil || bits <= 0 || bits > 1<<16 {
			return al, false
		}
		return model.Algorithm{Raw: "RSA", Scheme: model.SchemeGeneric, Role: model.RoleSupported, Bits: bits}, true
	}
	return model.Algorithm{Raw: t, Scheme: model.SchemeGeneric, Role: model.RoleSupported}, true
}

// hwDevice finds compat's row for a hardware-key asset.
func hwDevice(a *model.Asset) (compat.HardwareInfo, bool) {
	name := strings.ToLower(a.Attr("model"))
	if name == "" {
		name = strings.ToLower(a.Name)
	}
	vendor := strings.ToLower(a.Attr("vendor"))
	best, bestLen := compat.HardwareInfo{}, 0
	for _, h := range compat.Hardware() {
		dev := strings.ToLower(h.Device)
		if dev == "" || !strings.HasPrefix(name, dev) {
			continue
		}
		// "YubiKey 5" must not match "YubiKey 50": the next byte ends the name.
		if len(name) > len(dev) {
			next := name[len(dev)]
			if next >= '0' && next <= '9' {
				continue
			}
		}
		if vendor != "" && h.Vendor != "" && !strings.EqualFold(vendor, h.Vendor) {
			continue
		}
		if len(dev) > bestLen {
			best, bestLen = h, len(dev)
		}
	}
	return best, bestLen > 0
}

// hwIface is what one interface of a token can hold at its firmware.
type hwIface struct {
	name     string
	accepted []string // types the policy rates good or acceptable
	flagged  []string // "ECDSA-P256 (replace)"
	later    []string // "ECDSA-P384 (from firmware 5.6)"
	// laterAccepted is the part of later that the policy accepts.
	laterAccepted []string
	notes         []string // compat notes on accepted types
	worst         policy.Verdict
	hasWorst      bool
}

func (i hwIface) limited() bool { return len(i.accepted) == 0 && len(i.flagged) > 0 }

func checkHardwareKeys(c *rules.Context) []model.Finding {
	if c.Policy.Param("flag_signature_keys") != "true" {
		return nil
	}
	var out []model.Finding
	for _, a := range c.Of(model.KindHardwareKey) {
		firmware := a.Attr("firmware")
		fw, ok := compat.ParseVersion(firmware)
		if !ok {
			continue // without the firmware version nothing can be said
		}
		dev, ok := hwDevice(a)
		if !ok {
			continue
		}
		enabled := map[string]bool{}
		for _, app := range strings.Split(a.Attr("applications"), ",") {
			if app = strings.ToLower(strings.TrimSpace(app)); app != "" {
				enabled[app] = true
			}
		}

		var ifaces []hwIface
		for _, in := range dev.Interfaces {
			if len(enabled) > 0 && !enabled[strings.ToLower(in.Interface)] {
				continue
			}
			hi := hwIface{name: in.Interface}
			for _, kt := range in.KeyTypes {
				al, ok := hwAlgorithm(kt.Type)
				if !ok {
					continue
				}
				v := c.Classify(model.UsageAuthentication, al)
				if since, ok := compat.ParseVersion(kt.FirmwareSince); ok && fw.Compare(since) < 0 {
					entry := fmt.Sprintf("%s (from firmware %s)", kt.Type, kt.FirmwareSince)
					hi.later = append(hi.later, entry)
					if v.Status == policy.StatusGood || v.Status == policy.StatusAcceptable {
						hi.laterAccepted = append(hi.laterAccepted, entry)
					}
					continue
				}
				if until, ok := compat.ParseVersion(kt.FirmwareUntil); ok && fw.Compare(until) > 0 {
					continue
				}
				switch {
				case v.Status == policy.StatusGood || v.Status == policy.StatusAcceptable:
					hi.accepted = append(hi.accepted, kt.Type)
					if kt.Note != "" {
						hi.notes = append(hi.notes, fmt.Sprintf("%s %s: %s", in.Interface, kt.Type, endSentence(kt.Note)))
					}
				case v.Status.NeedsAction():
					hi.flagged = append(hi.flagged, fmt.Sprintf("%s (%s)", kt.Type, v.Status))
					// The least bad flagged type explains the finding best:
					// it is the one a user would otherwise pick.
					if !hi.hasWorst || v.Status.Rank() < hi.worst.Status.Rank() {
						hi.worst, hi.hasWorst = v, true
					}
				}
			}
			ifaces = append(ifaces, hi)
		}

		var limited []hwIface
		for _, hi := range ifaces {
			if hi.limited() {
				limited = append(limited, hi)
			}
		}
		if len(limited) == 0 {
			continue
		}
		out = append(out, hardwareFinding(c, a, dev, firmware, ifaces, limited))
	}
	return out
}

func hardwareFinding(c *rules.Context, a *model.Asset, dev compat.HardwareInfo, firmware string, ifaces, limited []hwIface) model.Finding {
	name := a.Attr("model")
	if name == "" {
		name = a.Name
	}
	var limitedNames []string
	worst := limited[0].worst
	for _, hi := range limited {
		limitedNames = append(limitedNames, hi.name)
		if hi.worst.Status.Rank() < worst.Status.Rank() {
			worst = hi.worst
		}
	}

	limitedList := strings.Join(limitedNames, ", ")

	evidence := []string{fmt.Sprintf("%s, firmware %s (%s)", name, firmware, orText(a.Location.Detail, "reported by ykman"))}
	var usable, notes []string
	for _, hi := range ifaces {
		switch {
		case hi.limited():
			line := fmt.Sprintf("%s on firmware %s holds only: %s", hi.name, firmware, strings.Join(hi.flagged, ", "))
			if len(hi.later) > 0 {
				line += ". Not on this firmware: " + strings.Join(hi.later, ", ")
			}
			evidence = append(evidence, line)
		case len(hi.accepted) > 0:
			evidence = append(evidence, fmt.Sprintf("%s on firmware %s can hold types the policy accepts: %s", hi.name, firmware, strings.Join(hi.accepted, ", ")))
			usable = append(usable, hi.name+": "+strings.Join(hi.accepted, ", "))
			notes = append(notes, hi.notes...)
		}
	}
	if dev.FirmwareUpdatable == "no" {
		evidence = append(evidence, fmt.Sprintf("the firmware of a %s cannot be updated (compat: %s)", dev.Device, dev.Source.Title))
	}
	for _, n := range dev.Notes {
		evidence = append(evidence, "compat note: "+n)
	}

	fix := &model.Fix{
		Summary: "Keep using the token and plan its replacement.",
		Steps: []model.Step{
			{Text: "Keep the keys on the token. Do not replace a key held in hardware with a key in a file to get a different algorithm."},
		},
		Verify: "ykman info",
	}
	if len(usable) > 0 {
		fix.Steps = append(fix.Steps, model.Step{Text: fmt.Sprintf("For new keys, this firmware has types the policy accepts on another interface: %s.", strings.Join(usable, "; "))})
		for _, n := range notes {
			fix.Steps = append(fix.Steps, model.Step{Text: n})
		}
	}
	var later []string
	for _, hi := range limited {
		for _, l := range hi.laterAccepted {
			later = append(later, hi.name+" "+l)
		}
	}
	plan := fmt.Sprintf("For %s, plan a token with a newer firmware, which has types the policy accepts: %s.", limitedList, strings.Join(later, ", "))
	if len(later) == 0 {
		plan = fmt.Sprintf("No %s firmware in kexdoctor's table has a key type the policy accepts for %s. There is nothing to buy yet: wait for a device that has one and is released for production use.", dev.Device, limitedList)
	}
	fix.Steps = append(fix.Steps,
		model.Step{Text: plan},
		model.Step{Text: "Check model and firmware.", Command: "ykman info"},
	)
	fix.Breaks = []string{"A new token means new keys: every service and server has to learn the new public keys before the old token is retired."}

	why := []string{verdictSentence(c, fmt.Sprintf("the key types this firmware has for %s", limitedList), worst)}
	if dev.FirmwareUpdatable == "no" {
		why = append(why, "The firmware is fixed at manufacture, so a missing key type means another interface or another token.")
	}
	why = append(why, "This is a purchase to plan. Nothing here is a reason to move a key from the token to a file.")

	return model.Finding{
		RuleID:   "HW-KEY-001",
		Title:    fmt.Sprintf("%s with firmware %s holds only flagged key types for %s", name, firmware, limitedList),
		Severity: model.SeverityLow,
		Wave:     model.WavePlan,
		Usage:    model.UsageAuthentication,
		AssetIDs: []string{a.ID},
		Location: a.Location,
		Evidence: evidence,
		Why:      joinSentences(why...),
		Fix:      fix,
		Sources:  sources(worst.Sources),
		Tags:     []string{"hardware-key", "firmware", "signature", "purchase"},
	}
}
