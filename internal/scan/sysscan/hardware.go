package sysscan

import (
	"context"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// yubiKey is what `ykman info` or one line of `ykman list` says about a
// device. The serial number is deliberately absent: it identifies the device
// and its owner, a report has no use for it, and it is never read into this
// struct.
type yubiKey struct {
	model        string // "YubiKey 5C NFC"
	firmware     string // "5.7.1"
	formFactor   string // "Keychain (USB-C)"
	interfaces   string // "OTP, FIDO, CCID"
	nfc          string // "enabled", "disabled", "restricted"
	applications []string
	source       string // the command that reported it
}

// maxApplications bounds the applications table. A YubiKey has seven.
const maxApplications = 16

// parseYkmanInfo reads `ykman info` (ykman 4 and 5, ykman/_cli/info.py):
//
//	Device type: YubiKey 5C NFC
//	Serial number: 12345678
//	Firmware version: 5.7.1
//	Form factor: Keychain (USB-C)
//	Enabled USB interfaces: OTP, FIDO, CCID
//	NFC transport is enabled
//
//	Applications	USB    	NFC
//	Yubico OTP  	Enabled	Enabled
//	FIDO2       	Enabled	Disabled
//	PIV         	Enabled	Not available
//
// The table is tab-separated. An application is reported when any transport
// has it "Enabled". The "Serial number" line is skipped.
func parseYkmanInfo(text string) (yubiKey, bool) {
	var key yubiKey
	inTable := false
	for _, line := range splitLines(text) {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "":
			inTable = false
		case inTable:
			if name, enabled := applicationRow(line); enabled && len(key.applications) < maxApplications {
				key.applications = appendUnique(key.applications, name)
			}
		case strings.HasPrefix(trimmed, "Applications"):
			inTable = true
		default:
			key.setField(trimmed)
		}
	}
	return key, key.model != ""
}

// setField stores one "Label: value" line of `ykman info`.
func (k *yubiKey) setField(line string) {
	if state, ok := strings.CutPrefix(line, "NFC transport is "); ok {
		k.nfc = clean(strings.TrimSuffix(state, ".")) // ykman 4 ends the sentence with a period
		return
	}
	label, value, ok := strings.Cut(line, ": ")
	if !ok {
		return
	}
	switch label {
	case "Device type":
		k.model = modelName(value)
	case "Firmware version":
		k.firmware = versionPrefix(strings.TrimSpace(value)) // "Uncertain, re-run with only one YubiKey connected" gives ""
	case "Form factor":
		k.formFactor = clean(value)
	case "Enabled USB interfaces":
		k.interfaces = interfaceList(value)
	}
}

// modelName cleans a device name and, as a second guard for the rule that
// serial numbers are never recorded, drops any word that is a run of six or
// more digits. No YubiKey model name contains one; a serial number printed in
// an unexpected place would.
func modelName(s string) string {
	var words []string
	for _, word := range strings.Fields(clean(s)) {
		if len(word) >= 6 && isDigits(word) {
			continue
		}
		words = append(words, word)
	}
	return strings.Join(words, " ")
}

// applicationRow reads one row of the applications table and reports whether
// the application is enabled over at least one transport.
func applicationRow(line string) (name string, enabled bool) {
	cells := strings.Split(line, "\t")
	name = clean(cells[0])
	if name == "" {
		return "", false
	}
	for _, cell := range cells[1:] {
		if strings.TrimSpace(cell) == "Enabled" {
			return name, true
		}
	}
	return name, false
}

// interfaceList normalizes "OTP, FIDO, CCID" (ykman info) and "OTP+FIDO+CCID"
// (ykman list) to the comma-separated form.
func interfaceList(s string) string {
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '+' || r == ' ' }) {
		if isName(part) {
			out = appendUnique(out, part)
		}
	}
	return strings.Join(out, ", ")
}

// parseYkmanList reads `ykman list`, one device per line:
//
//	YubiKey 5C NFC (5.7.1) [OTP+FIDO+CCID] Serial: 12345678
//	Security Key NFC (5.4.3) [FIDO]
//	YubiKey 4 [OTP+FIDO+CCID] <access denied>
//
// Everything from " Serial:" on is dropped before the line is looked at.
func parseYkmanList(text string) []yubiKey {
	var keys []yubiKey
	for _, line := range splitLines(text) {
		line, _, _ = strings.Cut(line, " Serial:")
		line = strings.TrimSpace(line)
		open := strings.LastIndex(line, "[")
		end := strings.LastIndex(line, "]")
		if open <= 0 || end < open {
			continue
		}
		key := yubiKey{interfaces: interfaceList(line[open+1 : end])}
		name := strings.TrimSpace(line[:open])
		if paren := strings.LastIndex(name, " ("); paren > 0 && strings.HasSuffix(name, ")") {
			key.firmware = versionPrefix(name[paren+2:])
			name = name[:paren]
		}
		if key.model = modelName(name); key.model == "" {
			continue
		}
		keys = append(keys, key)
		if len(keys) == 16 {
			break // more security keys than any one machine has ports for
		}
	}
	return keys
}

// hardwareKeys inventories YubiKeys through ykman, if it is installed.
//
// Only `ykman info` and `ykman list` are run. Both answer from the device's
// management interface without a touch or a PIN. Commands that can prompt,
// such as `ykman piv info` or anything under `ykman fido`, are not run, and
// the command timeout applies as everywhere else.
func (s *session) hardwareKeys(ctx context.Context) {
	if _, ok := s.find("ykman"); !ok {
		return
	}
	out := s.run(ctx, "ykman", "info")
	if key, ok := parseYkmanInfo(out.stdout); ok {
		key.source = "ykman info"
		s.addYubiKeys([]yubiKey{key})
		return
	}
	text := out.text()
	switch {
	case strings.Contains(text, "No YubiKey detected"):
		// ykman is installed and nothing is plugged in: not a problem.
	case strings.Contains(text, "Multiple YubiKeys detected"):
		// `ykman info` wants a serial number to choose a device. The list
		// has less detail but covers all of them without one.
		keys := parseYkmanList(s.run(ctx, "ykman", "list").stdout)
		for i := range keys {
			keys[i].source = "ykman list"
		}
		if len(keys) == 0 {
			s.note("hardware keys: several YubiKeys are connected and `ykman list` printed nothing recognised")
		}
		s.addYubiKeys(keys)
	default:
		s.note("hardware keys: `ykman info` %s", out.failure())
	}
}

// addYubiKeys emits one KindHardwareKey asset per device. Without the serial
// number, two identical devices can only be told apart by their position in
// the list, so that position is part of the ID.
func (s *session) addYubiKeys(keys []yubiKey) {
	seen := map[string]int{}
	for _, key := range keys {
		kind := key.model + "\x00" + key.firmware
		ordinal := seen[kind]
		seen[kind]++
		a := model.Asset{
			ID:       model.NewAssetID(model.KindHardwareKey, "yubico", key.model, key.firmware, strconv.Itoa(ordinal)),
			Kind:     model.KindHardwareKey,
			Name:     key.model,
			Usage:    model.UsageAuthentication,
			Location: model.Location{Detail: "reported by " + key.source},
			Scanner:  scannerName,
		}
		a.SetAttr("vendor", "Yubico")
		a.SetAttr("model", key.model)
		a.SetAttr("firmware", key.firmware)
		major, minor := majorMinor(key.firmware)
		a.SetAttr("firmware_major", major)
		a.SetAttr("firmware_minor", minor)
		a.SetAttr("form_factor", key.formFactor)
		a.SetAttr("interfaces", key.interfaces)
		a.SetAttr("nfc", key.nfc)
		a.SetAttr("applications", clean(strings.Join(key.applications, ", ")))
		a.SetAttr("source", key.source)
		s.assets = append(s.assets, a)
	}
}
