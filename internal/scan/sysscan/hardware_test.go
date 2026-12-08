package sysscan

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// The ykman fixtures under testdata/ykman are written out from the format
// strings in ykman's source (ykman/_cli/info.py and __main__.py, releases
// 4.0.9 and 5.6.1), because no device was attached when fixtures were
// collected. Their serial numbers are made up.
var fixtureSerials = []string{"12345678", "23456789", "87654321"}

func TestParseYkmanInfo(t *testing.T) {
	tests := []struct {
		file string
		want yubiKey
	}{
		{"info-yubikey-5c-nfc.txt", yubiKey{
			model: "YubiKey 5C NFC", firmware: "5.7.1", formFactor: "Keychain (USB-C)", interfaces: "OTP, FIDO, CCID", nfc: "enabled",
			applications: []string{"Yubico OTP", "FIDO U2F", "FIDO2", "OATH", "PIV", "OpenPGP"},
		}},
		{"info-security-key-nfc.txt", yubiKey{
			model: "Security Key NFC", firmware: "5.4.3", formFactor: "Keychain (USB-A)", interfaces: "FIDO", nfc: "disabled",
			applications: []string{"FIDO U2F", "FIDO2"},
		}},
		{"info-yubikey-5-nano-ykman4.txt", yubiKey{
			model: "YubiKey 5 Nano FIPS", firmware: "5.4.3", formFactor: "Nano (USB-A)", interfaces: "OTP, FIDO, CCID",
			applications: []string{"Yubico OTP", "FIDO U2F", "OATH", "PIV", "OpenPGP"},
		}},
		{"info-uncertain-firmware.txt", yubiKey{
			model: "YubiKey 4", interfaces: "OTP, FIDO, CCID", applications: []string{"Yubico OTP", "FIDO U2F"},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			got, ok := parseYkmanInfo(readFixture(t, "ykman", tt.file))
			if !ok {
				t.Fatal("not recognised")
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestParseYkmanInfoEdgeCases(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want yubiKey
		ok   bool
	}{
		{"ykman 4 sentence", "Device type: YubiKey 5 NFC\nNFC transport is enabled.\n", yubiKey{model: "YubiKey 5 NFC", nfc: "enabled"}, true},
		{"restricted NFC", "Device type: YubiKey 5C NFC\nNFC transport is restricted\n", yubiKey{model: "YubiKey 5C NFC", nfc: "restricted"}, true},
		{"CRLF", "Device type: YubiKey 5 NFC\r\nFirmware version: 5.2.4\r\n", yubiKey{model: "YubiKey 5 NFC", firmware: "5.2.4"}, true},
		{"serial in the device type is dropped", "Device type: YubiKey 5 NFC 12345678\n", yubiKey{model: "YubiKey 5 NFC"}, true},
		{"no device type", "Firmware version: 5.2.4\nSerial number: 12345678\n", yubiKey{firmware: "5.2.4"}, false},
		{"error output", "WARNING: PC/SC not available. Smart card (CCID) protocols will not function.\nERROR: No YubiKey detected!\n", yubiKey{}, false},
		{"traceback", "Traceback (most recent call last):\n  File \"/usr/bin/ykman\", line 6, in <module>\n", yubiKey{}, false},
		{"table without header", "Yubico OTP\tEnabled\nDevice type: X\n", yubiKey{model: "X"}, true},
		{"table rows with no cells", "Device type: X\n\nApplications\n\t\t\nPIV\n\tEnabled\n", yubiKey{model: "X"}, true},
		{"hostile values", "Device type: \x1b[31mKey\x00\n\nApplications\tUSB\nP\x1bIV\tEnabled\n", yubiKey{model: "[31mKey", applications: []string{"PIV"}}, true},
		{"empty", "", yubiKey{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parseYkmanInfo(tt.in)
			if ok != tt.ok || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v, %v\nwant %+v, %v", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestParseYkmanList(t *testing.T) {
	got := parseYkmanList(readFixture(t, "ykman", "list-several.txt"))
	want := []yubiKey{
		{model: "YubiKey 5C NFC", firmware: "5.7.1", interfaces: "OTP, FIDO, CCID"},
		{model: "YubiKey 5C NFC", firmware: "5.7.1", interfaces: "OTP, FIDO, CCID"},
		{model: "Security Key NFC", firmware: "5.4.3", interfaces: "FIDO"},
		{model: "YubiKey 4", interfaces: "OTP, FIDO, CCID"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}

	edge := []struct {
		in   string
		want []yubiKey
	}{
		{"", nil},
		{"no brackets here\n", nil},
		{"[FIDO]\n", nil}, // no name in front
		{"] backwards [\n", nil},
		{"Key (unknown) [FIDO]\n", []yubiKey{{model: "Key", interfaces: "FIDO"}}},
		{"Key (5.4.3 [FIDO]\n", []yubiKey{{model: "Key (5.4.3", interfaces: "FIDO"}}},
		{"Key 12345678 (5.4.3) [FIDO] Serial: 12345678\n", []yubiKey{{model: "Key", firmware: "5.4.3", interfaces: "FIDO"}}},
		{"WARNING: PC/SC not available.\nERROR: Unable to list devices for connection\n", nil},
	}
	for _, tt := range edge {
		if got := parseYkmanList(tt.in); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("parseYkmanList(%q) = %+v, want %+v", tt.in, got, tt.want)
		}
	}
	if got := parseYkmanList(strings.Repeat("Key (1.0) [FIDO]\n", 100)); len(got) != 16 {
		t.Errorf("%d keys from a long list, want the cap 16", len(got))
	}
}

func TestInterfaceList(t *testing.T) {
	for in, want := range map[string]string{
		"OTP, FIDO, CCID": "OTP, FIDO, CCID",
		"OTP+FIDO+CCID":   "OTP, FIDO, CCID",
		"FIDO":            "FIDO",
		"":                "",
		"OTP, , OTP":      "OTP",
		"$(x), FIDO":      "FIDO",
	} {
		if got := interfaceList(in); got != want {
			t.Errorf("interfaceList(%q) = %q, want %q", in, got, want)
		}
	}
}

// assertNoSerials fails if any fixture serial number appears in the result or
// in the log.
func assertNoSerials(t *testing.T, res any, logs []string) {
	t.Helper()
	encoded, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	haystack := string(encoded) + "\n" + strings.Join(logs, "\n")
	for _, serial := range fixtureSerials {
		if strings.Contains(haystack, serial) {
			t.Errorf("serial number %s leaked into: %s", serial, haystack)
		}
	}
}

func TestHardwareKeyAsset(t *testing.T) {
	runner := fake(map[string]string{"ykman info": readFixture(t, "ykman", "info-yubikey-5c-nfc.txt")})
	env, logs := testEnv(runner, t.TempDir())
	res, err := Scanner{}.Scan(context.Background(), env)
	if err != nil || res.Partial != "" {
		t.Fatalf("err = %v, partial = %q", err, res.Partial)
	}
	if len(res.Assets) != 1 {
		t.Fatalf("%d assets, want 1", len(res.Assets))
	}
	a := res.Assets[0]
	wantAttrs := map[string]string{
		"vendor": "Yubico", "model": "YubiKey 5C NFC", "firmware": "5.7.1", "firmware_major": "5", "firmware_minor": "7",
		"form_factor": "Keychain (USB-C)", "interfaces": "OTP, FIDO, CCID", "nfc": "enabled",
		"applications": "Yubico OTP, FIDO U2F, FIDO2, OATH, PIV, OpenPGP", "source": "ykman info",
	}
	if !reflect.DeepEqual(a.Attrs, wantAttrs) {
		t.Errorf("attrs = %v\nwant    %v", a.Attrs, wantAttrs)
	}
	if a.Kind != model.KindHardwareKey || a.Name != "YubiKey 5C NFC" || a.Usage != model.UsageAuthentication ||
		a.Scanner != "system" || a.Location.Detail != "reported by ykman info" || len(a.Algorithms) != 0 {
		t.Errorf("asset = %+v", a)
	}
	if !strings.HasPrefix(a.ID, "hardware-key:") {
		t.Errorf("ID = %q", a.ID)
	}
	assertNoSerials(t, res, *logs)
	if got := runner.Calls; !reflect.DeepEqual(got, []string{"ykman info"}) {
		t.Errorf("commands run = %q; only `ykman info` is expected", got)
	}
}

func TestHardwareKeyOutcomes(t *testing.T) {
	tests := []struct {
		name       string
		outputs    map[string]string
		failing    []string
		wantModels []string
		wantNote   string
	}{
		{
			name:    "nothing plugged in is not a problem",
			outputs: map[string]string{"ykman info": "WARNING: PC/SC not available. Smart card (CCID) protocols will not function.\nERROR: No YubiKey detected!\n"},
			failing: []string{"ykman info"},
		},
		{
			name: "several keys: the list is used",
			outputs: map[string]string{
				"ykman info": "ERROR: Multiple YubiKeys detected. Use --device SERIAL to specify which one to use.\n",
				"ykman list": readFixture(t, "ykman", "list-several.txt"),
			},
			failing:    []string{"ykman info"},
			wantModels: []string{"YubiKey 5C NFC", "YubiKey 5C NFC", "Security Key NFC", "YubiKey 4"},
		},
		{
			name:     "several keys but the list fails",
			outputs:  map[string]string{"ykman info": "ERROR: Multiple YubiKeys detected. Use --device SERIAL to specify which one to use.\n"},
			failing:  []string{"ykman info"},
			wantNote: "several YubiKeys are connected and `ykman list` printed nothing recognised",
		},
		{
			name:     "broken ykman",
			outputs:  map[string]string{"ykman info": "Traceback (most recent call last):\n  File \"/usr/bin/ykman\", line 6, in <module>\nModuleNotFoundError: No module named 'pkg_resources'\n"},
			failing:  []string{"ykman info"},
			wantNote: "hardware keys: `ykman info` failed",
		},
		{
			name:     "ykman prints nothing",
			outputs:  map[string]string{"ykman info": ""},
			wantNote: "hardware keys: `ykman info` printed nothing recognised",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner := fake(tt.outputs)
			for _, cmd := range tt.failing {
				runner.Errors[cmd] = errors.New("exit status 1")
			}
			env, logs := testEnv(runner, t.TempDir())
			res, err := Scanner{}.Scan(context.Background(), env)
			if err != nil {
				t.Fatal(err)
			}
			var models []string
			ids := map[string]bool{}
			for _, a := range res.Assets {
				models = append(models, a.Attr("model"))
				if ids[a.ID] {
					t.Errorf("duplicate asset ID %s", a.ID)
				}
				ids[a.ID] = true
				if a.Attr("source") != "ykman list" {
					t.Errorf("source = %q", a.Attr("source"))
				}
			}
			if !reflect.DeepEqual(models, tt.wantModels) {
				t.Errorf("models = %q, want %q", models, tt.wantModels)
			}
			if tt.wantNote == "" && res.Partial != "" {
				t.Errorf("partial = %q, want none", res.Partial)
			}
			if !strings.Contains(res.Partial, tt.wantNote) {
				t.Errorf("partial = %q, want %q", res.Partial, tt.wantNote)
			}
			assertNoSerials(t, res, *logs)
			for _, call := range runner.Calls {
				if call != "ykman info" && call != "ykman list" {
					t.Errorf("unexpected command %q", call)
				}
			}
		})
	}
}

func TestHardwareKeyIDsAreStable(t *testing.T) {
	scan := func() []string {
		runner := fake(map[string]string{
			"ykman info": "ERROR: Multiple YubiKeys detected.\n",
			"ykman list": readFixture(t, "ykman", "list-several.txt"),
		})
		runner.Errors["ykman info"] = errors.New("exit status 1")
		env, _ := testEnv(runner, t.TempDir())
		res, _ := Scanner{}.Scan(context.Background(), env)
		var ids []string
		for _, a := range res.Assets {
			ids = append(ids, a.ID)
		}
		return ids
	}
	first, second := scan(), scan()
	if len(first) != 4 || !reflect.DeepEqual(first, second) {
		t.Errorf("IDs differ between runs: %q vs %q", first, second)
	}
	// One key reported by `ykman info` gets the ID of the first such key in
	// a list, so plugging in a second key does not rename the first.
	runner := fake(map[string]string{"ykman info": readFixture(t, "ykman", "info-yubikey-5c-nfc.txt")})
	env, _ := testEnv(runner, t.TempDir())
	res, _ := Scanner{}.Scan(context.Background(), env)
	if len(res.Assets) != 1 || res.Assets[0].ID != first[0] {
		t.Errorf("single-key ID %v does not match the list's first key %s", res.Assets, first[0])
	}
}
