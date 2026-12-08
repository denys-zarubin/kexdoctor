package agescan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

const (
	scannerName = "age"

	// MaxAssets caps the keys reported by one scan.
	MaxAssets = 5000

	kindIdentity  = "identity"
	kindRecipient = "recipient"
)

// Scanner reports age identities and recipients. See the package
// documentation for the assets it emits.
type Scanner struct{}

func init() { scan.Register(Scanner{}) }

// Name returns "age".
func (Scanner) Name() string { return scannerName }

// Description is the one-line summary shown by `kexdoctor scanners`.
func (Scanner) Description() string {
	return "age identities and recipients in the usual key files, .sops.yaml and recipient lists (types only, never secret keys)"
}

// Scan reads the standard identity files and searches the paths the user
// gave. It runs no program and opens no network connection.
func (Scanner) Scan(ctx context.Context, env *scan.Env) (scan.Result, error) {
	f := &finder{ctx: ctx, env: env, seen: map[string]bool{}}
	f.standardFiles()
	for _, p := range env.Opts.Paths {
		f.userPath(p)
	}
	if err := ctx.Err(); err != nil {
		return scan.Result{}, fmt.Errorf("age scanner: %w", err)
	}
	if len(f.candidates) == 0 && !f.truncated && f.unreadable == 0 {
		return scan.Result{Skipped: "no age identity files, recipient lists or .sops.yaml found"}, nil
	}

	c := &collector{env: env, index: map[string]int{}}
	for _, cand := range f.candidates {
		if ctx.Err() != nil {
			return scan.Result{}, fmt.Errorf("age scanner: %w", ctx.Err())
		}
		c.file(cand)
	}
	return scan.Result{Assets: c.assets(), Partial: partialNote(f, c)}, nil
}

// partialNote says what was left out, or "".
func partialNote(f *finder, c *collector) string {
	var notes []string
	if n := f.unreadable + c.unreadable; n > 0 {
		notes = append(notes, fmt.Sprintf("%d files or directories could not be read", n))
	}
	if f.truncated {
		notes = append(notes, fmt.Sprintf("the search stopped at %d levels or %d directory entries", maxDepth, maxEntries))
	}
	if c.capped {
		notes = append(notes, fmt.Sprintf("more than %d keys, the rest are not reported", MaxAssets))
	}
	return strings.Join(notes, "; ")
}

// key is one identity or recipient before it becomes an asset.
type key struct {
	kind   string // kindIdentity or kindRecipient
	info   lineInfo
	file   string // display path
	line   int
	source string
	seen   int // places the same recipient was found
}

// collector turns files into keys, one per distinct recipient.
type collector struct {
	env        *scan.Env
	keys       []key
	index      map[string]int // recipient hash -> position in keys
	unreadable int
	capped     bool
}

// file reads one candidate. The buffer is overwritten before it is released
// because an identity file holds secret keys.
func (c *collector) file(cand candidate) {
	data, err := c.env.ReadFile(cand.path, maxFileSize)
	if err != nil {
		c.unreadable++
		// The error is not printed: it adds nothing to the path.
		c.env.Logf("age: %s: cannot be read", c.env.Display(cand.path))
		return
	}
	defer clear(data)
	display := c.env.Display(cand.path)
	if cand.typ == fileSOPS {
		c.sops(data, display, cand.source)
		return
	}
	c.lines(data, display, cand.source)
}

// lines reads an identity file or a recipient list.
//
// A key generator writes the public key as a comment above the secret key.
// The comment is held until the next identity line: if that line is of the
// same type, the two are one key and the asset is an identity with a known
// recipient. A public key comment that no identity follows is reported as a
// recipient.
func (c *collector) lines(data []byte, file, source string) {
	var pending *key
	flush := func() {
		if pending != nil {
			c.add(*pending)
			pending = nil
		}
	}
	forEachLine(data, func(n int, line []byte) {
		info := classifyLine(line)
		switch info.kind {
		case lineIdentity:
			// Nothing of the line is needed any more.
			clear(line)
			k := key{kind: kindIdentity, info: info, file: file, line: n, source: source}
			if pending != nil && pending.info.algo == info.algo {
				k.info = pending.info
				k.info.kind = lineIdentity
				pending = nil
			}
			flush()
			c.add(k)
		case linePublic:
			flush()
			pending = &key{kind: kindRecipient, info: info, file: file, line: n, source: source}
		case lineRecipient:
			c.add(key{kind: kindRecipient, info: info, file: file, line: n, source: source})
		}
	})
	flush()
}

// sopsToken finds recipients inside YAML values: after "age:", in a
// comma-separated list, in a folded block, with or without quotes. The
// character before a match must not be a letter or digit, so that a
// recipient is not found in the middle of a longer word.
var sopsToken = regexp.MustCompile(`(?:^|[^0-9A-Za-z_-])(age1[0-9a-z]{6,}|ssh-(?:ed25519|rsa)[ \t]+[A-Za-z0-9+/]+={0,2})`)

// sops reads a SOPS configuration file. SOPS is not asked to interpret it
// and no YAML parser is used: every recipient on a line that is not a
// comment is taken, which is what the creation rules consist of.
func (c *collector) sops(data []byte, file, source string) {
	forEachLine(data, func(n int, line []byte) {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 || trimmed[0] == '#' || len(trimmed) > 64*maxLineLen {
			return
		}
		for _, m := range sopsToken.FindAllSubmatch(trimmed, -1) {
			if info := classifyRecipient(m[1]); info.kind == lineRecipient {
				c.add(key{kind: kindRecipient, info: info, file: file, line: n, source: source})
			}
		}
	})
}

// add records a key. The same recipient found again is counted, not
// repeated; an identity takes the place of a bare recipient because holding
// the secret key is the stronger fact.
func (c *collector) add(k key) {
	k.seen = 1
	if k.info.recipient == "" {
		c.append(k)
		return
	}
	h := recipientHash(k.info.recipient)
	i, dup := c.index[h]
	if !dup {
		if c.append(k) {
			c.index[h] = len(c.keys) - 1
		}
		return
	}
	old := c.keys[i]
	if old.kind == kindRecipient && k.kind == kindIdentity {
		k.seen = old.seen + 1
		c.keys[i] = k
		return
	}
	c.keys[i].seen++
}

func (c *collector) append(k key) bool {
	if len(c.keys) >= MaxAssets {
		c.capped = true
		return false
	}
	c.keys = append(c.keys, k)
	return true
}

// assets builds the assets, ordered by file, line and ID.
func (c *collector) assets() []model.Asset {
	out := make([]model.Asset, 0, len(c.keys))
	for _, k := range c.keys {
		out = append(out, k.asset())
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Location.Path != b.Location.Path {
			return a.Location.Path < b.Location.Path
		}
		if a.Location.Line != b.Location.Line {
			return a.Location.Line < b.Location.Line
		}
		return a.ID < b.ID
	})
	return out
}

func (k key) asset() model.Asset {
	a := model.Asset{
		Kind:     model.KindAgeKey,
		Usage:    model.UsageEncryption,
		Location: model.Location{Path: k.file, Line: k.line},
		Scanner:  scannerName,
		Algorithms: []model.Algorithm{
			{Raw: k.info.algo, Scheme: model.SchemeAge, Role: model.RoleKey, Bits: k.info.bits},
		},
	}
	shown := ""
	switch {
	case k.info.fingerprint != "":
		shown = k.info.fingerprint
	case k.info.recipient != "":
		shown = short(k.info.recipient)
		a.SetAttr("recipient", shown)
	}
	if k.info.recipient != "" {
		a.ID = model.NewAssetID(model.KindAgeKey, recipientHash(k.info.recipient))
	} else {
		// No public part is known: the place is all that identifies it.
		a.ID = model.NewAssetID(model.KindAgeKey, kindIdentity, k.file, strconv.Itoa(k.line))
	}
	a.Name = "age " + k.kind
	if shown != "" {
		a.Name += " " + shown
	} else {
		a.Name += " in " + k.file
	}
	a.SetAttr("kind", k.kind)
	a.SetAttr("file", k.file)
	a.SetAttr("line", strconv.Itoa(k.line))
	a.SetAttr("plugin", k.info.plugin)
	a.SetAttr("source", k.source)
	a.SetAttr("fingerprint", k.info.fingerprint)
	a.SetAttr("seen", strconv.Itoa(k.seen))
	return a
}

// recipientHash is the de-duplication key and the input of the asset ID.
func recipientHash(recipient string) string {
	sum := sha256.Sum256([]byte(recipient))
	return hex.EncodeToString(sum[:])
}

// forEachLine calls fn with each line of data and its number, from 1. The
// line is a part of data, without the line ending, so fn may overwrite it.
func forEachLine(data []byte, fn func(n int, line []byte)) {
	for n := 1; len(data) > 0; n++ {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		fn(n, bytes.TrimSuffix(line, []byte{'\r'}))
	}
}
