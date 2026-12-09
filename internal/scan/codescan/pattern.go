package codescan

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"sync"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// Confidence says how sure a pattern is that a matching line makes a program
// use the named algorithm. It is a property of the pattern, not of the
// individual match.
const (
	// ConfidenceHigh: the line calls an API, runs a command or sets a
	// directive whose only meaning is the named algorithm.
	ConfidenceHigh = "high"
	// ConfidenceMedium: the token is specific, but something is inferred: how
	// a bare curve constant is used, a default that depends on a tool
	// version, a JOSE name found as a plain string literal.
	ConfidenceMedium = "medium"
	// ConfidenceLow: the algorithm is inferred from a convention, such as a
	// file name.
	ConfidenceLow = "low"
)

// Category says what kind of text a pattern reads.
const (
	CategoryCode   = "code"   // a programming language API
	CategoryScript = "script" // a command line in a shell script, Dockerfile, Makefile or CI job
	CategoryConfig = "config" // server, proxy or application configuration
	CategoryIaC    = "iac"    // Terraform, Kubernetes manifests, Ansible
)

// Pattern is one row of the pattern table: a regular expression that finds a
// place where an algorithm is chosen, and the algorithm that place implies.
//
// The table is data. The engine gives the fields their meaning and treats
// every row the same way, so a row can be reviewed without reading the engine.
type Pattern struct {
	// ID is stable and never reused: "<technology>-<what>", for example
	// "go-ecdsa-generate" or "nginx-ssl-ecdh-curve". It is the "pattern"
	// attribute of every asset the row produces.
	ID string
	// Description is one sentence saying what a matching line does.
	Description string
	// Languages lists the file languages (see Languages) the row is tried on.
	Languages []string

	// Regexp locates the reference on one line (RE2 syntax). It may name
	// these capture groups:
	//
	//   alg    the token that selects the algorithm
	//   list   several tokens at once, e.g. "X25519:prime256v1"; every entry
	//          becomes its own hit
	//   param  a key size or curve name that refines alg (a second group may
	//          be called param2 when the two cannot share one alternation)
	//
	// A row never matches free text: every repetition is over a closed set of
	// words or over a single token without spaces. A test enforces this, so
	// the reported match cannot run into unrelated parts of the line.
	Regexp string
	// Command, when set, must match earlier in the same command, that is in
	// the stretch of the line before Regexp that contains no ';', '|' or '&'.
	// It ties a flag to its program: "-t rsa" counts only after "ssh-keygen".
	Command string
	// Block, when set, must match earlier on the same line or on the line
	// that opens the enclosing block: the nearest line above that is indented
	// less. It ties a generic key such as "algorithm:" to the resource that
	// gives it meaning.
	Block string
	// Param, when set, finds the parameter when it is not part of Regexp: the
	// first capture group that takes part in the match is the value. It is
	// searched in the same command or statement first, then on neighbouring
	// lines as allowed by ParamBelow and ParamAbove.
	Param string
	// ParamBelow and ParamAbove are how many non-blank lines after and before
	// the match Param may be found on. The search stays inside the block of
	// the matching line (it stops at a line that is indented less) and stops
	// where Regexp matches again.
	ParamBelow, ParamAbove int
	// ParamNested restricts the neighbouring-line search to lines indented
	// more than the matching line: the arguments of a call that continues on
	// the following lines.
	ParamNested bool

	// Near, when set, must match on the line of the match or on one of the
	// NearLines non-blank lines after or before it, inside the block of the
	// matching line. It ties a value to a sibling argument that decides what
	// the value is used for: an AWS KMS key spec to its key_usage.
	Near string
	// NearNot, when set, must not match in that same stretch. It expresses a
	// default: the row applies unless a sibling argument says otherwise.
	NearNot string
	// NearLines is how many non-blank lines after and before the match Near
	// and NearNot look at.
	NearLines int

	// Scheme is the namespace of the reported identifier.
	Scheme model.Scheme
	// Raw is the identifier a match implies when no token selects it. With
	// Values it is the fallback for an empty token.
	Raw string
	// Values maps the lower-cased alg token (or list entry) to the reported
	// identifier. A key of the form "token/param" is tried first and, when
	// present, consumes the parameter: "ecdsa/384" -> "ECDSA-P384". A token
	// that is not in the map is reported as written. An empty value drops the
	// hit: the token is a keyword, not an algorithm.
	Values map[string]string
	// Entry, when set, must match a list entry for it to be reported.
	Entry string
	// BlockList says the key may introduce a list written one entry per line
	// (a YAML block sequence or a JSON array). Each entry line is reported.
	BlockList bool

	// Usage is what the referenced algorithm is used for at this place.
	Usage model.Usage
	// Confidence is one of the Confidence constants.
	Confidence string
	// Category is one of the Category constants.
	Category string

	// Keywords are literal strings of which at least one occurs, ignoring
	// case, on every matching line. They let the engine skip lines without
	// running Regexp. Leave empty to have them derived from Regexp and
	// Command, which is right for almost every row.
	Keywords []string
}

// Patterns returns a copy of the pattern table in table order, for
// documentation and rule authors.
func Patterns() []Pattern {
	src := builtinPatterns()
	out := make([]Pattern, len(src))
	for i, p := range src {
		p.Languages = append([]string(nil), p.Languages...)
		p.Keywords = append([]string(nil), p.Keywords...)
		if p.Values != nil {
			v := make(map[string]string, len(p.Values))
			for k, x := range p.Values {
				v[k] = x
			}
			p.Values = v
		}
		out[i] = p
	}
	return out
}

// builtinPatterns assembles the table from the per-technology files.
func builtinPatterns() []Pattern {
	var out []Pattern
	for _, part := range [][]Pattern{
		goPatterns(),
		pythonPatterns(),
		javascriptPatterns(),
		jvmPatterns(),
		rustPatterns(),
		cPatterns(),
		dotnetPatterns(),
		rubyPatterns(),
		phpPatterns(),
		josePatterns(),
		shellPatterns(),
		serverPatterns(),
		sshPatterns(),
		iacPatterns(),
	} {
		out = append(out, part...)
	}
	return out
}

// compiled is a Pattern ready to run.
type compiled struct {
	Pattern
	index   int // position in the table; the final tie-break
	re      *regexp.Regexp
	command *regexp.Regexp
	block   *regexp.Regexp
	param   *regexp.Regexp
	entry   *regexp.Regexp
	near    *regexp.Regexp
	nearNot *regexp.Regexp

	algGroup    int   // capture index of "alg" in re, or -1
	listGroup   int   // capture index of "list" in re, or -1
	paramGroups []int // capture indexes of "param", "param2"... in re

	lineKeys [][]byte // lower-case; one of them is on every matching line
	fileKeys [][]byte // lower-case; one of them is in every file with a match (from Block), or nil
}

// table is the compiled pattern table.
type table struct {
	patterns []*compiled
	byLang   map[string][]*compiled
}

// builtinTable compiles the built-in table once. The error is a programming
// mistake in the table; a test compiles it so it cannot ship.
var builtinTable = sync.OnceValues(func() (*table, error) {
	return compileTable(builtinPatterns())
})

var patternIDRe = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)+$`)

// compileTable checks and compiles a pattern table.
func compileTable(patterns []Pattern) (*table, error) {
	t := &table{byLang: map[string][]*compiled{}}
	seen := map[string]bool{}
	for i, p := range patterns {
		c, err := compilePattern(p)
		if err != nil {
			return nil, fmt.Errorf("pattern %q: %w", p.ID, err)
		}
		if seen[p.ID] {
			return nil, fmt.Errorf("pattern %q: duplicate ID", p.ID)
		}
		seen[p.ID] = true
		c.index = i
		t.patterns = append(t.patterns, c)
		for _, lang := range p.Languages {
			t.byLang[lang] = append(t.byLang[lang], c)
		}
	}
	return t, nil
}

func compilePattern(p Pattern) (*compiled, error) {
	if !patternIDRe.MatchString(p.ID) {
		return nil, fmt.Errorf("ID must be lower-case words joined by '-'")
	}
	if strings.TrimSpace(p.Description) == "" {
		return nil, fmt.Errorf("Description is required")
	}
	if err := checkEnums(p); err != nil {
		return nil, err
	}
	c := &compiled{Pattern: p, algGroup: -1, listGroup: -1}
	var err error
	if c.re, err = compileBounded("Regexp", p.Regexp, true); err != nil {
		return nil, err
	}
	if c.command, err = compileBounded("Command", p.Command, false); err != nil {
		return nil, err
	}
	if c.block, err = compileBounded("Block", p.Block, false); err != nil {
		return nil, err
	}
	if c.param, err = compileBounded("Param", p.Param, false); err != nil {
		return nil, err
	}
	if c.entry, err = compileBounded("Entry", p.Entry, false); err != nil {
		return nil, err
	}
	if c.near, err = compileBounded("Near", p.Near, false); err != nil {
		return nil, err
	}
	if c.nearNot, err = compileBounded("NearNot", p.NearNot, false); err != nil {
		return nil, err
	}
	if (c.near != nil || c.nearNot != nil) && p.NearLines <= 0 {
		return nil, fmt.Errorf("Near and NearNot need NearLines")
	}
	if c.param != nil && c.param.NumSubexp() == 0 {
		return nil, fmt.Errorf("Param needs a capture group")
	}
	for i, name := range c.re.SubexpNames() {
		switch {
		case name == "alg":
			c.algGroup = i
		case name == "list":
			c.listGroup = i
		case strings.HasPrefix(name, "param"):
			c.paramGroups = append(c.paramGroups, i)
		case name != "":
			return nil, fmt.Errorf("Regexp: unknown capture group %q", name)
		}
	}
	if c.algGroup >= 0 && c.listGroup >= 0 {
		return nil, fmt.Errorf("Regexp: use either an alg group or a list group")
	}
	if c.listGroup < 0 && (p.BlockList || p.Entry != "") {
		return nil, fmt.Errorf("BlockList and Entry need a list group")
	}
	if c.algGroup < 0 && c.listGroup < 0 && p.Raw == "" {
		return nil, fmt.Errorf("Raw is required when Regexp has no alg or list group")
	}
	for k := range p.Values {
		if k != strings.ToLower(k) {
			return nil, fmt.Errorf("Values key %q must be lower-case", k)
		}
	}
	if err := c.setKeywords(); err != nil {
		return nil, err
	}
	return c, nil
}

func checkEnums(p Pattern) error {
	if len(p.Languages) == 0 {
		return fmt.Errorf("Languages is required")
	}
	for _, l := range p.Languages {
		if languageByName(l) == nil {
			return fmt.Errorf("unknown language %q", l)
		}
	}
	switch p.Confidence {
	case ConfidenceHigh, ConfidenceMedium, ConfidenceLow:
	default:
		return fmt.Errorf("unknown confidence %q", p.Confidence)
	}
	switch p.Category {
	case CategoryCode, CategoryScript, CategoryConfig, CategoryIaC:
	default:
		return fmt.Errorf("unknown category %q", p.Category)
	}
	switch p.Usage {
	case model.UsageKeyExchange, model.UsageEncryption, model.UsageAuthentication, model.UsageSigning, model.UsageSymmetric:
	default:
		return fmt.Errorf("unknown usage %q", p.Usage)
	}
	if p.Scheme == "" {
		return fmt.Errorf("Scheme is required")
	}
	return nil
}

// compileBounded compiles an optional expression and rejects one that could
// match free text (see checkBounded).
func compileBounded(field, expr string, required bool) (*regexp.Regexp, error) {
	if expr == "" {
		if required {
			return nil, fmt.Errorf("%s is required", field)
		}
		return nil, nil
	}
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	if err := checkBounded(tree); err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	return re, nil
}

// maxWordRepeat is the largest repeat count a group that mixes spaces and
// arbitrary words may have.
const maxWordRepeat = 16

// checkBounded keeps a pattern from matching free text. The matched text is
// reported to the user, and a line can hold a passphrase or token next to the
// algorithm name, so an expression must not be able to run across arbitrary
// words. Two rules give that:
//
//   - "." is never repeated;
//   - a group repeated more than maxWordRepeat times does not contain both
//     something that matches a space and a character class wide enough to
//     match arbitrary words.
//
// What remains is repetition over fixed alternatives ("TLSv1.2 TLSv1.3") and
// over single tokens without spaces ("X25519:prime256v1").
func checkBounded(re *syntax.Regexp) error {
	switch re.Op {
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		many, unbounded := repeatCount(re)
		var s leafSummary
		summarize(re.Sub[0], &s)
		if s.any && (unbounded || many > 1) {
			return fmt.Errorf("%q repeats '.', which can match unrelated text", re.String())
		}
		if (unbounded || many > maxWordRepeat) && s.space && s.wide {
			return fmt.Errorf("%q can match a run of arbitrary words", re.String())
		}
	}
	for _, sub := range re.Sub {
		if err := checkBounded(sub); err != nil {
			return err
		}
	}
	return nil
}

// repeatCount returns the largest number of repetitions an operator allows.
func repeatCount(re *syntax.Regexp) (max int, unbounded bool) {
	switch re.Op {
	case syntax.OpStar, syntax.OpPlus:
		return 0, true
	case syntax.OpQuest:
		return 1, false
	case syntax.OpRepeat:
		if re.Max < 0 {
			return 0, true
		}
		return re.Max, false
	}
	return 1, false
}

// leafSummary says what the leaves of an expression can match.
type leafSummary struct {
	any   bool // "."
	space bool // a space or a tab
	wide  bool // a class wide enough to spell arbitrary words
}

// wideClass is the number of letters and digits from which a character class
// counts as able to spell arbitrary words. [0-9] and [a-f] stay below it.
const wideClass = 20

func summarize(re *syntax.Regexp, s *leafSummary) {
	switch re.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		s.any, s.space, s.wide = true, true, true
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r == ' ' || r == '\t' {
				s.space = true
			}
		}
	case syntax.OpCharClass:
		alnum := 0
		for i := 0; i+1 < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			if lo <= ' ' && ' ' <= hi || lo <= '\t' && '\t' <= hi {
				s.space = true
			}
			alnum += overlap(lo, hi, '0', '9') + overlap(lo, hi, 'a', 'z') + overlap(lo, hi, 'A', 'Z')
		}
		if alnum >= wideClass {
			s.wide = true
		}
	}
	for _, sub := range re.Sub {
		summarize(sub, s)
	}
}

// overlap returns how many runes [lo,hi] and [a,b] share.
func overlap(lo, hi, a, b rune) int {
	if lo < a {
		lo = a
	}
	if hi > b {
		hi = b
	}
	if hi < lo {
		return 0
	}
	return int(hi-lo) + 1
}

// minKeywordLen is the shortest literal worth using as a line filter.
const minKeywordLen = 3

// setKeywords fills lineKeys and fileKeys, deriving them from the expressions
// unless the row names them.
func (c *compiled) setKeywords() error {
	keys := c.Keywords
	if len(keys) == 0 {
		keys = requiredLiterals(mustParse(c.Regexp))
		if c.Command != "" {
			if k := requiredLiterals(mustParse(c.Command)); betterKeys(k, keys) {
				keys = k
			}
		}
	}
	if len(keys) == 0 || shortest(keys) < minKeywordLen {
		return fmt.Errorf("no literal of %d or more characters is required by Regexp or Command (derived %q); set Keywords", minKeywordLen, keys)
	}
	c.lineKeys = lowerKeys(keys)
	if c.Block != "" {
		if k := requiredLiterals(mustParse(c.Block)); len(k) > 0 && shortest(k) >= minKeywordLen {
			c.fileKeys = lowerKeys(k)
		}
	}
	return nil
}

// mustParse parses an expression that compileBounded already accepted.
func mustParse(expr string) *syntax.Regexp {
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return &syntax.Regexp{Op: syntax.OpNoMatch}
	}
	return tree
}

func lowerKeys(keys []string) [][]byte {
	out := make([][]byte, 0, len(keys))
	for _, k := range keys {
		out = append(out, []byte(strings.ToLower(k)))
	}
	return out
}

// maxKeywords bounds a derived keyword set; a larger set is not worth it.
const maxKeywords = 48

// requiredLiterals returns lower-case strings of which at least one occurs,
// ignoring ASCII case, in every text the expression matches. It returns nil
// when no such set can be derived.
func requiredLiterals(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{strings.ToLower(string(re.Rune))}
	case syntax.OpCapture, syntax.OpPlus:
		return requiredLiterals(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return requiredLiterals(re.Sub[0])
		}
	case syntax.OpConcat:
		var best []string
		for _, sub := range re.Sub {
			if k := requiredLiterals(sub); betterKeys(k, best) {
				best = k
			}
		}
		return best
	case syntax.OpAlternate:
		set := map[string]bool{}
		for _, sub := range re.Sub {
			k := requiredLiterals(sub)
			if len(k) == 0 {
				return nil
			}
			for _, s := range k {
				set[s] = true
			}
		}
		if len(set) > maxKeywords {
			return nil
		}
		out := make([]string, 0, len(set))
		for s := range set {
			out = append(out, s)
		}
		sort.Strings(out)
		return out
	}
	return nil
}

// betterKeys reports whether keyword set a filters better than b: its
// shortest member is longer, or equally long with fewer members.
func betterKeys(a, b []string) bool {
	if len(a) == 0 {
		return false
	}
	if len(b) == 0 {
		return true
	}
	sa, sb := shortest(a), shortest(b)
	if sa != sb {
		return sa > sb
	}
	return len(a) < len(b)
}

func shortest(keys []string) int {
	n := 0
	for i, k := range keys {
		if i == 0 || len(k) < n {
			n = len(k)
		}
	}
	return n
}
