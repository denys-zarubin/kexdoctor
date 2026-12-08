package report

import (
	"bytes"
	"fmt"
	"net/url"
	pathpkg "path"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// The sarif format is SARIF 2.1.0 (OASIS Standard, errata 01) written for
// GitHub code scanning, which is stricter than the schema.
//
// Validated once against the official schema with python-jsonschema 4.26:
//
//	curl -sSLO https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
//	python3 -m venv venv && ./venv/bin/pip install 'jsonschema[format]'
//	go test ./internal/report -run 'TestGolden/sarif' -update
//	./venv/bin/python -c 'import json,sys,jsonschema; s=json.load(open(sys.argv[1])); \
//	  jsonschema.Draft4Validator(s, format_checker=jsonschema.FormatChecker()).validate(json.load(open(sys.argv[2])))' \
//	  sarif-schema-2.1.0.json internal/report/testdata/sample.sarif.golden
//
// What GitHub adds to the schema, and how this file meets it
// (docs.github.com, "SARIF support for code scanning"):
//
//   - Every rule needs id, shortDescription, fullDescription and help.text;
//     the two descriptions are limited to 1024 characters.
//   - Only locations[0] of a result is read, and it must have a
//     physicalLocation with an artifactLocation.uri. An upload in which one
//     result lacks it is rejected as a whole ("expected a physical
//     location"). Findings about a network endpoint or the machine itself
//     have no file, so they get a placeholder artifact under a uriBaseId
//     that says so (NETWORK, SCANNEDHOST) and the real location as a
//     logicalLocation in the same location object.
//   - Alerts are matched between uploads by
//     partialFingerprints.primaryLocationLineHash. Finding.ID is stable
//     across runs and does not move when a line number changes, so it is
//     used there.
//
// A report does not carry rule titles, only findings, so the rule entries
// are derived from the findings of each rule (see sarifRules).

const (
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"

	// GitHub's limit for shortDescription.text and fullDescription.text.
	sarifDescriptionMax = 1024
	// GitHub rejects a rule with more than 20 tags.
	sarifTagsMax = 20

	// uriBaseId values. %SRCROOT% is the conventional name for the root of
	// the analyzed tree; the others are defined in originalUriBaseIds.
	baseSource  = "%SRCROOT%"
	baseHome    = "USERHOME"
	baseNetwork = "NETWORK"
	baseHost    = "SCANNEDHOST"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool               sarifTool                        `json:"tool"`
	Invocations        []sarifInvocation                `json:"invocations"`
	OriginalURIBaseIDs map[string]sarifArtifactLocation `json:"originalUriBaseIds,omitempty"`
	Results            []sarifResult                    `json:"results"`
	Properties         sarifRunProps                    `json:"properties"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	InformationURI  string      `json:"informationUri"`
	Version         string      `json:"version,omitempty"`
	SemanticVersion string      `json:"semanticVersion,omitempty"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Help             sarifHelp      `json:"help"`
	DefaultConfig    sarifConfig    `json:"defaultConfiguration"`
	Properties       sarifRuleProps `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifHelp struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifRuleProps struct {
	Tags []string `json:"tags,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          sarifResultProps  `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical  `json:"physicalLocation"`
	LogicalLocations []sarifLogical `json:"logicalLocations,omitempty"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI         string     `json:"uri,omitempty"`
	URIBaseID   string     `json:"uriBaseId,omitempty"`
	Description *sarifText `json:"description,omitempty"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogical struct {
	Name               string `json:"name,omitempty"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

type sarifResultProps struct {
	FindingID string   `json:"findingId"`
	Wave      string   `json:"wave"`
	Severity  string   `json:"severity"`
	Usage     string   `json:"usage,omitempty"`
	AssetIDs  []string `json:"assetIds,omitempty"`
	Tags      []string `json:"tags,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool                `json:"executionSuccessful"`
	StartTimeUTC        string              `json:"startTimeUtc,omitempty"`
	EndTimeUTC          string              `json:"endTimeUtc,omitempty"`
	Notifications       []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Descriptor sarifDescriptorRef `json:"descriptor"`
	Level      string             `json:"level"`
	Message    sarifText          `json:"message"`
}

type sarifDescriptorRef struct {
	ID string `json:"id"`
}

type sarifRunProps struct {
	ReportSchema string           `json:"reportSchema,omitempty"`
	Policy       model.PolicyInfo `json:"policy"`
	Platform     string           `json:"platform,omitempty"`
	Hostname     string           `json:"hostname,omitempty"`
	Assets       int              `json:"assets"`
}

func renderSARIF(w *bytes.Buffer, r *model.Report, _ Options) error {
	model.SortFindings(r.Findings)
	kinds := make(map[string]model.Asset, len(r.Assets))
	for _, a := range r.Assets {
		kinds[a.ID] = a
	}

	rules, index := sarifRules(r)
	bases := map[string]bool{}
	results := make([]sarifResult, 0, len(r.Findings))
	for i := range r.Findings {
		f := &r.Findings[i]
		var asset model.Asset
		if len(f.AssetIDs) > 0 {
			asset = kinds[f.AssetIDs[0]]
		}
		loc := sarifLocate(f.Location, asset)
		if id := loc.PhysicalLocation.ArtifactLocation.URIBaseID; id != "" {
			bases[id] = true
		}
		id := sarifRuleID(f.RuleID)
		results = append(results, sarifResult{
			RuleID:    id,
			RuleIndex: index[id],
			Level:     sarifLevel(f.Severity),
			Message:   sarifText{Text: sarifMessage(f)},
			Locations: []sarifLocation{loc},
			PartialFingerprints: map[string]string{
				// GitHub's key. Its own values are "<hash>:<occurrence>".
				"primaryLocationLineHash": f.ID + ":1",
				"kexdoctorFindingId/v1":   f.ID,
			},
			Properties: sarifResultProps{
				FindingID: f.ID,
				Wave:      string(f.Wave),
				Severity:  f.Severity.String(),
				Usage:     string(f.Usage),
				AssetIDs:  f.AssetIDs,
				Tags:      uniqueSorted(f.Tags, 0),
			},
		})
	}

	driver := sarifDriver{
		Name:           firstNonEmpty(r.Tool.Name, toolName),
		InformationURI: projectURL,
		Version:        r.Tool.Version,
		Rules:          rules,
	}
	if m := reSemver.FindStringSubmatch(r.Tool.Version); m != nil {
		driver.SemanticVersion = m[1]
	}
	log := sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool:               sarifTool{Driver: driver},
			Invocations:        []sarifInvocation{sarifInvoke(r)},
			OriginalURIBaseIDs: sarifBases(bases),
			Results:            results,
			Properties: sarifRunProps{
				ReportSchema: r.Schema,
				Policy:       r.Policy,
				Platform:     strings.Trim(r.Host.OS+"/"+r.Host.Arch, "/"),
				Hostname:     r.Host.Hostname,
				Assets:       len(r.Assets),
			},
		}},
	}
	return writeJSON(w, log)
}

// reSemver accepts Semantic Versioning 2.0.0 with an optional leading "v",
// which Go module versions have and SARIF's semanticVersion must not.
var reSemver = regexp.MustCompile(`^v?((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$`)

// sarifRuleID never returns "": GitHub does not accept an empty required
// property.
func sarifRuleID(id string) string {
	return firstNonEmpty(strings.TrimSpace(id), "UNKNOWN-RULE")
}

// sarifLevel maps a severity to a SARIF level (section 3.27.10).
func sarifLevel(s model.Severity) string {
	switch {
	case s >= model.SeverityHigh:
		return "error"
	case s == model.SeverityMedium:
		return "warning"
	}
	return "note"
}

// sarifMessage is the text shown with one result: the title, then what was
// observed and the one-line fix. GitHub shows the first sentence when space
// is short, so the title comes first.
func sarifMessage(f *model.Finding) string {
	lines := []string{firstNonEmpty(oneLine(f.Title), sarifRuleID(f.RuleID))}
	if ev := evidenceLines(f.Evidence); len(ev) > 0 {
		lines = append(lines, "Observed: "+strings.Join(ev, "; "))
	}
	if f.Fix != nil && strings.TrimSpace(f.Fix.Summary) != "" {
		lines = append(lines, "Fix: "+oneLine(f.Fix.Summary))
	}
	return strings.Join(lines, "\n")
}

// sarifRules builds one reportingDescriptor per rule ID, sorted by ID, and
// returns each rule's index. r.Findings must already be sorted, so the first
// finding of a rule is its most urgent one.
func sarifRules(r *model.Report) ([]sarifRule, map[string]int) {
	byRule := map[string][]*model.Finding{}
	var ids []string
	for i := range r.Findings {
		f := &r.Findings[i]
		id := sarifRuleID(f.RuleID)
		if _, seen := byRule[id]; !seen {
			ids = append(ids, id)
		}
		byRule[id] = append(byRule[id], f)
	}
	sort.Strings(ids)

	rules := make([]sarifRule, 0, len(ids))
	index := make(map[string]int, len(ids))
	for i, id := range ids {
		index[id] = i
		rules = append(rules, sarifRuleFor(id, byRule[id], r.Sources))
	}
	return rules, index
}

func sarifRuleFor(id string, findings []*model.Finding, sources map[string]model.Source) sarifRule {
	first := findings[0]
	titles := make([]string, 0, len(findings))
	worst := model.SeverityInfo
	var tags, sourceIDs []string
	sameFix := true
	for _, f := range findings {
		titles = append(titles, oneLine(f.Title))
		if f.Severity > worst {
			worst = f.Severity
		}
		tags = append(tags, f.Tags...)
		sourceIDs = append(sourceIDs, f.Sources...)
		if !reflect.DeepEqual(f.Fix, first.Fix) {
			sameFix = false
		}
	}
	short := firstNonEmpty(commonTitle(titles), id)
	full := firstNonEmpty(oneLine(first.Why), short)

	rule := sarifRule{
		ID:               id,
		ShortDescription: sarifText{Text: truncate(short, sarifDescriptionMax)},
		FullDescription:  sarifText{Text: truncate(full, sarifDescriptionMax)},
		DefaultConfig:    sarifConfig{Level: sarifLevel(worst)},
		Properties:       sarifRuleProps{Tags: uniqueSorted(tags, sarifTagsMax)},
	}
	cited := citedSources(sourceIDs, sources)
	for _, s := range cited {
		if s.Link != "" {
			// The report knows no documentation page per rule, so the first
			// cited source is offered as further reading.
			rule.HelpURI = s.Link
			break
		}
	}
	from := ""
	if !sameFix {
		from = oneLine(first.Location.String())
	}
	rule.Help = sarifHelpFor(first, from, cited)
	return rule
}

// citedSources resolves source IDs to printable entries, without duplicates
// and in first-cited order.
func citedSources(ids []string, known map[string]model.Source) []sourceView {
	x := newSourceIndex(known)
	x.numbers(ids)
	cited := len(x.order)
	return x.list()[:cited]
}

// sarifHelpFor writes the rule help from one finding, as plain text and as
// GitHub Flavored Markdown. from names the finding's location when the
// rule's findings do not all share one fix, so the reader knows the steps
// are an example.
func sarifHelpFor(f *model.Finding, from string, cited []sourceView) sarifHelp {
	var text, md bytes.Buffer
	m := &mdOut{b: &md}

	if why := oneLine(f.Why); why != "" {
		text.WriteString(why + "\n")
		m.line(mdText(why))
	}
	if from != "" {
		note := "The fix below is for the finding at " + from + ". Other findings of this rule may need different steps."
		text.WriteString("\n" + note + "\n")
		m.blank()
		m.line(mdText(note))
	}
	if fix := buildFix(f.Fix); fix != nil {
		text.WriteString("\n")
		plainFix(&text, fix)
		m.fix("", fix)
	}
	if len(cited) > 0 {
		text.WriteString("\nSources:\n")
		m.blank()
		m.line("**Sources:**")
		m.blank()
		for _, s := range cited {
			entry := s.Title
			if meta := sourceMeta(s); meta != "" {
				entry += ". " + meta + "."
			}
			text.WriteString("- " + strings.TrimSpace(entry+" "+s.URL) + "\n")
			link := mdText(s.Title)
			if s.Link != "" {
				link = "[" + link + "](" + s.Link + ")"
			}
			if meta := sourceMeta(s); meta != "" {
				link += ". " + mdText(meta) + "."
			}
			m.line("- " + link)
		}
	}
	help := sarifHelp{Text: strings.TrimSpace(text.String()), Markdown: strings.TrimSpace(md.String())}
	if help.Text == "" {
		// help.text is required by GitHub and may not be empty.
		help.Text = "No further guidance is recorded for this rule."
		help.Markdown = ""
	}
	return help
}

// plainFix writes a fix as unwrapped plain text; viewers reflow it.
func plainFix(b *bytes.Buffer, f *fixView) {
	summary := firstNonEmpty(f.Summary, "Follow the steps below.")
	if f.Auto {
		summary += " `kexdoctor fix` can apply this."
	}
	fmt.Fprintf(b, "Fix: %s\n", summary)
	for i, s := range f.Steps {
		fmt.Fprintf(b, "%d. %s\n", i+1, s.Heading())
		if s.NamesFile() {
			fmt.Fprintf(b, "   In %s:\n", s.File)
		}
		for _, l := range append(append([]string{}, s.Patch...), s.Command...) {
			fmt.Fprintf(b, "       %s\n", l)
		}
	}
	for _, br := range f.Breaks {
		fmt.Fprintf(b, "May break: %s\n", br)
	}
	if len(f.Verify) > 0 {
		b.WriteString("Verify:\n")
		for _, l := range f.Verify {
			fmt.Fprintf(b, "       %s\n", l)
		}
	}
}

// commonTitle describes a rule from the titles of its findings. When they
// are all the same, that is the description. Otherwise the words they share,
// in order, are kept and each differing stretch becomes "...", so
// "Key exchange with a.example has no post-quantum part" and the same for
// b.example give "Key exchange with ... has no post-quantum part".
func commonTitle(titles []string) string {
	if len(titles) == 0 {
		return ""
	}
	// Bound the work for hostile input: long titles are cut and the fold
	// stops after a fixed number of findings.
	const maxWords, maxTitles = 64, 512
	first := strings.Fields(titles[0])
	if len(first) > maxWords {
		first = first[:maxWords]
	}
	common := first
	for i, t := range titles[1:] {
		if i >= maxTitles || len(common) == 0 {
			break
		}
		words := strings.Fields(t)
		if len(words) > maxWords {
			words = words[:maxWords]
		}
		common = commonWords(common, words)
	}
	if len(common) == len(first) {
		return strings.Join(first, " ")
	}
	if len(common) < 3 {
		// Too little in common to read as a sentence.
		return fmt.Sprintf("%s (and %d more with other wording)", strings.Join(first, " "), len(titles)-1)
	}
	var out []string
	ci, gap := 0, false
	for _, w := range first {
		if ci < len(common) && w == common[ci] {
			out = append(out, w)
			ci++
			gap = false
			continue
		}
		if !gap {
			out = append(out, "...")
			gap = true
		}
	}
	return strings.Join(out, " ")
}

// commonWords returns a longest common subsequence of a and b.
func commonWords(a, b []string) []string {
	// lcs[i][j] is the length of the LCS of a[i:] and b[j:].
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			switch {
			case a[i] == b[j]:
				lcs[i][j] = lcs[i+1][j+1] + 1
			case lcs[i+1][j] >= lcs[i][j+1]:
				lcs[i][j] = lcs[i+1][j]
			default:
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var out []string
	for i, j := 0, 0; i < len(a) && j < len(b); {
		switch {
		case a[i] == b[j]:
			out = append(out, a[i])
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			i++
		default:
			j++
		}
	}
	return out
}

// uniqueSorted returns the distinct non-empty values, sorted, at most max of
// them (0 means no limit).
func uniqueSorted(in []string, max int) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out
}

// reDrivePath matches a Windows path with a drive letter.
var reDrivePath = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

// sarifLocate turns a report location into the single SARIF location GitHub
// reads. asset is the finding's first asset, or the zero value.
func sarifLocate(loc model.Location, asset model.Asset) sarifLocation {
	full := loc.String()
	switch {
	case loc.Path != "":
		out := sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifFile(loc.Path)}}
		if loc.Line > 0 {
			out.PhysicalLocation.Region = &sarifRegion{StartLine: loc.Line}
		}
		if loc.Detail != "" {
			out.LogicalLocations = []sarifLogical{{Name: loc.Detail, FullyQualifiedName: full}}
		}
		return out
	case loc.Host != "":
		return sarifLocation{
			PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifactLocation{
				URI: relativeURI(loc.Host), URIBaseID: baseNetwork,
			}},
			LogicalLocations: []sarifLogical{{Name: loc.Host, FullyQualifiedName: full, Kind: "resource"}},
		}
	}
	name := firstNonEmpty(loc.Detail, firstNonEmpty(asset.Name, "scanned host"))
	return sarifLocation{
		PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifactLocation{
			URI: relativeURI(firstNonEmpty(string(asset.Kind), "host")), URIBaseID: baseHost,
		}},
		LogicalLocations: []sarifLogical{{Name: name, FullyQualifiedName: firstNonEmpty(full, name), Kind: "resource"}},
	}
}

// sarifFile maps a file path to an artifactLocation (SARIF section 3.4):
// an absolute path becomes a file: URI, a path under ~ becomes relative to
// USERHOME, and anything else is taken as relative to the scanned tree,
// which is what GitHub resolves against the repository root.
func sarifFile(path string) sarifArtifactLocation {
	switch {
	case reDrivePath.MatchString(path):
		u := url.URL{Scheme: "file", Path: "/" + strings.ReplaceAll(path, `\`, "/")}
		return sarifArtifactLocation{URI: u.String()}
	case strings.HasPrefix(path, "/"):
		u := url.URL{Scheme: "file", Path: pathpkg.Clean(path)}
		return sarifArtifactLocation{URI: u.String()}
	case path == "~":
		return sarifArtifactLocation{URI: ".", URIBaseID: baseHome}
	case strings.HasPrefix(path, "~/"):
		return sarifArtifactLocation{URI: relativeURI(strings.TrimPrefix(path, "~/")), URIBaseID: baseHome}
	}
	if !strings.Contains(path, "/") {
		path = strings.ReplaceAll(path, `\`, "/")
	}
	return sarifArtifactLocation{URI: relativeURI(strings.TrimPrefix(path, "./")), URIBaseID: baseSource}
}

// relativeURI percent-encodes a path as a relative reference. net/url
// prefixes "./" when the first segment contains a colon, which would
// otherwise read as a scheme (RFC 3986 section 4.2); "host:port" needs that.
//
// Dot segments are resolved first, and ".." segments that would climb out
// of the base are dropped: SARIF section 3.4.4 does not allow ".." in a
// relative reference that has a uriBaseId, and a consumer that resolved one
// would attach the result to a file outside the scanned tree.
func relativeURI(path string) string {
	path = pathpkg.Clean("/" + path)[1:]
	if path == "" {
		return "."
	}
	u := url.URL{Path: path}
	return u.String()
}

// sarifBases describes the uriBaseIds in use. They deliberately have no
// uri: the home directory is not disclosed, and the other two are not
// places in a file system.
func sarifBases(used map[string]bool) map[string]sarifArtifactLocation {
	text := map[string]string{
		baseSource:  "The directory that was scanned. Paths are relative to it.",
		baseHome:    "The home directory of the user who ran the scan.",
		baseNetwork: "Not a file. The artifact is a network endpoint, written host:port.",
		baseHost:    "Not a file. The artifact is a fact about the scanned machine that has no path, named by its kind.",
	}
	out := map[string]sarifArtifactLocation{}
	for id := range used {
		if t, ok := text[id]; ok {
			out[id] = sarifArtifactLocation{Description: &sarifText{Text: t}}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// sarifInvoke records when the scan ran and which scanners did not run
// cleanly, so a reader of the SARIF file can see what was not looked at.
func sarifInvoke(r *model.Report) sarifInvocation {
	inv := sarifInvocation{ExecutionSuccessful: true}
	if !r.Started.IsZero() {
		inv.StartTimeUTC = r.Started.UTC().Format(time.RFC3339)
	}
	if !r.Finished.IsZero() {
		inv.EndTimeUTC = r.Finished.UTC().Format(time.RFC3339)
	}
	for _, s := range r.Scanners {
		level := ""
		switch s.Status {
		case "skipped":
			level = "note"
		case "partial":
			level = "warning"
		case "error":
			level = "error"
			inv.ExecutionSuccessful = false
		}
		if level == "" {
			continue
		}
		inv.Notifications = append(inv.Notifications, sarifNotification{
			Descriptor: sarifDescriptorRef{ID: "scanner/" + firstNonEmpty(s.Name, "unnamed")},
			Level:      level,
			Message: sarifText{Text: fmt.Sprintf("Scanner %s: %s. %s", firstNonEmpty(oneLine(s.Name), "unnamed"),
				s.Status, firstNonEmpty(oneLine(s.Detail), "No reason recorded."))},
		})
	}
	return inv
}
