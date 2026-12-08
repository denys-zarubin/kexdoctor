package cli

import (
	"context"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/engine"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
)

// policyAll is the --policy value of the report command that compares every
// policy.
const policyAll = "all"

// comparisonSchema identifies the output of
// "kexdoctor report --from FILE --policy all --format json":
//
//	{
//	  "schema": "kexdoctor.comparison/v1",
//	  "assets": 41,
//	  "scanned": "2026-12-06T10:00:00Z",
//	  "policies": [
//	    {"id": "baseline", "title": "...", "findings": 6,
//	     "by_wave": {"now": 2, "next": 3, "plan": 1, "watch": 0},
//	     "by_severity": {"critical": 0, "high": 2, "medium": 3, "low": 1, "info": 0}}
//	  ]
//	}
//
// Policies are in the order of "kexdoctor policies": the default first.
const comparisonSchema = "kexdoctor.comparison/v1"

type comparisonRow struct {
	ID         string         `json:"id"`
	Title      string         `json:"title"`
	Findings   int            `json:"findings"`
	ByWave     map[string]int `json:"by_wave"`
	BySeverity map[string]int `json:"by_severity"`
}

type comparisonDoc struct {
	Schema   string          `json:"schema"`
	Assets   int             `json:"assets"`
	Scanned  string          `json:"scanned,omitempty"`
	Policies []comparisonRow `json:"policies"`
}

// compare evaluates the assets of a report under every embedded policy.
func compare(rep *model.Report, ignore []string, min model.Severity, known map[string]bool) (comparisonDoc, error) {
	doc := comparisonDoc{Schema: comparisonSchema, Assets: len(rep.Assets), Policies: []comparisonRow{}}
	if !rep.Started.IsZero() {
		doc.Scanned = rep.Started.UTC().Format("2006-01-02T15:04:05Z")
	}
	for _, id := range policy.IDs() {
		r, err := engine.Reevaluate(rep, id, ignore, min)
		if err != nil {
			return doc, err
		}
		if known != nil {
			keepFindings(r, func(f *model.Finding) bool { return !known[f.ID] })
		}
		doc.Policies = append(doc.Policies, comparisonRow{ID: r.Policy.ID, Title: r.Policy.Title, Findings: len(r.Findings), ByWave: r.Summary.ByWave, BySeverity: r.Summary.BySeverity})
	}
	return doc, nil
}

func comparisonText(p *printer, doc comparisonDoc, from string) {
	name := clean(from)
	if from == "-" {
		name = "standard input"
	}
	head := "Findings per wave under each policy, for the " + plural(doc.Assets, "asset", "assets") + " in " + name
	if len(doc.Scanned) >= 10 {
		head += " (scanned " + doc.Scanned[:10] + ")"
	}
	p.para(0, head+".")
	p.blank()
	header := []string{"POLICY"}
	for _, w := range model.Waves {
		header = append(header, strings.ToUpper(string(w)))
	}
	header = append(header, "TOTAL")
	rows := [][]string{header}
	right := map[int]bool{}
	for i := 1; i < len(header); i++ {
		right[i] = true
	}
	for _, r := range doc.Policies {
		row := []string{r.ID}
		for _, w := range model.Waves {
			row = append(row, strconv.Itoa(r.ByWave[string(w)]))
		}
		rows = append(rows, append(row, strconv.Itoa(r.Findings)))
	}
	p.table(rows, right)
	p.blank()
	for _, w := range [][2]string{
		{"now", "can be recorded today and decrypted later, or is below long-standing minimums"},
		{"next", "login and signing keys and certificates to replace on a schedule"},
		{"plan", "needs an upgrade, a purchase or a vendor release"},
		{"watch", "nothing to do yet"},
	} {
		p.fieldAt(labelIndent, labelIndent+7, w[0], wrap(w[1], p.width-labelIndent-7))
	}
	p.blank()
	if from == "-" {
		p.para(0, "Read one policy in full with --policy ID. '"+prog+" policies' describes them.")
	} else {
		p.para(0, "Read one in full: "+prog+" report --from "+name+" --policy ID")
		p.para(0, "'"+prog+" policies' describes them.")
	}
}

func reportCommand() *command {
	type opts struct {
		from   string
		policy string
		filter filterOpts
		render renderOpts
	}
	flags := func(o *opts) *flagSet {
		fs := &flagSet{}
		what := fs.group(flagsWhat)
		what.String(&o.from, "from", "", "FILE", "The saved report, in JSON format. Required. \"-\" reads standard input.")
		pol := fs.group(flagsPolicy)
		policyFlag(pol, &o.policy, "Judge the saved inventory by this policy instead of the one it was scanned under: "+joinOr(policy.IDs())+". \"all\" prints one table that compares them.", policyAll)
		o.filter.add(pol)
		o.render.add(fs.group(flagsOutput))
		return fs
	}
	c := &command{
		name:    "report",
		group:   groupReport,
		summary: "Re-read a saved JSON report: other format, other policy.",
		usage:   []string{"report --from FILE [--policy ID|all] [--format F] [flags]"},
		about: []string{
			"Reads a report that 'kexdoctor --format json -o FILE' saved and prints it again. No machine is touched and no connection is opened: everything comes from the file.",
			"Without --policy the findings are printed as they were saved. With --policy the inventory in the file is judged again by that policy, so one scan can be read under several. The rules of this version are used, which may differ from the version that made the file.",
			"With '--policy all' the result is one table: the number of findings per wave under every policy. It is printed as text, or as JSON with --format json.",
		},
		examples: []example{
			{"kexdoctor report --from scan.json --format html -o scan.html", "Turn a saved report into an HTML page."},
			{"kexdoctor report --from scan.json --policy nsa-2026-12", "Judge the same inventory by another policy."},
			{"kexdoctor report --from scan.json --policy all", "Compare the policies in one table."},
			{"kexdoctor report --from scan.json --min-severity high", "Show only findings of high severity and above."},
		},
	}
	c.flags = func(*app) *flagSet { return flags(&opts{}) }
	c.run = func(_ context.Context, a *app, args []string) int {
		o := &opts{}
		positional, status, done := a.parse(c, flags(o), args)
		if done {
			return status
		}
		if o.from == "" && len(positional) == 1 {
			// "kexdoctor report scan.json" can mean only one thing.
			o.from, positional = positional[0], nil
		}
		if err := noArguments(c, positional, "the saved report is named with --from FILE"); err != nil {
			return a.fail(err)
		}
		if o.from == "" {
			return a.failf("report: name the saved report with --from FILE (make one with: %s --format json -o FILE)", prog)
		}
		if o.from == "-" && o.filter.baseline == "-" {
			return a.failf("report: --from and --baseline cannot both read standard input")
		}
		if err := checkRuleIDs("--ignore", o.filter.ignore); err != nil {
			return a.fail(err)
		}
		if err := checkOutput(o.render.output); err != nil {
			return a.fail(err)
		}
		rep, err := a.loadReport(o.from)
		if err != nil {
			return a.fail(err)
		}
		known, err := a.loadBaseline(o.filter.baseline)
		if err != nil {
			return a.fail(err)
		}
		min, failOn := o.filter.severities()
		quiet := o.render.quiet

		if o.policy == policyAll {
			if failOn != nil {
				return a.failf("report: --fail-on needs one policy, not --policy all")
			}
			doc, err := compare(rep, o.filter.ignore, min, known)
			if err != nil {
				return a.fail(err)
			}
			var data []byte
			switch o.render.format {
			case "json":
				if data, err = marshalIndent(doc); err != nil {
					return a.fail(err)
				}
			case "text":
				p := a.newPrinter(o.render.displayOpts)
				if !toStdout(o.render.output) {
					p.color = false
				}
				comparisonText(p, doc, o.from)
				data = []byte(p.b.String())
			default:
				return a.failf("report: --policy all prints a table as --format text or json, not %s", o.render.format)
			}
			if err := a.deliver(data, o.render.output, "comparison", quiet); err != nil {
				return a.fail(err)
			}
			return exitOK
		}

		if o.policy != "" {
			if rep, err = engine.Reevaluate(rep, o.policy, o.filter.ignore, min); err != nil {
				return a.fail(err)
			}
		} else if len(o.filter.ignore) > 0 || min > model.SeverityInfo {
			ignored := map[string]bool{}
			for _, id := range o.filter.ignore {
				ignored[strings.ToUpper(strings.TrimSpace(id))] = true
			}
			keepFindings(rep, func(f *model.Finding) bool {
				return !ignored[strings.ToUpper(f.RuleID)] && f.Severity >= min
			})
		}
		a.hideKnown(rep, known, o.filter.baseline, quiet)
		if err := a.emit(rep, o.render); err != nil {
			return a.fail(err)
		}
		return a.failStatus(rep, failOn, quiet)
	}
	return c
}
