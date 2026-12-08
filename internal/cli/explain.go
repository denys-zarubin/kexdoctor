package cli

import (
	"context"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

func explainCommand() *command {
	type opts struct {
		from string
		displayOpts
	}
	flags := func(o *opts) *flagSet {
		fs := &flagSet{}
		g := fs.group("Flags")
		g.String(&o.from, "from", "", "FILE", "Also list the findings of this rule in FILE, a report in JSON format. \"-\" reads standard input.")
		o.displayOpts.add(g)
		return fs
	}
	c := &command{
		name:    "explain",
		group:   groupWhy,
		summary: "What one rule checks, and its sources with quotes.",
		usage:   []string{"explain RULE-ID [--from FILE]"},
		about: []string{
			"Prints what the rule looks for, which kinds of assets it reads, and every published source its findings cite, with the quoted passage and the link, so that you can check the reasoning yourself.",
			"A rule ID is the last item of a finding in the report, for example SSH-KEX-001. Whether a rule produces a finding depends on the policy: 'kexdoctor policies ID' shows how each policy classifies algorithms.",
		},
		examples: []example{
			{"kexdoctor explain SSH-KEX-001", "Describe one rule."},
			{"kexdoctor explain SSH-KEX-001 --from scan.json", "Also show where a saved report has findings of it."},
		},
	}
	c.flags = func(*app) *flagSet { return flags(&opts{}) }
	c.run = func(_ context.Context, a *app, args []string) int {
		o := &opts{}
		positional, status, done := a.parse(c, flags(o), args)
		if done {
			return status
		}
		if len(positional) != 1 {
			return a.failf("explain takes one rule ID, for example: %s explain SSH-KEX-001 ('%s rules' lists them)", prog, prog)
		}
		r, ok := rules.Get(positional[0])
		if !ok {
			return a.fail(unknownRule(positional[0]))
		}
		var rep *model.Report
		if o.from != "" {
			var err error
			if rep, err = a.loadReport(o.from); err != nil {
				return a.fail(err)
			}
		}
		p := a.newPrinter(o.displayOpts)
		explainRule(p, describeRule(r, allSources()))
		if rep != nil {
			explainFindings(p, r.ID, rep, o.from)
		}
		if err := p.writeTo(a.out); err != nil {
			return a.fail(err)
		}
		return exitOK
	}
	return c
}

func explainRule(p *printer, d ruleDoc) {
	p.line(p.bold(d.ID) + "  " + d.Title)
	p.blank()
	p.prose("Checks", d.Summary)
	if len(d.AssetKinds) > 0 {
		p.prose("Reads", strings.Join(d.AssetKinds, ", "))
	}
	p.heading("SOURCES")
	if len(d.Sources) == 0 {
		p.para(labelIndent, "The rule names no source of its own. Each finding cites the sources of the policy rule that classified the algorithm; they are listed with the finding.")
		return
	}
	for i, s := range d.Sources {
		if i > 0 {
			p.blank()
		}
		p.line(strings.Repeat(" ", labelIndent) + p.dim(s.ID))
		for _, l := range sourceLines(s, p.width-bodyIndent) {
			p.line(strings.Repeat(" ", bodyIndent) + l)
		}
	}
	p.blank()
	p.para(labelIndent, "A finding also cites the sources of the policy rule that classified the algorithm.")
}

func explainFindings(p *printer, ruleID string, rep *model.Report, from string) {
	var found []model.Finding
	for _, f := range rep.Findings {
		if strings.EqualFold(f.RuleID, ruleID) {
			found = append(found, f)
		}
	}
	name := clean(from)
	if from == "-" {
		name = "standard input"
	}
	p.heading("FINDINGS IN " + name)
	if len(found) == 0 {
		p.para(labelIndent, "None under policy "+clean(rep.Policy.ID)+".")
		return
	}
	for _, f := range found {
		p.line(strings.Repeat(" ", labelIndent) + p.severity(f.Severity.String()) + " " + clean(f.Title))
		if loc := f.Location.String(); loc != "" {
			p.nested("Where", clean(loc))
		}
		if f.Fix != nil && f.Fix.Summary != "" {
			p.nested("Fix", clean(f.Fix.Summary))
		}
	}
	p.blank()
	p.para(labelIndent, plural(len(found), "finding", "findings")+" under policy "+clean(rep.Policy.ID)+". The full text of each is in: "+prog+" report --from "+name)
}
