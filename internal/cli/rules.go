package cli

import (
	"context"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// rulesSchema identifies the output of "kexdoctor rules --json":
//
//	{
//	  "schema": "kexdoctor.rules/v1",
//	  "rules": [
//	    {
//	      "id": "SSH-KEX-001",
//	      "title": "...",
//	      "summary": "...",
//	      "asset_kinds": ["ssh-client-config"],
//	      "sources": [ {"id", "title", "publisher", "url", "published",
//	                    "accessed", "class", "quote"} ]
//	    }
//	  ]
//	}
//
// Rules are ordered by ID. Arrays are never null.
const rulesSchema = "kexdoctor.rules/v1"

type rulesDoc struct {
	Schema string    `json:"schema"`
	Rules  []ruleDoc `json:"rules"`
}

func rulesCommand() *command {
	type opts struct {
		json     bool
		markdown bool
		displayOpts
	}
	flags := func(o *opts) *flagSet {
		fs := &flagSet{}
		g := fs.group("Flags")
		g.Bool(&o.json, "json", "", "Print JSON (schema "+rulesSchema+").")
		g.Bool(&o.markdown, "markdown", "", "Print Markdown, as published on the website.")
		o.displayOpts.add(g)
		return fs
	}
	c := &command{
		name:    "rules",
		group:   groupWhy,
		summary: "List every rule: what it checks and reads, its sources.",
		usage:   []string{"rules [--json | --markdown]"},
		about: []string{
			"A rule is one check with a stable ID. It reads the assets a scan found, asks the selected policy about the algorithms involved, and writes a finding with the evidence and a fix. 'kexdoctor explain RULE-ID' shows one rule with its sources quoted.",
		},
		examples: []example{
			{"kexdoctor rules", "The rule reference as text."},
			{"kexdoctor rules --json", "The same for other programs."},
		},
	}
	c.flags = func(*app) *flagSet { return flags(&opts{}) }
	c.run = func(_ context.Context, a *app, args []string) int {
		o := &opts{}
		positional, status, done := a.parse(c, flags(o), args)
		if done {
			return status
		}
		if err := noArguments(c, positional, "for one rule use: "+prog+" explain RULE-ID"); err != nil {
			return a.fail(err)
		}
		if o.json && o.markdown {
			return a.failf("rules: choose one of --json and --markdown")
		}
		docs := describeRules()
		var err error
		switch {
		case o.json:
			err = a.writeJSON(rulesDoc{Schema: rulesSchema, Rules: docs})
		case o.markdown:
			_, err = a.out.Write([]byte(rulesMarkdown(docs)))
		default:
			p := a.newPrinter(o.displayOpts)
			rulesText(p, docs)
			err = p.writeTo(a.out)
		}
		if err != nil {
			return a.fail(err)
		}
		return exitOK
	}
	return c
}

func rulesText(p *printer, docs []ruleDoc) {
	if len(docs) == 0 {
		p.line("This build contains no rules.")
		return
	}
	p.line(p.bold("RULES") + " (" + plural(len(docs), "rule", "rules") + ")")
	for _, d := range docs {
		p.blank()
		p.line(strings.Repeat(" ", labelIndent) + p.bold(d.ID) + "  " + d.Title)
		p.nested("Checks", d.Summary)
		if len(d.AssetKinds) > 0 {
			p.nested("Reads", strings.Join(d.AssetKinds, ", "))
		}
		if len(d.Sources) > 0 {
			ids := make([]string, len(d.Sources))
			for i, s := range d.Sources {
				ids[i] = s.ID
			}
			p.nested("Sources", strings.Join(ids, ", "))
		}
	}
	p.blank()
	p.para(0, "'"+prog+" explain RULE-ID' quotes the sources of one rule. '"+prog+" sources' lists every source.")
}

// mdEscape escapes the characters that would start Markdown or HTML markup
// inside a line of text.
func mdEscape(s string) string {
	var b strings.Builder
	for _, r := range clean(s) {
		switch r {
		case '\\', '`', '*', '_', '[', ']', '<', '>', '|', '#':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// mdLink renders a source as a link when its URL is http or https, and as
// plain text otherwise.
func mdLink(s model.Source) string {
	title := s.Title
	if title == "" {
		title = s.ID
	}
	if strings.HasPrefix(s.URL, "https://") || strings.HasPrefix(s.URL, "http://") {
		url := strings.NewReplacer(" ", "%20", "(", "%28", ")", "%29", "<", "%3C", ">", "%3E").Replace(clean(s.URL))
		return "[" + mdEscape(title) + "](" + url + ")"
	}
	return mdEscape(title)
}

func rulesMarkdown(docs []ruleDoc) string {
	var b strings.Builder
	b.WriteString("# Rules\n\n")
	if len(docs) == 0 {
		b.WriteString("This build contains no rules.\n")
		return b.String()
	}
	b.WriteString("Each rule is one check with a stable ID. A rule reads the assets a scan found and asks the selected policy about the algorithms involved. The sources listed here are cited by every finding of the rule. A finding also cites the sources of the policy rule that classified the algorithm.\n\n")
	b.WriteString("| Rule | Checks |\n| --- | --- |\n")
	for _, d := range docs {
		b.WriteString("| [" + d.ID + "](#" + strings.ToLower(d.ID) + ") | " + mdEscape(d.Title) + " |\n")
	}
	for _, d := range docs {
		b.WriteString("\n## " + d.ID + "\n\n")
		b.WriteString("**" + mdEscape(d.Title) + "**\n\n")
		b.WriteString(mdEscape(d.Summary) + "\n\n")
		if len(d.AssetKinds) > 0 {
			b.WriteString("Reads: `" + strings.Join(d.AssetKinds, "`, `") + "`\n\n")
		}
		if len(d.Sources) == 0 {
			continue
		}
		b.WriteString("Sources:\n\n")
		for _, s := range d.Sources {
			b.WriteString("- " + mdLink(s))
			var meta []string
			if s.Publisher != "" {
				meta = append(meta, mdEscape(s.Publisher))
			}
			if s.Published != "" {
				meta = append(meta, mdEscape(s.Published))
			}
			if s.Class != "" {
				meta = append(meta, mdEscape(s.Class))
			}
			if len(meta) > 0 {
				b.WriteString(" (" + strings.Join(meta, ", ") + ")")
			}
			b.WriteString("\n")
			if s.Quote != "" {
				b.WriteString("\n  > " + mdEscape(s.Quote) + "\n\n")
			}
		}
	}
	return b.String()
}
