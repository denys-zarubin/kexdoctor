package cli

import (
	"context"
	"sort"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/policy"
)

// Schemas of "kexdoctor policies --json" and "kexdoctor policies ID --json":
//
//	{
//	  "schema": "kexdoctor.policies/v1",
//	  "default": "baseline",
//	  "policies": [ {"id", "title", "updated", "description", "stance",
//	                 "extends", "rules": <number of rules, parents included>} ]
//	}
//
//	{
//	  "schema": "kexdoctor.policy/v1",
//	  "policy": {
//	    "id", "title", "updated", "description", "stance", "extends",
//	    "params": {"name": "value"},      parents included, child wins
//	    "rules": [                        in evaluation order
//	      {"id", "policy", "floor", "usage": [], "match": {}, "status",
//	       "reason", "deadline", "sources": []}
//	    ]
//	  }
//	}
//
// "policy" on a rule names the policy that defines it. "match" has the
// fields of policy.Match. Arrays are never null.
const (
	policiesSchema = "kexdoctor.policies/v1"
	policySchema   = "kexdoctor.policy/v1"
)

type policyBrief struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Updated     string `json:"updated"`
	Description string `json:"description"`
	Stance      string `json:"stance,omitempty"`
	Extends     string `json:"extends,omitempty"`
	Rules       int    `json:"rules"`
}

type policiesDoc struct {
	Schema   string        `json:"schema"`
	Default  string        `json:"default"`
	Policies []policyBrief `json:"policies"`
}

type policyRuleDoc struct {
	ID       string       `json:"id"`
	Policy   string       `json:"policy"`
	Floor    bool         `json:"floor"`
	Usage    []string     `json:"usage"`
	Match    policy.Match `json:"match"`
	Status   string       `json:"status"`
	Reason   string       `json:"reason"`
	Deadline string       `json:"deadline,omitempty"`
	Sources  []string     `json:"sources"`
}

type policyDetail struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Updated     string            `json:"updated"`
	Description string            `json:"description"`
	Stance      string            `json:"stance,omitempty"`
	Extends     string            `json:"extends,omitempty"`
	Params      map[string]string `json:"params"`
	Rules       []policyRuleDoc   `json:"rules"`
}

type policyDoc struct {
	Schema string       `json:"schema"`
	Policy policyDetail `json:"policy"`
}

func briefPolicy(p *policy.Policy) policyBrief {
	return policyBrief{ID: p.ID, Title: p.Title, Updated: p.Updated, Description: p.Description, Stance: p.Stance, Extends: p.Extends, Rules: len(p.AllRules())}
}

// loadPolicies loads every embedded policy, default first.
func loadPolicies() ([]*policy.Policy, error) {
	var out []*policy.Policy
	for _, id := range policy.IDs() {
		p, err := policy.Load(id)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// describePolicy lists a policy's rules in the order Classify tries them:
// floor rules of the policy and its parents first, then the ordinary rules,
// child before parent.
func describePolicy(p *policy.Policy) (policyDetail, error) {
	d := policyDetail{ID: p.ID, Title: p.Title, Updated: p.Updated, Description: p.Description, Stance: p.Stance, Extends: p.Extends, Params: map[string]string{}, Rules: []policyRuleDoc{}}
	// The chain of policies, child first. Rules are attributed by walking it
	// in the order AllRules concatenates.
	var chain []*policy.Policy
	for q := p; q != nil; {
		chain = append(chain, q)
		if q.Extends == "" {
			break
		}
		parent, err := policy.Load(q.Extends)
		if err != nil {
			return d, err
		}
		q = parent
	}
	for i := len(chain) - 1; i >= 0; i-- {
		for k, v := range chain[i].Params {
			d.Params[k] = v
		}
	}
	var all []policyRuleDoc
	for _, q := range chain {
		for _, r := range q.Rules {
			doc := policyRuleDoc{ID: r.ID, Policy: q.ID, Floor: r.Floor, Usage: r.Usage, Match: r.Match, Status: string(r.Status), Reason: r.Reason, Deadline: r.Deadline, Sources: r.Sources}
			if doc.Usage == nil {
				doc.Usage = []string{}
			}
			if doc.Sources == nil {
				doc.Sources = []string{}
			}
			all = append(all, doc)
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Floor && !all[j].Floor })
	d.Rules = append(d.Rules, all...)
	return d, nil
}

// choosePolicy is the sentence that closes the list of policies.
const choosePolicy = "Start with baseline. Use kex-only for the one change every source agrees on, and nsa-2026-12 or cnsa-2.0 when NSA guidance binds you or you want to measure the distance to it."

func policiesCommand() *command {
	type opts struct {
		json bool
		displayOpts
	}
	flags := func(o *opts) *flagSet {
		fs := &flagSet{}
		g := fs.group("Flags")
		g.Bool(&o.json, "json", "", "Print JSON (schema "+policiesSchema+" for the list, "+policySchema+" for one policy).")
		o.displayOpts.add(g)
		return fs
	}
	c := &command{
		name:    "policies",
		group:   groupWhy,
		summary: "List the policies, or every classification rule of one.",
		usage:   []string{"policies [ID] [--json]"},
		about: []string{
			"A policy is the guidance a scan is judged by. It is a list of classification rules: algorithms that match, in a given use, get a status (good, acceptable, phase-out, replace, legacy), and every rule names the published sources it rests on. The policies are data files inside the program. Nothing is downloaded.",
			"With an ID, prints every rule of that policy in the order they are tried. The first rule that matches decides. Floor rules hold long-standing minimums and are tried before all others.",
		},
		examples: []example{
			{"kexdoctor policies", "List the policies."},
			{"kexdoctor policies nsa-2026-12", "Every rule of one policy, with reasons and sources."},
			{"kexdoctor policies baseline --json", "The same for other programs."},
		},
	}
	c.flags = func(*app) *flagSet { return flags(&opts{}) }
	c.run = func(_ context.Context, a *app, args []string) int {
		o := &opts{}
		positional, status, done := a.parse(c, flags(o), args)
		if done {
			return status
		}
		if len(positional) > 1 {
			return a.failf("policies takes one policy ID (got %d arguments)", len(positional))
		}
		var err error
		if len(positional) == 0 {
			err = a.listPolicies(o.json, o.displayOpts)
		} else {
			err = a.showPolicy(positional[0], o.json, o.displayOpts)
		}
		if err != nil {
			return a.fail(err)
		}
		return exitOK
	}
	return c
}

func (a *app) listPolicies(asJSON bool, do displayOpts) error {
	pols, err := loadPolicies()
	if err != nil {
		return err
	}
	if asJSON {
		doc := policiesDoc{Schema: policiesSchema, Default: policy.DefaultID, Policies: []policyBrief{}}
		for _, p := range pols {
			doc.Policies = append(doc.Policies, briefPolicy(p))
		}
		return a.writeJSON(doc)
	}
	p := a.newPrinter(do)
	p.line(p.bold("POLICIES"))
	for _, pol := range pols {
		p.blank()
		head := strings.Repeat(" ", labelIndent) + p.bold(pol.ID)
		if pol.ID == policy.DefaultID {
			head += " (default)"
		}
		p.line(head)
		p.para(labelIndent+2, pol.Title+". Updated "+pol.Updated+".")
		p.para(labelIndent+2, pol.Description)
		if pol.Stance != "" {
			p.para(labelIndent+2, pol.Stance)
		}
	}
	p.blank()
	p.para(0, choosePolicy)
	p.para(0, "Select one with --policy ID. '"+prog+" policies ID' shows its rules.")
	return p.writeTo(a.out)
}

func (a *app) showPolicy(id string, asJSON bool, do displayOpts) error {
	var pol *policy.Policy
	for _, known := range policy.IDs() {
		if strings.EqualFold(id, known) {
			var err error
			if pol, err = policy.Load(known); err != nil {
				return err
			}
		}
	}
	if pol == nil {
		return errorf("unknown policy %q (available: %s)", id, strings.Join(policy.IDs(), ", "))
	}
	d, err := describePolicy(pol)
	if err != nil {
		return err
	}
	if asJSON {
		return a.writeJSON(policyDoc{Schema: policySchema, Policy: d})
	}
	p := a.newPrinter(do)
	p.line(p.bold(d.ID) + "  " + d.Title)
	p.blank()
	p.prose("Updated", d.Updated)
	if d.Extends != "" {
		p.prose("Extends", d.Extends+" (its rules apply after this policy's own)")
	}
	p.prose("About", d.Description)
	if d.Stance != "" {
		p.prose("Stance", d.Stance)
	}
	if len(d.Params) > 0 {
		p.heading("VALUES USED BY RULES")
		for _, k := range sortedKeys(d.Params) {
			p.line(strings.Repeat(" ", labelIndent) + k + " = " + d.Params[k])
		}
	}
	p.heading("CLASSIFICATION RULES (in the order they are tried; the first match decides)")
	for _, r := range d.Rules {
		p.blank()
		head := strings.Repeat(" ", labelIndent) + p.bold(r.ID) + "  " + r.Status
		if r.Floor {
			head += "  (floor)"
		}
		if r.Policy != d.ID {
			head += "  from " + r.Policy
		}
		p.line(head)
		usage := "any"
		if len(r.Usage) > 0 {
			usage = strings.Join(r.Usage, ", ")
		}
		p.nested("Usage", usage)
		p.nested("Reason", r.Reason)
		if r.Deadline != "" {
			p.nested("Deadline", r.Deadline)
		}
		if len(r.Sources) > 0 {
			p.nested("Sources", strings.Join(r.Sources, ", "))
		}
	}
	p.blank()
	p.para(0, plural(len(d.Rules), "rule", "rules")+". '"+prog+" sources' lists the sources with links and quotes. '"+prog+" policies "+d.ID+" --json' adds what each rule matches.")
	return p.writeTo(a.out)
}
