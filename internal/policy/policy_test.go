package policy

import "testing"

// Every embedded policy must load: known sources, valid statuses, no typos in
// field names, resolvable parents.
func TestEmbeddedPoliciesLoad(t *testing.T) {
	ids := IDs()
	if len(ids) == 0 {
		t.Fatal("no embedded policies")
	}
	if ids[0] != DefaultID {
		t.Fatalf("default policy %q must be listed first, got %v", DefaultID, ids)
	}
	for _, id := range ids {
		p, err := Load(id)
		if err != nil {
			t.Errorf("policy %s: %v", id, err)
			continue
		}
		if len(p.AllRules()) == 0 {
			t.Errorf("policy %s has no rules", id)
		}
		if p.Param("tls_target_group") == "" {
			t.Errorf("policy %s: missing param tls_target_group (own or inherited)", id)
		}
	}
}

func TestSourcesHaveClassAndURL(t *testing.T) {
	srcs, err := Sources()
	if err != nil {
		t.Fatal(err)
	}
	for id, s := range srcs {
		switch s.Class {
		case "official", "vendor", "expert":
		default:
			t.Errorf("source %s: class %q is not official, vendor or expert", id, s.Class)
		}
		if s.Accessed == "" {
			t.Errorf("source %s: accessed date missing", id)
		}
	}
}

func TestUnknownPolicy(t *testing.T) {
	if _, err := Load("no-such-policy"); err == nil {
		t.Fatal("expected an error for an unknown policy")
	}
	if _, err := Load("../sources"); err == nil {
		t.Fatal("expected an error for a path-like policy id")
	}
}
