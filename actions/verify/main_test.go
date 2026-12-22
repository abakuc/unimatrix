package main

import (
	"encoding/json"
	"testing"
)

func TestBoundFreshReports(t *testing.T) {
	request := map[string]string{"package": "expected"}
	valid := map[string]any{"outcome": "accepted", "execution": "performed", "cached": false, "cleanup": "confirmed", "quiescence_before_cleanup": true, "execution_id": "fresh", "expected": request, "results": map[string]string{"mathematical": "passed", "implementation": "not_evaluated", "specification": "not_evaluated"}}
	if _, e := admitReport(encode(valid), request); e != nil {
		t.Fatal(e)
	}
	for k, v := range map[string]any{"outcome": "inconclusive", "execution": "received", "cached": true, "cleanup": "unknown", "quiescence_before_cleanup": false, "execution_id": "", "expected": map[string]string{"package": "wrong"}, "results": map[string]string{"mathematical": "passed", "implementation": "passed"}} {
		t.Run(k, func(t *testing.T) {
			var changed map[string]any
			if e := json.Unmarshal(encode(valid), &changed); e != nil {
				t.Fatal(e)
			}
			changed[k] = v
			if _, e := admitReport(encode(changed), request); e == nil {
				t.Fatal("accepted mutation")
			}
		})
	}
	delete(valid, "cached")
	if _, e := admitReport(encode(valid), request); e == nil {
		t.Fatal("missing execution flag")
	}
}
func TestCatalogueBindings(t *testing.T) {
	b := read("../../catalogue/index.json")
	p, e := selectProof(b, "snapshot-convergence")
	if e != nil {
		t.Fatal(e)
	}
	if _, e := selectProof(b, "unknown"); e == nil {
		t.Fatal("unknown proof")
	}
	c := map[string]any{"schema": "unimatrix.catalogue.v1", "proofs": []Proof{p, p}}
	if _, e := selectProof(encode(c), p.Slug); e == nil {
		t.Fatal("duplicate")
	}
	for _, bad := range []Proof{{Slug: p.Slug}, func() Proof {
		v := p
		v.Assets = "https://githubXcom/abakuc/unimatrix/releases/download/fake/"
		return v
	}(), func() Proof { v := p; v.Licence = ""; return v }(), func() Proof { v := p; v.Assumptions = nil; return v }()} {
		c["proofs"] = []Proof{bad}
		if _, e := selectProof(encode(c), p.Slug); e == nil {
			t.Fatal("invalid catalogue")
		}
	}
	if _, e := inventory([]byte("{}"), p); e == nil {
		t.Fatal("inventory substitution")
	}
}

func TestCatalogueBundleSelection(t *testing.T) {
	p, e := selectProof(read("../../catalogue/index.json"), "snapshot-convergence")
	if e != nil {
		t.Fatal(e)
	}
	if p.Bundle != "convergence.bundle" {
		t.Fatal("historical default changed")
	}
	for _, name := range []string{"finance-allocation.bundle", "../secret.bundle", "/absolute.bundle", "https://foreign/bundle", "request.json"} {
		p.Bundle = name
		selected, e := selectProof(encode(map[string]any{"schema": "unimatrix.catalogue.v1", "proofs": []Proof{p}}), p.Slug)
		if name == "finance-allocation.bundle" {
			if e != nil || selected.Bundle != name {
				t.Fatal("named bundle refused", e)
			}
		} else if e == nil {
			t.Fatal("unsafe bundle accepted", name)
		}
	}
}

func TestMissingClosure(t *testing.T) {
	refusal := []byte(`{"error":"local_io"}`)
	if !missingClosure(4, nil, refusal) {
		t.Fatal("lost expected refusal")
	}
	for _, c := range []struct {
		exit     int
		out, err string
	}{
		{0, "", string(refusal)}, {3, "", string(refusal)}, {4, "accepted", string(refusal)},
		{4, "", ""}, {4, "", `{"error":"supervisor_command_failed"}`}, {4, "", `{"error":"local_io","accepted":true}`},
	} {
		if missingClosure(c.exit, []byte(c.out), []byte(c.err)) {
			t.Errorf("unexpected admission: %+v", c)
		}
	}
}
