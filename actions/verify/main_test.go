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
