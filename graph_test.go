package vestigium_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/vestigium"
)

func buildLayeredGraph(t *testing.T, totalClaims int, at time.Time) (*vestigium.Graph, []string) {
	t.Helper()
	g := vestigium.New()
	atUTC := at.UTC()
	exp := atUTC.Add(24 * time.Hour)

	addClaim := func(id string, deps []string) {
		t.Helper()
		_, err := g.Add(vestigium.ClaimInput{
			ID:             id,
			Statement:      "Layered claim " + id,
			EvidenceSHA256: vestigium.DigestString("ev:" + id),
			Author:         "bench",
			Dependencies:   deps,
			Confidence:     0.95,
			Expiry:         exp,
		}, atUTC)
		if err != nil {
			t.Fatalf("Add(%s): %v", id, err)
		}
	}

	rootCount := min(10, totalClaims)
	roots := make([]string, 0, rootCount)
	for i := 0; i < rootCount; i++ {
		id := fmt.Sprintf("root-%02d", i)
		addClaim(id, nil)
		roots = append(roots, id)
	}

	remaining := totalClaims - len(roots)
	l1Count := min(90, remaining)
	l1 := make([]string, 0, l1Count)
	for i := 0; i < l1Count; i++ {
		id := fmt.Sprintf("l1-%03d", i)
		addClaim(id, []string{roots[i%len(roots)]})
		l1 = append(l1, id)
	}

	remaining -= len(l1)
	l2Count := min(300, remaining)
	l2 := make([]string, 0, l2Count)
	for i := 0; i < l2Count; i++ {
		id := fmt.Sprintf("l2-%03d", i)
		addClaim(id, []string{l1[i%len(l1)]})
		l2 = append(l2, id)
	}

	remaining -= len(l2)
	for i := 0; i < remaining; i++ {
		id := fmt.Sprintf("l3-%04d", i)
		addClaim(id, []string{l2[i%len(l2)]})
	}

	return g, roots
}

func TestGraphScale1000AndCap4096Boundary(t *testing.T) {
	t0 := mustTime(t, "2030-01-01T09:00:00Z")
	exp := t0.Add(24 * time.Hour)

	// 1. Exact M3 scale qualification size (1,000 claims) + selective propagation.
	g1k, roots1k := buildLayeredGraph(t, 1000, t0)
	if g1k.Len() != 1000 {
		t.Fatalf("g1k.Len() = %d, want 1000", g1k.Len())
	}
	if err := g1k.Validate(); err != nil {
		t.Fatalf("g1k.Validate(): %v", err)
	}
	newEv := vestigium.DigestString("root-00-rev2")
	revAt := t0.Add(time.Minute)
	revRes, err := g1k.Revise(vestigium.ClaimRevision{
		ID:             roots1k[0],
		EvidenceSHA256: &newEv,
	}, revAt)
	if err != nil {
		t.Fatalf("g1k.Revise(%s): %v", roots1k[0], err)
	}
	// 10 roots -> 90 L1 (9 under root-00) -> 300 L2 (30 under root-00) -> 600 L3 (60 under root-00) = 99 dependents.
	if len(revRes.InvalidatedDependents) != 99 {
		t.Fatalf("g1k invalidated dependents = %d, want 99", len(revRes.InvalidatedDependents))
	}
	q1k, err := g1k.RevalidationQueue(revAt)
	if err != nil {
		t.Fatalf("g1k.RevalidationQueue: %v", err)
	}
	if len(q1k) != 99 {
		t.Fatalf("g1k queue len = %d, want 99", len(q1k))
	}

	// 2. Exact cap = 4096 claims.
	const capClaims = 4096
	gCap, rootsCap := buildLayeredGraph(t, capClaims, t0)
	if gCap.Len() != capClaims {
		t.Fatalf("gCap.Len() = %d, want %d", gCap.Len(), capClaims)
	}
	if err := gCap.Validate(); err != nil {
		t.Fatalf("gCap.Validate() at cap=%d: %v", capClaims, err)
	}

	// Duplicate ID at cap must still report ErrDuplicateClaim, leaving state intact.
	if _, err := gCap.Add(vestigium.ClaimInput{
		ID:             rootsCap[0],
		Statement:      "dup at cap",
		EvidenceSHA256: vestigium.DigestString("dup"),
		Author:         "bench",
		Confidence:     0.9,
		Expiry:         exp,
	}, t0); !errors.Is(err, vestigium.ErrDuplicateClaim) {
		t.Fatalf("duplicate Add at cap err = %v, want ErrDuplicateClaim", err)
	}
	if gCap.Len() != capClaims {
		t.Fatalf("gCap.Len() after duplicate = %d, want %d", gCap.Len(), capClaims)
	}

	// cap + 1 (4097th claim) via delta Add path must fail closed without mutating gCap.
	if _, err := gCap.Add(vestigium.ClaimInput{
		ID:             "overflow-4097",
		Statement:      "over cap",
		EvidenceSHA256: vestigium.DigestString("over-cap"),
		Author:         "bench",
		Confidence:     0.9,
		Expiry:         exp,
	}, t0); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("Add at cap+1 err = %v, want ErrInvalidInput", err)
	}
	if gCap.Len() != capClaims {
		t.Fatalf("gCap.Len() after cap+1 rejection = %d, want %d", gCap.Len(), capClaims)
	}
	if _, exists := gCap.Get("overflow-4097"); exists {
		t.Fatalf("overflow-4097 should not exist after cap+1 rejection")
	}

	// Save & Load round-trip at cap = 4096.
	graphPath := filepath.Join(t.TempDir(), "cap4096.json")
	if err := vestigium.Save(graphPath, gCap); err != nil {
		t.Fatalf("Save at cap=%d: %v", capClaims, err)
	}
	loaded, err := vestigium.Load(graphPath)
	if err != nil {
		t.Fatalf("Load at cap=%d: %v", capClaims, err)
	}
	if loaded.Len() != capClaims {
		t.Fatalf("loaded.Len() = %d, want %d", loaded.Len(), capClaims)
	}

	// cap + 1 via full-graph Add path (immediately after Load, cleanSize != len) must also fail closed.
	if _, err := loaded.Add(vestigium.ClaimInput{
		ID:             "overflow-after-load",
		Statement:      "over cap after load",
		EvidenceSHA256: vestigium.DigestString("over-cap-load"),
		Author:         "bench",
		Confidence:     0.9,
		Expiry:         exp,
	}, t0); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("Add after Load at cap+1 err = %v, want ErrInvalidInput", err)
	}
	if loaded.Len() != capClaims {
		t.Fatalf("loaded.Len() after cap+1 = %d, want %d", loaded.Len(), capClaims)
	}

	// UnmarshalJSONGraph with cap + 1 (4097 claims) must fail closed.
	rawCap, err := vestigium.MarshalJSONGraph(gCap)
	if err != nil {
		t.Fatalf("MarshalJSONGraph at cap: %v", err)
	}
	var pg vestigium.PersistedGraph
	if err := json.Unmarshal(rawCap, &pg); err != nil {
		t.Fatalf("unmarshal cap JSON: %v", err)
	}
	extra := pg.Claims[0]
	extra.ID = "persisted-overflow-4097"
	extra.Dependencies = []string{}
	extra.DependencySnapshots = nil
	pg.Claims = append(pg.Claims, extra)
	overJSON, err := json.Marshal(pg)
	if err != nil {
		t.Fatalf("marshal cap+1 JSON: %v", err)
	}
	if _, err := vestigium.UnmarshalJSONGraph(overJSON); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("UnmarshalJSONGraph at cap+1 err = %v, want ErrInvalidInput", err)
	}

	// Full operations at cap = 4096: Revise, SummaryAt, RevalidationQueue, Provenance, RevokeClaim, BuildReproPlan.
	revCap, err := loaded.Revise(vestigium.ClaimRevision{
		ID:             rootsCap[0],
		EvidenceSHA256: &newEv,
	}, revAt)
	if err != nil {
		t.Fatalf("Revise at cap=4096: %v", err)
	}
	// Under root-00: 9 L1 + 30 L2 + (3696/10 -> 370 L3: indices 0,10,...,3690 -> 370) = 409 dependents.
	if len(revCap.InvalidatedDependents) != 409 {
		t.Fatalf("cap=4096 invalidated dependents = %d, want 409", len(revCap.InvalidatedDependents))
	}
	sumCap, err := loaded.SummaryAt(revAt)
	if err != nil {
		t.Fatalf("SummaryAt at cap=4096: %v", err)
	}
	if len(sumCap) != capClaims {
		t.Fatalf("SummaryAt len = %d, want %d", len(sumCap), capClaims)
	}
	prov, err := loaded.Provenance("l3-0000", revAt)
	if err != nil {
		t.Fatalf("Provenance at cap=4096: %v", err)
	}
	if prov.Depth != 3 || len(prov.Ancestors) != 3 || len(prov.Edges) != 3 || !prov.Stale {
		t.Fatalf("unexpected provenance at cap=4096: depth=%d anc=%d edges=%d stale=%v", prov.Depth, len(prov.Ancestors), len(prov.Edges), prov.Stale)
	}
	rp, err := loaded.BuildReproPlan(revAt, vestigium.ReproPlanOptions{})
	if err != nil {
		t.Fatalf("BuildReproPlan at cap=4096: %v", err)
	}
	if rp.TotalClaims != capClaims || rp.AffectedCount != 409 || len(rp.UnaffectedClaims) != capClaims-409 {
		t.Fatalf("BuildReproPlan at cap=4096: total=%d affected=%d unaffected=%d", rp.TotalClaims, rp.AffectedCount, len(rp.UnaffectedClaims))
	}
	revk, err := loaded.RevokeClaim(rootsCap[1], "compromised", "ref-1", revAt.Add(time.Minute))
	if err != nil {
		t.Fatalf("RevokeClaim at cap=4096: %v", err)
	}
	if len(revk.RevokedClaims) != 1 || revk.RevokedClaims[0] != rootsCap[1] || len(revk.InvalidatedDependents) != 409 {
		t.Fatalf("unexpected RevokeClaim at cap=4096: revoked=%v invalidated=%d", revk.RevokedClaims, len(revk.InvalidatedDependents))
	}
}

func TestAddDeltaParityWithFullAddAndStaleInheritance(t *testing.T) {
	t0 := mustTime(t, "2030-01-01T10:00:00Z")
	t1 := t0.Add(time.Minute)
	t2 := t0.Add(2 * time.Minute)
	exp := t0.Add(24 * time.Hour)

	// Build graph via delta Add, revoke upstream, then add child depending on revoked claim.
	gDelta := vestigium.New()
	if _, err := gDelta.Add(vestigium.ClaimInput{
		ID:             "root",
		Statement:      "root",
		EvidenceSHA256: vestigium.DigestString("root"),
		Author:         "alice",
		Confidence:     0.9,
		Expiry:         exp,
	}, t0); err != nil {
		t.Fatalf("add root: %v", err)
	}
	if _, err := gDelta.RevokeClaim("root", "key leaked", "rev-01", t1); err != nil {
		t.Fatalf("revoke root: %v", err)
	}
	childDelta, err := gDelta.Add(vestigium.ClaimInput{
		ID:             "child",
		Statement:      "child",
		EvidenceSHA256: vestigium.DigestString("child"),
		Author:         "bob",
		Dependencies:   []string{"root"},
		Confidence:     0.8,
		Expiry:         exp,
	}, t2)
	if err != nil {
		t.Fatalf("add child (delta): %v", err)
	}

	// Build identical pre-child graph via UnmarshalJSONGraph so Add takes the full TryAddClaim path.
	gBase := vestigium.New()
	_, _ = gBase.Add(vestigium.ClaimInput{
		ID:             "root",
		Statement:      "root",
		EvidenceSHA256: vestigium.DigestString("root"),
		Author:         "alice",
		Confidence:     0.9,
		Expiry:         exp,
	}, t0)
	_, _ = gBase.RevokeClaim("root", "key leaked", "rev-01", t1)
	rawBase, err := vestigium.MarshalJSONGraph(gBase)
	if err != nil {
		t.Fatalf("marshal base: %v", err)
	}
	gFull, err := vestigium.UnmarshalJSONGraph(rawBase)
	if err != nil {
		t.Fatalf("unmarshal base: %v", err)
	}
	childFull, err := gFull.Add(vestigium.ClaimInput{
		ID:             "child",
		Statement:      "child",
		EvidenceSHA256: vestigium.DigestString("child"),
		Author:         "bob",
		Dependencies:   []string{"root"},
		Confidence:     0.8,
		Expiry:         exp,
	}, t2)
	if err != nil {
		t.Fatalf("add child (full): %v", err)
	}

	if !childDelta.Stale || !childFull.Stale {
		t.Fatalf("expected both children stale: delta=%v full=%v", childDelta.Stale, childFull.Stale)
	}
	if len(childDelta.StaleReasons) != 1 || childDelta.StaleReasons[0].Kind != vestigium.ReasonUpstreamRevoked {
		t.Fatalf("unexpected delta child reasons: %+v", childDelta.StaleReasons)
	}
	if !slices.Equal(childDelta.StaleReasons, childFull.StaleReasons) {
		t.Fatalf("delta vs full reasons mismatch:\ndelta=%+v\nfull=%+v", childDelta.StaleReasons, childFull.StaleReasons)
	}

	// Verify Add after externally tampered Load recomputes staleness across existing claims.
	gTamper := vestigium.New()
	_, _ = gTamper.Add(vestigium.ClaimInput{ID: "a", EvidenceSHA256: vestigium.DigestString("a1"), Author: "u", Confidence: 0.9, Expiry: exp}, t0)
	_, _ = gTamper.Add(vestigium.ClaimInput{ID: "b", EvidenceSHA256: vestigium.DigestString("b1"), Author: "u", Dependencies: []string{"a"}, Confidence: 0.9, Expiry: exp}, t0)
	rawT, _ := vestigium.MarshalJSONGraph(gTamper)
	tampered := strings.Replace(string(rawT), vestigium.DigestString("a1"), vestigium.DigestString("a2"), 1)
	gLoaded, err := vestigium.UnmarshalJSONGraph([]byte(tampered))
	if err != nil {
		t.Fatalf("unmarshal tampered: %v", err)
	}
	cAdded, err := gLoaded.Add(vestigium.ClaimInput{ID: "c", EvidenceSHA256: vestigium.DigestString("c1"), Author: "u", Dependencies: []string{"b"}, Confidence: 0.9, Expiry: exp}, t1)
	if err != nil {
		t.Fatalf("add c after tampered load: %v", err)
	}
	if !cAdded.Stale || len(cAdded.StaleReasons) == 0 || cAdded.StaleReasons[0].SourceID != "a" {
		t.Fatalf("expected c to inherit staleness from tampered a via b, got %+v", cAdded.StaleReasons)
	}
}

func TestUTF8PreservationInLowercasedFields(t *testing.T) {
	t0 := mustTime(t, "2030-01-01T10:00:00Z")
	exp := t0.Add(24 * time.Hour)
	sha := vestigium.DigestString("utf8-ev")

	g := vestigium.New()
	added, err := g.Add(vestigium.ClaimInput{
		ID:                 "utf8-claim",
		Statement:          "Catēna — Café résumé 日本語",
		EvidenceSHA256:     sha,
		Author:             "Émile—Author",
		Confidence:         0.9,
		Expiry:             exp,
		VerificationMethod: "Speculum—Café",
		ComponentKind:      "Artifact—É",
	}, t0)
	if err != nil {
		t.Fatalf("Add UTF-8 claim: %v", err)
	}
	if added.VerificationMethod != "speculum—café" {
		t.Fatalf("VerificationMethod = %q, want %q", added.VerificationMethod, "speculum—café")
	}
	if added.ComponentKind != "artifact—É" {
		t.Fatalf("ComponentKind = %q, want %q", added.ComponentKind, "artifact—É")
	}
	if added.Statement != "Catēna — Café résumé 日本語" {
		t.Fatalf("Statement = %q, want non-ASCII preserved", added.Statement)
	}

	newMethod := "Hermetic—Über"
	newKind := "Model—Ω"
	rev, err := g.Revise(vestigium.ClaimRevision{
		ID:                 "utf8-claim",
		VerificationMethod: &newMethod,
		ComponentKind:      &newKind,
	}, t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("Revise UTF-8 claim: %v", err)
	}
	if rev.Claim.VerificationMethod != "hermetic—Über" {
		t.Fatalf("revised VerificationMethod = %q, want %q", rev.Claim.VerificationMethod, "hermetic—Über")
	}
	if rev.Claim.ComponentKind != "model—Ω" {
		t.Fatalf("revised ComponentKind = %q, want %q", rev.Claim.ComponentKind, "model—Ω")
	}
}

func TestEmitgoStringListValidatorBounds(t *testing.T) {
	t0 := mustTime(t, "2030-01-01T10:00:00Z")
	exp := t0.Add(24 * time.Hour)
	sha := vestigium.DigestString("bounds")

	g := vestigium.New()
	// Add 129 valid root claims to test dependencies list cap (128 vs 129).
	depIDs := make([]string, 129)
	for i := 0; i < 129; i++ {
		depIDs[i] = fmt.Sprintf("dep-%03d", i)
		if _, err := g.Add(vestigium.ClaimInput{
			ID:             depIDs[i],
			EvidenceSHA256: sha,
			Author:         "u",
			Confidence:     0.9,
			Expiry:         exp,
		}, t0); err != nil {
			t.Fatalf("add %s: %v", depIDs[i], err)
		}
	}

	// Dependencies at exact cap = 128 must pass.
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "fanin-128",
		EvidenceSHA256: sha,
		Author:         "u",
		Dependencies:   depIDs[:128],
		Confidence:     0.9,
		Expiry:         exp,
	}, t0); err != nil {
		t.Fatalf("Add with 128 deps: %v", err)
	}
	// Dependencies at cap + 1 = 129 must fail closed.
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "fanin-129",
		EvidenceSHA256: sha,
		Author:         "u",
		Dependencies:   depIDs,
		Confidence:     0.9,
		Expiry:         exp,
	}, t0); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("Add with 129 deps err = %v, want ErrInvalidInput", err)
	}

	// component_kinds (Seq<Utf8<0, 64>, 0, 64>): exact 64-byte item passes, 65-byte item fails; 64 items passes, 65 items fails.
	kind64 := strings.Repeat("k", 64)
	kind65 := strings.Repeat("k", 65)
	if _, err := g.BuildReproPlan(t0, vestigium.ReproPlanOptions{ComponentKinds: []string{kind64}}); err != nil {
		t.Fatalf("BuildReproPlan 64-byte kind: %v", err)
	}
	if _, err := g.BuildReproPlan(t0, vestigium.ReproPlanOptions{ComponentKinds: []string{kind65}}); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("BuildReproPlan 65-byte kind err = %v, want ErrInvalidInput", err)
	}
	kinds64 := make([]string, 64)
	for i := range kinds64 {
		kinds64[i] = fmt.Sprintf("kind-%02d", i)
	}
	if _, err := g.BuildReproPlan(t0, vestigium.ReproPlanOptions{ComponentKinds: kinds64}); err != nil {
		t.Fatalf("BuildReproPlan 64 kinds: %v", err)
	}
	kinds65 := append(slices.Clone(kinds64), "kind-64")
	if _, err := g.BuildReproPlan(t0, vestigium.ReproPlanOptions{ComponentKinds: kinds65}); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("BuildReproPlan 65 kinds err = %v, want ErrInvalidInput", err)
	}

	// target_ids (Seq<Utf8<0, 256>, 0, 128>): exact 256-byte item passes list validator (reaches ErrClaimNotFound), 257-byte fails validator (ErrInvalidInput).
	id256 := strings.Repeat("t", 256)
	id257 := strings.Repeat("t", 257)
	if _, err := g.BuildReproPlan(t0, vestigium.ReproPlanOptions{TargetIDs: []string{id256}}); !errors.Is(err, vestigium.ErrClaimNotFound) {
		t.Fatalf("BuildReproPlan 256-byte target_id err = %v, want ErrClaimNotFound (must pass list validator)", err)
	}
	if _, err := g.BuildReproPlan(t0, vestigium.ReproPlanOptions{TargetIDs: []string{id257}}); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("BuildReproPlan 257-byte target_id err = %v, want ErrInvalidInput", err)
	}
	if _, err := g.BuildReproPlan(t0, vestigium.ReproPlanOptions{TargetIDs: depIDs[:128]}); err != nil {
		t.Fatalf("BuildReproPlan 128 target_ids: %v", err)
	}
	if _, err := g.BuildReproPlan(t0, vestigium.ReproPlanOptions{TargetIDs: depIDs}); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("BuildReproPlan 129 target_ids err = %v, want ErrInvalidInput", err)
	}

	// NaN and Inf confidence rejected cleanly.
	for _, badConf := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.001, 1.001} {
		if _, err := g.Add(vestigium.ClaimInput{
			ID:             "bad-conf",
			EvidenceSHA256: sha,
			Author:         "u",
			Confidence:     badConf,
			Expiry:         exp,
		}, t0); !errors.Is(err, vestigium.ErrInvalidInput) {
			t.Fatalf("Add(conf=%v) err = %v, want ErrInvalidInput", badConf, err)
		}
	}
}

func TestDeepChainAndCycleAndProvenanceEdgeCap(t *testing.T) {
	t0 := mustTime(t, "2030-01-01T10:00:00Z")
	exp := t0.Add(24 * time.Hour)
	sha := vestigium.DigestString("chain")

	// 1. 256-node deep chain: verify depth 0..255 and cycle rejection at depth 255 -> 0.
	gChain := vestigium.New()
	for i := 0; i < 256; i++ {
		var deps []string
		if i > 0 {
			deps = []string{fmt.Sprintf("n-%03d", i-1)}
		}
		if _, err := gChain.Add(vestigium.ClaimInput{
			ID:             fmt.Sprintf("n-%03d", i),
			EvidenceSHA256: sha,
			Author:         "u",
			Dependencies:   deps,
			Confidence:     0.9,
			Expiry:         exp,
		}, t0); err != nil {
			t.Fatalf("add chain node %d: %v", i, err)
		}
	}
	provLeaf, err := gChain.Provenance("n-255", t0)
	if err != nil {
		t.Fatalf("Provenance deep leaf: %v", err)
	}
	if provLeaf.Depth != 255 || len(provLeaf.Ancestors) != 255 || len(provLeaf.Edges) != 255 {
		t.Fatalf("deep chain provenance = depth:%d anc:%d edges:%d, want 255/255/255", provLeaf.Depth, len(provLeaf.Ancestors), len(provLeaf.Edges))
	}
	cycDeps := []string{"n-255"}
	if _, err := gChain.Revise(vestigium.ClaimRevision{ID: "n-000", Dependencies: &cycDeps}, t0.Add(time.Minute)); !errors.Is(err, vestigium.ErrCycle) {
		t.Fatalf("expected ErrCycle on 256-node cycle, got %v", err)
	}
	n0, _ := gChain.Get("n-000")
	if n0.Revision != 1 || len(n0.Dependencies) != 0 {
		t.Fatalf("failed cycle revise mutated n-000: %+v", n0)
	}

	// 2. Provenance edge cap = 16,384: under cap succeeds, over cap fails closed (no silent truncation).
	gDense := vestigium.New()
	ids := make([]string, 0, 200)
	// Node i depends on previous min(i, 128) nodes.
	// At i=191 (192 nodes): edges = 128*127/2 + 64*128 = 8128 + 8192 = 16,320 <= 16,384 (PASS).
	// At i=192 (193 nodes): edges = 16,320 + 128 = 16,448 > 16,384 (FAIL CLOSED).
	for i := 0; i < 192; i++ {
		id := fmt.Sprintf("d-%03d", i)
		start := max(0, i-128)
		if _, err := gDense.Add(vestigium.ClaimInput{
			ID:             id,
			EvidenceSHA256: sha,
			Author:         "u",
			Dependencies:   slices.Clone(ids[start:i]),
			Confidence:     0.9,
			Expiry:         exp,
		}, t0); err != nil {
			t.Fatalf("add dense node %d: %v", i, err)
		}
		ids = append(ids, id)
	}
	provOK, err := gDense.Provenance("d-191", t0)
	if err != nil {
		t.Fatalf("Provenance with 16320 edges: %v", err)
	}
	if len(provOK.Edges) != 16320 {
		t.Fatalf("provOK.Edges = %d, want 16320", len(provOK.Edges))
	}
	if _, err := gDense.Add(vestigium.ClaimInput{
		ID:             "d-192",
		EvidenceSHA256: sha,
		Author:         "u",
		Dependencies:   slices.Clone(ids[192-128 : 192]),
		Confidence:     0.9,
		Expiry:         exp,
	}, t0); err != nil {
		t.Fatalf("add d-192: %v", err)
	}
	if _, err := gDense.Provenance("d-192", t0); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("Provenance with 16448 edges (>16384) err = %v, want ErrInvalidInput", err)
	}
}

func FuzzGraphUTF8LowerParity(f *testing.F) {
	f.Add("Speculum—Café", "Artifact—É")
	f.Add("HERMETIC", "MODEL")
	f.Add("catēna-日本語-🚀", "ReCiPe—Über")
	f.Add("   MixedCase   ", "  CAPS  ")

	t0 := time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)
	exp := t0.Add(24 * time.Hour)
	sha := vestigium.DigestString("fuzz")

	asciiLowerRef := func(s string) string {
		b := []byte(strings.TrimSpace(s))
		for i, c := range b {
			if c >= 'A' && c <= 'Z' {
				b[i] = c + ('a' - 'A')
			}
		}
		return string(b)
	}

	f.Fuzz(func(t *testing.T, method, kind string) {
		if !utf8.ValidString(method) || !utf8.ValidString(kind) {
			return
		}
		tm := strings.TrimSpace(method)
		tk := strings.TrimSpace(kind)
		hasCtrl := func(s string) bool {
			for i := 0; i < len(s); i++ {
				if s[i] < 32 || s[i] == 127 {
					return true
				}
			}
			return false
		}
		if len(tm) > 64 || len(tk) > 64 || hasCtrl(tm) || hasCtrl(tk) {
			return
		}
		g := vestigium.New()
		c, err := g.Add(vestigium.ClaimInput{
			ID:                 "fuzz-1",
			EvidenceSHA256:     sha,
			Author:             "fuzzer",
			Confidence:         0.5,
			Expiry:             exp,
			VerificationMethod: method,
			ComponentKind:      kind,
		}, t0)
		if err != nil {
			t.Fatalf("unexpected Add error for valid inputs (%q, %q): %v", method, kind, err)
		}
		if c.VerificationMethod != asciiLowerRef(method) {
			t.Fatalf("VerificationMethod(%q) = %q, want %q", method, c.VerificationMethod, asciiLowerRef(method))
		}
		if c.ComponentKind != asciiLowerRef(kind) {
			t.Fatalf("ComponentKind(%q) = %q, want %q", kind, c.ComponentKind, asciiLowerRef(kind))
		}
	})
}
