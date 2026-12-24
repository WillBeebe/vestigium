package vestigium

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/vestigium/internal/farigraph"
)

// Graph stores an acyclic, evidence-backed claim memory graph.
type Graph struct {
	claims    map[string]Claim
	cleanSize int
}

// New creates an empty Graph.
func New() *Graph {
	return &Graph{
		claims:    make(map[string]Claim),
		cleanSize: 0,
	}
}

// Len returns the number of claims in the graph.
func (g *Graph) Len() int {
	return len(g.claims)
}

// Clone returns a deep copy of the graph.
func (g *Graph) Clone() *Graph {
	out := New()
	for id, c := range g.claims {
		out.claims[id] = cloneClaim(c)
	}
	out.cleanSize = g.cleanSize
	return out
}

// Get returns a copy of the claim with the given ID, if present.
func (g *Graph) Get(id string) (Claim, bool) {
	c, ok := g.claims[id]
	if !ok {
		return Claim{}, false
	}
	return cloneClaim(c), true
}

// List returns copies of all claims sorted ascending by ID.
func (g *Graph) List() []Claim {
	ids := g.sortedIDs()
	out := make([]Claim, 0, len(ids))
	for _, id := range ids {
		out = append(out, cloneClaim(g.claims[id]))
	}
	return out
}

// Add validates and inserts a new claim into the graph.
func (g *Graph) Add(in ClaimInput, now time.Time) (Claim, error) {
	sec, nsec, zero, rfc := splitTime(now)
	fariIn := farigraph.ClaimInputRecord{
		Id:                  in.ID,
		Statement:           in.Statement,
		EvidenceSha256:      in.EvidenceSHA256,
		Author:              in.Author,
		Dependencies:        nonNilStrs(in.Dependencies),
		Confidence:          in.Confidence,
		ExpirySec:           in.Expiry.UTC().Unix(),
		ExpiryNsec:          int64(in.Expiry.UTC().Nanosecond()),
		ExpiryZero:          in.Expiry.IsZero(),
		ExpiryRfc3339:       formatRFCOrEmpty(in.Expiry),
		CapsuleSha256:       in.CapsuleSHA256,
		Verdict:             in.Verdict,
		VerificationMethod:  in.VerificationMethod,
		Revoked:             in.Revoked,
		RevocationRef:       in.RevocationRef,
		RevocationReason:    in.RevocationReason,
		RevokedSec:          in.RevokedAt.UTC().Unix(),
		RevokedNsec:         int64(in.RevokedAt.UTC().Nanosecond()),
		RevokedZero:         in.RevokedAt.IsZero(),
		ComponentKind:       in.ComponentKind,
		SignerId:            in.SignerID,
		SignerEd25519Sha256: in.SignerEd25519SHA256,
		SourceRevision:      in.SourceRevision,
		RecipeDigest:        in.RecipeDigest,
	}
	if g.cleanSize == len(g.claims) {
		_, idExists := g.claims[in.ID]
		res, err := farigraph.TryAddClaimDelta(
			uint64(len(g.claims)),
			idExists,
			directDepRecords(g, in.Dependencies),
			fariIn,
			sec, nsec, zero, rfc,
		)
		if err != nil {
			return Claim{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if !res.Ok {
			return Claim{}, mapFariReasonErr(res.Reason, res.Message)
		}
		added := claimFromFariRecord(res.Claim)
		g.claims[added.ID] = added
		g.cleanSize = len(g.claims)
		return cloneClaim(added), nil
	}
	res, err := farigraph.TryAddClaim(claimsToFariRecords(g), fariIn, sec, nsec, zero, rfc)
	if err != nil {
		return Claim{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !res.Ok {
		return Claim{}, mapFariReasonErr(res.Reason, res.Message)
	}
	installFariClaims(g, res.Claims)
	return claimFromFariRecord(res.Claim), nil
}

// Revise updates an existing claim (or revalidates it against current upstream
// revisions), rejects cycles and invalid inputs without mutating the graph, and
// transitively marks downstream dependents stale.
func (g *Graph) Revise(rev ClaimRevision, now time.Time) (ReviseResult, error) {
	sec, nsec, zero, rfc := splitTime(now)
	fariRev := farigraph.ClaimRevisionRecord{Id: rev.ID}
	if rev.Statement != nil {
		fariRev.HasStatement = true
		fariRev.Statement = *rev.Statement
	}
	if rev.EvidenceSHA256 != nil {
		fariRev.HasEvidenceSha256 = true
		fariRev.EvidenceSha256 = *rev.EvidenceSHA256
	}
	if rev.Author != nil {
		fariRev.HasAuthor = true
		fariRev.Author = *rev.Author
	}
	if rev.Dependencies != nil {
		fariRev.HasDependencies = true
		fariRev.Dependencies = nonNilStrs(*rev.Dependencies)
	}
	if rev.Confidence != nil {
		fariRev.HasConfidence = true
		fariRev.Confidence = *rev.Confidence
	}
	if rev.Expiry != nil {
		fariRev.HasExpiry = true
		fariRev.ExpirySec = rev.Expiry.UTC().Unix()
		fariRev.ExpiryNsec = int64(rev.Expiry.UTC().Nanosecond())
		fariRev.ExpiryZero = rev.Expiry.IsZero()
		fariRev.ExpiryRfc3339 = formatRFCOrEmpty(*rev.Expiry)
	}
	if rev.CapsuleSHA256 != nil {
		fariRev.HasCapsuleSha256 = true
		fariRev.CapsuleSha256 = *rev.CapsuleSHA256
	}
	if rev.Verdict != nil {
		fariRev.HasVerdict = true
		fariRev.Verdict = *rev.Verdict
	}
	if rev.VerificationMethod != nil {
		fariRev.HasVerificationMethod = true
		fariRev.VerificationMethod = *rev.VerificationMethod
	}
	if rev.RevocationRef != nil {
		fariRev.HasRevocationRef = true
		fariRev.RevocationRef = *rev.RevocationRef
	}
	if rev.RevocationReason != nil {
		fariRev.HasRevocationReason = true
		fariRev.RevocationReason = *rev.RevocationReason
	}
	if rev.Revoked != nil {
		fariRev.HasRevoked = true
		fariRev.Revoked = *rev.Revoked
	}
	if rev.RevokedAt != nil {
		fariRev.HasRevokedAt = true
		fariRev.RevokedSec = rev.RevokedAt.UTC().Unix()
		fariRev.RevokedNsec = int64(rev.RevokedAt.UTC().Nanosecond())
		fariRev.RevokedZero = rev.RevokedAt.IsZero()
	}
	if rev.ComponentKind != nil {
		fariRev.HasComponentKind = true
		fariRev.ComponentKind = *rev.ComponentKind
	}
	if rev.SignerID != nil {
		fariRev.HasSignerId = true
		fariRev.SignerId = *rev.SignerID
	}
	if rev.SignerEd25519SHA256 != nil {
		fariRev.HasSignerEd25519Sha256 = true
		fariRev.SignerEd25519Sha256 = *rev.SignerEd25519SHA256
	}
	if rev.SourceRevision != nil {
		fariRev.HasSourceRevision = true
		fariRev.SourceRevision = *rev.SourceRevision
	}
	if rev.RecipeDigest != nil {
		fariRev.HasRecipeDigest = true
		fariRev.RecipeDigest = *rev.RecipeDigest
	}

	res, err := farigraph.TryReviseClaim(claimsToFariRecords(g), fariRev, sec, nsec, zero, rfc)
	if err != nil {
		return ReviseResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !res.Ok {
		return ReviseResult{}, mapFariReasonErr(res.Reason, res.Message)
	}
	installFariClaims(g, res.Claims)
	return ReviseResult{
		Claim:                 claimFromFariRecord(res.Claim),
		PreviousRevision:      res.PreviousRevision,
		PreviousEvidence:      res.PreviousEvidence,
		InvalidatedDependents: nonNilStrs(res.InvalidatedDependents),
	}, nil
}

// Validate checks every structural invariant of the graph: valid claim fields,
// existing dependency references, no duplicates, and no dependency cycles.
func (g *Graph) Validate() error {
	for _, id := range g.sortedIDs() {
		if g.claims[id].ID != id {
			return fmt.Errorf("%w: map key %q does not match claim id %q", ErrCorruptGraph, id, g.claims[id].ID)
		}
	}
	res, err := farigraph.TryValidateGraph(claimsToFariRecords(g))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !res.Ok {
		return mapFariReasonErr(res.Reason, res.Message)
	}
	return nil
}

// RevalidationQueue returns all claims that are stale at explicit timestamp now,
// sorted in deterministic topological revalidation order: upstream depth asc,
// then expiry asc, then claim ID asc.
func (g *Graph) RevalidationQueue(now time.Time) ([]RevalidationItem, error) {
	sec, nsec, zero, _ := splitTime(now)
	res, err := farigraph.TryEvaluateAt(claimsToFariRecords(g), sec, nsec, zero)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !res.Ok {
		return nil, mapFariReasonErr(res.Reason, res.Message)
	}
	queue := make([]RevalidationItem, 0, len(res.StaleOrdered))
	for i, ev := range res.StaleOrdered {
		c := g.claims[ev.ClaimId]
		queue = append(queue, RevalidationItem{
			Priority:             i + 1,
			ClaimID:              c.ID,
			Depth:                int(ev.Depth),
			Revision:             c.Revision,
			Author:               c.Author,
			Confidence:           c.Confidence,
			Expiry:               c.Expiry.UTC(),
			Expired:              ev.Expired,
			Revoked:              ev.Revoked,
			Verdict:              c.Verdict,
			VerificationMethod:   c.VerificationMethod,
			ComponentKind:        c.ComponentKind,
			CapsuleSHA256:        c.CapsuleSHA256,
			RevocationRef:        c.RevocationRef,
			Reasons:              reasonsFromFari(ev.Reasons),
			BlockingDependencies: nonNilStrs(ev.BlockingDependencies),
		})
	}
	return queue, nil
}

// StaleAt returns detailed statuses for all stale claims at explicit time now,
// ordered identically to RevalidationQueue.
func (g *Graph) StaleAt(now time.Time) ([]ClaimStatus, error) {
	sec, nsec, zero, _ := splitTime(now)
	res, err := farigraph.TryEvaluateAt(claimsToFariRecords(g), sec, nsec, zero)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !res.Ok {
		return nil, mapFariReasonErr(res.Reason, res.Message)
	}
	return g.evalsToStatuses(res.StaleOrdered), nil
}

// SummaryAt returns evaluated statuses for every claim in the graph at now,
// sorted ascending by claim ID.
func (g *Graph) SummaryAt(now time.Time) ([]ClaimStatus, error) {
	sec, nsec, zero, _ := splitTime(now)
	res, err := farigraph.TryEvaluateAt(claimsToFariRecords(g), sec, nsec, zero)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !res.Ok {
		return nil, mapFariReasonErr(res.Reason, res.Message)
	}
	return g.evalsToStatuses(res.SummaryOrdered), nil
}

func (g *Graph) evalsToStatuses(evs []farigraph.EvaluatedClaimRecord) []ClaimStatus {
	out := make([]ClaimStatus, 0, len(evs))
	for _, ev := range evs {
		out = append(out, ClaimStatus{
			Claim:        cloneClaim(g.claims[ev.ClaimId]),
			Depth:        int(ev.Depth),
			Stale:        ev.Stale,
			Expired:      ev.Expired,
			Revoked:      ev.Revoked,
			StaleReasons: reasonsFromFari(ev.Reasons),
		})
	}
	return out
}

// Provenance inspects the full upstream lineage, dependency snapshots,
// staleness causes, and downstream dependents of id at explicit time now.
func (g *Graph) Provenance(id string, now time.Time) (ProvenanceReport, error) {
	sec, nsec, zero, _ := splitTime(now)
	res, err := farigraph.TryComputeProvenance(claimsToFariRecords(g), id, sec, nsec, zero)
	if err != nil {
		return ProvenanceReport{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !res.Ok {
		return ProvenanceReport{}, mapFariReasonErr(res.Reason, res.Message)
	}
	target := g.claims[id]
	ancestors := make([]ProvenanceNode, 0, len(res.Ancestors))
	for _, a := range res.Ancestors {
		ac := g.claims[a.ClaimId]
		ancestors = append(ancestors, ProvenanceNode{
			ID:                     ac.ID,
			Statement:              ac.Statement,
			Revision:               ac.Revision,
			EvidenceSHA256:         ac.EvidenceSHA256,
			Author:                 ac.Author,
			Confidence:             ac.Confidence,
			Expiry:                 ac.Expiry.UTC(),
			Depth:                  int(a.Depth),
			Stale:                  a.Stale,
			Expired:                a.Expired,
			Revoked:                a.Revoked,
			Verdict:                ac.Verdict,
			VerificationMethod:     ac.VerificationMethod,
			ComponentKind:          ac.ComponentKind,
			CapsuleSHA256:          ac.CapsuleSHA256,
			RevocationRef:          ac.RevocationRef,
			StaleReasons:           reasonsFromFari(a.Reasons),
			Dependencies:           slices.Clone(ac.Dependencies),
			SnapshotRevision:       a.SnapshotRevision,
			SnapshotEvidenceSHA256: a.SnapshotEvidenceSha256,
		})
	}
	edges := make([]Edge, 0, len(res.Edges))
	for _, e := range res.Edges {
		edges = append(edges, Edge{From: e.FromId, To: e.ToId})
	}
	return ProvenanceReport{
		Claim:              cloneClaim(target),
		EvaluatedAt:        now.UTC(),
		Depth:              int(res.Target.Depth),
		Stale:              res.Target.Stale,
		Expired:            res.Target.Expired,
		Revoked:            res.Target.Revoked,
		StaleReasons:       reasonsFromFari(res.Target.Reasons),
		DirectDependencies: nonNilStrs(res.DirectDependencies),
		DirectDependents:   nonNilStrs(res.DirectDependents),
		Ancestors:          ancestors,
		Dependents:         nonNilStrs(res.Dependents),
		Edges:              edges,
	}, nil
}

// RevokeClaim marks a single claim revoked and transitively marks all downstream
// dependents stale with ReasonUpstreamRevoked.
func (g *Graph) RevokeClaim(id, reason, ref string, now time.Time) (RevokeResult, error) {
	sec, nsec, zero, _ := splitTime(now)
	res, err := farigraph.TryRevokeClaim(claimsToFariRecords(g), id, reason, ref, sec, nsec, zero)
	return g.finishRevoke(res, err, now)
}

// RevokeIdentity revokes every claim bound to the given signing identity
// (matching signer_id, signer_ed25519_sha256, author, or identity-claim
// evidence digest) and transitively invalidates all downstream dependents.
func (g *Graph) RevokeIdentity(identity, reason, ref string, now time.Time) (RevokeResult, error) {
	sec, nsec, zero, _ := splitTime(now)
	res, err := farigraph.TryRevokeIdentity(claimsToFariRecords(g), identity, reason, ref, sec, nsec, zero)
	return g.finishRevoke(res, err, now)
}

func (g *Graph) finishRevoke(res farigraph.RevokeOutcome, err error, now time.Time) (RevokeResult, error) {
	if err != nil {
		return RevokeResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !res.Ok {
		return RevokeResult{}, mapFariReasonErr(res.Reason, res.Message)
	}
	installFariClaims(g, res.Claims)
	return RevokeResult{
		TargetKind:            res.TargetKind,
		TargetValue:           res.TargetValue,
		RevokedClaims:         nonNilStrs(res.RevokedClaims),
		InvalidatedDependents: nonNilStrs(res.InvalidatedDependents),
		RevocationRef:         res.RevocationRef,
		Reason:                res.RevocationReason,
		EffectiveAt:           now.UTC(),
	}, nil
}

func (g *Graph) sortedIDs() []string {
	ids := make([]string, 0, len(g.claims))
	for id := range g.claims {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func splitTime(t time.Time) (int64, int64, bool, string) {
	if t.IsZero() {
		return 0, 0, true, ""
	}
	u := t.UTC()
	return u.Unix(), int64(u.Nanosecond()), false, u.Format(time.RFC3339Nano)
}

func formatRFCOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func nonNilStrs(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return slices.Clone(xs)
}

func claimToFariRecord(c Claim) farigraph.ClaimRecord {
	snaps := make([]farigraph.DepSnapRecord, 0, len(c.DependencySnapshots))
	for k, sn := range c.DependencySnapshots {
		snaps = append(snaps, farigraph.DepSnapRecord{
			DepId:          k,
			Revision:       sn.Revision,
			EvidenceSha256: sn.EvidenceSHA256,
		})
	}
	reasons := make([]farigraph.StaleReasonRecord, 0, len(c.StaleReasons))
	for _, r := range c.StaleReasons {
		reasons = append(reasons, farigraph.StaleReasonRecord{
			Kind:     string(r.Kind),
			SourceId: r.SourceID,
			ViaId:    r.ViaID,
			Detail:   r.Detail,
		})
	}
	return farigraph.ClaimRecord{
		Id:                  c.ID,
		Statement:           c.Statement,
		EvidenceSha256:      c.EvidenceSHA256,
		Author:              c.Author,
		Dependencies:        nonNilStrs(c.Dependencies),
		DependencySnapshots: snaps,
		Confidence:          c.Confidence,
		ExpirySec:           c.Expiry.UTC().Unix(),
		ExpiryNsec:          int64(c.Expiry.UTC().Nanosecond()),
		ExpiryZero:          c.Expiry.IsZero(),
		ExpiryRfc3339:       formatRFCOrEmpty(c.Expiry),
		Revision:            c.Revision,
		CreatedSec:          c.CreatedAt.UTC().Unix(),
		CreatedNsec:         int64(c.CreatedAt.UTC().Nanosecond()),
		CreatedZero:         c.CreatedAt.IsZero(),
		CreatedRfc3339:      formatRFCOrEmpty(c.CreatedAt),
		UpdatedSec:          c.UpdatedAt.UTC().Unix(),
		UpdatedNsec:         int64(c.UpdatedAt.UTC().Nanosecond()),
		UpdatedZero:         c.UpdatedAt.IsZero(),
		Stale:               c.Stale,
		StaleReasons:        reasons,
		CapsuleSha256:       c.CapsuleSHA256,
		Verdict:             c.Verdict,
		VerificationMethod:  c.VerificationMethod,
		Revoked:             c.Revoked,
		RevocationRef:       c.RevocationRef,
		RevocationReason:    c.RevocationReason,
		RevokedSec:          c.RevokedAt.UTC().Unix(),
		RevokedNsec:         int64(c.RevokedAt.UTC().Nanosecond()),
		RevokedZero:         c.RevokedAt.IsZero(),
		ComponentKind:       c.ComponentKind,
		SignerId:            c.SignerID,
		SignerEd25519Sha256: c.SignerEd25519SHA256,
		SourceRevision:      c.SourceRevision,
		RecipeDigest:        c.RecipeDigest,
	}
}

func directDepRecords(g *Graph, deps []string) []farigraph.ClaimRecord {
	if len(deps) == 0 {
		return []farigraph.ClaimRecord{}
	}
	seen := make(map[string]struct{}, len(deps))
	out := make([]farigraph.ClaimRecord, 0, min(len(deps), 128))
	for _, depID := range deps {
		if len(out) >= 128 {
			break
		}
		if _, dup := seen[depID]; dup {
			continue
		}
		seen[depID] = struct{}{}
		if c, ok := g.claims[depID]; ok {
			out = append(out, claimToFariRecord(c))
		}
	}
	return out
}

func claimsToFariRecords(g *Graph) []farigraph.ClaimRecord {
	ids := g.sortedIDs()
	out := make([]farigraph.ClaimRecord, 0, len(ids))
	for _, id := range ids {
		out = append(out, claimToFariRecord(g.claims[id]))
	}
	return out
}

func claimFromFariRecord(r farigraph.ClaimRecord) Claim {
	var snaps map[string]DependencySnapshot
	if len(r.DependencySnapshots) > 0 {
		snaps = make(map[string]DependencySnapshot, len(r.DependencySnapshots))
		for _, sn := range r.DependencySnapshots {
			snaps[sn.DepId] = DependencySnapshot{
				Revision:       sn.Revision,
				EvidenceSHA256: sn.EvidenceSha256,
			}
		}
	}
	var expiry, created, updated, revokedAt time.Time
	if !r.ExpiryZero {
		expiry = time.Unix(r.ExpirySec, r.ExpiryNsec).UTC()
	}
	if !r.CreatedZero {
		created = time.Unix(r.CreatedSec, r.CreatedNsec).UTC()
	}
	if !r.UpdatedZero {
		updated = time.Unix(r.UpdatedSec, r.UpdatedNsec).UTC()
	}
	if !r.RevokedZero {
		revokedAt = time.Unix(r.RevokedSec, r.RevokedNsec).UTC()
	}
	return Claim{
		ID:                  r.Id,
		Statement:           r.Statement,
		EvidenceSHA256:      r.EvidenceSha256,
		Author:              r.Author,
		Dependencies:        nonNilStrs(r.Dependencies),
		DependencySnapshots: snaps,
		Confidence:          r.Confidence,
		Expiry:              expiry,
		Revision:            r.Revision,
		CreatedAt:           created,
		UpdatedAt:           updated,
		Stale:               r.Stale,
		StaleReasons:        reasonsFromFari(r.StaleReasons),
		CapsuleSHA256:       r.CapsuleSha256,
		Verdict:             r.Verdict,
		VerificationMethod:  r.VerificationMethod,
		Revoked:             r.Revoked,
		RevocationRef:       r.RevocationRef,
		RevocationReason:    r.RevocationReason,
		RevokedAt:           revokedAt,
		ComponentKind:       r.ComponentKind,
		SignerID:            r.SignerId,
		SignerEd25519SHA256: r.SignerEd25519Sha256,
		SourceRevision:      r.SourceRevision,
		RecipeDigest:        r.RecipeDigest,
	}
}

func installFariClaims(g *Graph, recs []farigraph.ClaimRecord) {
	m := make(map[string]Claim, len(recs))
	for _, r := range recs {
		m[r.Id] = claimFromFariRecord(r)
	}
	g.claims = m
	g.cleanSize = len(m)
}

func reasonsFromFari(rs []farigraph.StaleReasonRecord) []StaleReason {
	if len(rs) == 0 {
		return nil
	}
	out := make([]StaleReason, 0, len(rs))
	for _, r := range rs {
		out = append(out, StaleReason{
			Kind:     StaleReasonKind(r.Kind),
			SourceID: r.SourceId,
			ViaID:    r.ViaId,
			Detail:   r.Detail,
		})
	}
	return out
}

func dedupeAndSortReasons(reasons []StaleReason) []StaleReason {
	if len(reasons) == 0 {
		return nil
	}
	type key struct {
		kind     StaleReasonKind
		sourceID string
		viaID    string
	}
	seen := make(map[key]StaleReason, len(reasons))
	for _, r := range reasons {
		k := key{kind: r.Kind, sourceID: r.SourceID, viaID: r.ViaID}
		if _, exists := seen[k]; !exists {
			seen[k] = r
		}
	}
	out := make([]StaleReason, 0, len(seen))
	for _, r := range seen {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b StaleReason) int {
		if c := strings.Compare(string(a.Kind), string(b.Kind)); c != 0 {
			return c
		}
		if c := strings.Compare(a.SourceID, b.SourceID); c != 0 {
			return c
		}
		return strings.Compare(a.ViaID, b.ViaID)
	})
	return out
}

func cloneClaim(c Claim) Claim {
	out := c
	if c.Dependencies != nil {
		out.Dependencies = slices.Clone(c.Dependencies)
	} else {
		out.Dependencies = []string{}
	}
	if c.DependencySnapshots != nil {
		out.DependencySnapshots = maps.Clone(c.DependencySnapshots)
	}
	if c.StaleReasons != nil {
		out.StaleReasons = slices.Clone(c.StaleReasons)
	}
	return out
}
