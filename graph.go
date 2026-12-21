package vestigium

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Graph stores an acyclic, evidence-backed claim memory graph.
type Graph struct {
	claims map[string]Claim
}

// New creates an empty Graph.
func New() *Graph {
	return &Graph{
		claims: make(map[string]Claim),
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
	nowUTC, err := validateNow(now)
	if err != nil {
		return Claim{}, err
	}
	if err := validateClaimID(in.ID); err != nil {
		return Claim{}, err
	}
	if _, exists := g.claims[in.ID]; exists {
		return Claim{}, fmt.Errorf("%w: %s", ErrDuplicateClaim, in.ID)
	}
	stmt, err := validateStatement(in.Statement)
	if err != nil {
		return Claim{}, err
	}
	shaHex, err := NormalizeSHA256(in.EvidenceSHA256)
	if err != nil {
		return Claim{}, err
	}
	author, err := validateAuthor(in.Author)
	if err != nil {
		return Claim{}, err
	}
	if err := validateConfidence(in.Confidence); err != nil {
		return Claim{}, err
	}
	expiryUTC, err := validateExpiry(in.Expiry)
	if err != nil {
		return Claim{}, err
	}
	deps, err := g.validateDependencies(in.ID, in.Dependencies)
	if err != nil {
		return Claim{}, err
	}

	snapshots := g.snapshotDependencies(deps)
	claim, err := buildNewClaim(in, stmt, shaHex, author, deps, snapshots, expiryUTC, nowUTC)
	if err != nil {
		return Claim{}, err
	}

	g.claims[claim.ID] = claim
	if err := g.detectCycle(); err != nil {
		delete(g.claims, claim.ID)
		return Claim{}, err
	}
	g.recomputeRevisionStaleness()
	return cloneClaim(g.claims[claim.ID]), nil
}

func buildNewClaim(in ClaimInput, stmt, shaHex, author string, deps []string, snapshots map[string]DependencySnapshot, expiryUTC, nowUTC time.Time) (Claim, error) {
	capsuleSHA, err := validateOptionalSHA256("capsule_sha256", in.CapsuleSHA256)
	if err != nil {
		return Claim{}, err
	}
	verdict, err := validateVerdict(in.Verdict)
	if err != nil {
		return Claim{}, err
	}
	method, err := validateOptionalSafeText("verification_method", in.VerificationMethod, 64)
	if err != nil {
		return Claim{}, err
	}
	revRef, err := validateOptionalSafeText("revocation_ref", in.RevocationRef, 256)
	if err != nil {
		return Claim{}, err
	}
	revReason, err := validateOptionalSafeText("revocation_reason", in.RevocationReason, 1024)
	if err != nil {
		return Claim{}, err
	}
	compKind, err := validateOptionalSafeText("component_kind", in.ComponentKind, 64)
	if err != nil {
		return Claim{}, err
	}
	signerID, err := normalizeDigestOrSafeText("signer_id", in.SignerID, 256)
	if err != nil {
		return Claim{}, err
	}
	signerEd, err := validateOptionalSHA256("signer_ed25519_sha256", in.SignerEd25519SHA256)
	if err != nil {
		return Claim{}, err
	}
	srcRev, err := normalizeDigestOrSafeText("source_revision", in.SourceRevision, 256)
	if err != nil {
		return Claim{}, err
	}
	recDig, err := normalizeDigestOrSafeText("recipe_digest", in.RecipeDigest, 256)
	if err != nil {
		return Claim{}, err
	}

	revoked := in.Revoked || verdict == "revoked"
	var revokedAt time.Time
	if !in.RevokedAt.IsZero() {
		revokedAt = in.RevokedAt.UTC()
	} else if revoked {
		revokedAt = nowUTC
	}

	return Claim{
		ID:                  in.ID,
		Statement:           stmt,
		EvidenceSHA256:      shaHex,
		Author:              author,
		Dependencies:        deps,
		DependencySnapshots: snapshots,
		Confidence:          in.Confidence,
		Expiry:              expiryUTC,
		Revision:            1,
		CreatedAt:           nowUTC,
		UpdatedAt:           nowUTC,
		CapsuleSHA256:       capsuleSHA,
		Verdict:             verdict,
		VerificationMethod:  strings.ToLower(method),
		Revoked:             revoked,
		RevocationRef:       revRef,
		RevocationReason:    revReason,
		RevokedAt:           revokedAt,
		ComponentKind:       strings.ToLower(compKind),
		SignerID:            signerID,
		SignerEd25519SHA256: signerEd,
		SourceRevision:      srcRev,
		RecipeDigest:        recDig,
	}, nil
}

// Revise updates an existing claim (or revalidates it against current upstream
// revisions), rejects cycles and invalid inputs without mutating the graph, and
// transitively marks downstream dependents stale.
func (g *Graph) Revise(rev ClaimRevision, now time.Time) (ReviseResult, error) {
	nowUTC, err := validateNow(now)
	if err != nil {
		return ReviseResult{}, err
	}
	existing, ok := g.claims[rev.ID]
	if !ok {
		return ReviseResult{}, fmt.Errorf("%w: %s", ErrClaimNotFound, rev.ID)
	}
	if !existing.CreatedAt.IsZero() && nowUTC.Before(existing.CreatedAt) {
		return ReviseResult{}, fmt.Errorf("%w: revision timestamp %s precedes claim %s created_at %s",
			ErrInvalidInput, nowUTC.Format(time.RFC3339Nano), existing.ID, existing.CreatedAt.UTC().Format(time.RFC3339Nano))
	}

	candidate := cloneClaim(existing)
	if rev.Statement != nil {
		stmt, err := validateStatement(*rev.Statement)
		if err != nil {
			return ReviseResult{}, err
		}
		candidate.Statement = stmt
	}
	if rev.EvidenceSHA256 != nil {
		shaHex, err := NormalizeSHA256(*rev.EvidenceSHA256)
		if err != nil {
			return ReviseResult{}, err
		}
		candidate.EvidenceSHA256 = shaHex
	}
	if rev.Author != nil {
		author, err := validateAuthor(*rev.Author)
		if err != nil {
			return ReviseResult{}, err
		}
		candidate.Author = author
	}
	if rev.Confidence != nil {
		if err := validateConfidence(*rev.Confidence); err != nil {
			return ReviseResult{}, err
		}
		candidate.Confidence = *rev.Confidence
	}
	if rev.Expiry != nil {
		expiryUTC, err := validateExpiry(*rev.Expiry)
		if err != nil {
			return ReviseResult{}, err
		}
		candidate.Expiry = expiryUTC
	}
	if rev.Dependencies != nil {
		deps, err := g.validateDependencies(candidate.ID, *rev.Dependencies)
		if err != nil {
			return ReviseResult{}, err
		}
		candidate.Dependencies = deps
	}
	if err := applyClaimRevisionExtras(&candidate, rev, nowUTC); err != nil {
		return ReviseResult{}, err
	}

	candidate.Revision = existing.Revision + 1
	candidate.UpdatedAt = nowUTC
	candidate.DependencySnapshots = g.snapshotDependencies(candidate.Dependencies)
	candidate.Stale = false
	candidate.StaleReasons = nil

	// Tentatively install candidate to verify acyclicity before committing.
	g.claims[candidate.ID] = candidate
	if err := g.detectCycle(); err != nil {
		g.claims[candidate.ID] = existing
		return ReviseResult{}, err
	}

	g.recomputeRevisionStaleness()

	depths := g.computeDepths()
	dependents := g.transitiveDependents(candidate.ID)
	slices.SortFunc(dependents, func(a, b string) int {
		return comparePriority(g.claims[a], depths[a], g.claims[b], depths[b])
	})

	return ReviseResult{
		Claim:                 cloneClaim(g.claims[candidate.ID]),
		PreviousRevision:      existing.Revision,
		PreviousEvidence:      existing.EvidenceSHA256,
		InvalidatedDependents: dependents,
	}, nil
}

func applyClaimRevisionExtras(candidate *Claim, rev ClaimRevision, nowUTC time.Time) error {
	if rev.CapsuleSHA256 != nil {
		v, err := validateOptionalSHA256("capsule_sha256", *rev.CapsuleSHA256)
		if err != nil {
			return err
		}
		candidate.CapsuleSHA256 = v
	}
	if rev.Verdict != nil {
		v, err := validateVerdict(*rev.Verdict)
		if err != nil {
			return err
		}
		candidate.Verdict = v
	}
	if rev.VerificationMethod != nil {
		v, err := validateOptionalSafeText("verification_method", *rev.VerificationMethod, 64)
		if err != nil {
			return err
		}
		candidate.VerificationMethod = strings.ToLower(v)
	}
	if rev.RevocationRef != nil {
		v, err := validateOptionalSafeText("revocation_ref", *rev.RevocationRef, 256)
		if err != nil {
			return err
		}
		candidate.RevocationRef = v
	}
	if rev.RevocationReason != nil {
		v, err := validateOptionalSafeText("revocation_reason", *rev.RevocationReason, 1024)
		if err != nil {
			return err
		}
		candidate.RevocationReason = v
	}
	if rev.ComponentKind != nil {
		v, err := validateOptionalSafeText("component_kind", *rev.ComponentKind, 64)
		if err != nil {
			return err
		}
		candidate.ComponentKind = strings.ToLower(v)
	}
	if rev.SignerID != nil {
		v, err := normalizeDigestOrSafeText("signer_id", *rev.SignerID, 256)
		if err != nil {
			return err
		}
		candidate.SignerID = v
	}
	if rev.SignerEd25519SHA256 != nil {
		v, err := validateOptionalSHA256("signer_ed25519_sha256", *rev.SignerEd25519SHA256)
		if err != nil {
			return err
		}
		candidate.SignerEd25519SHA256 = v
	}
	if rev.SourceRevision != nil {
		v, err := normalizeDigestOrSafeText("source_revision", *rev.SourceRevision, 256)
		if err != nil {
			return err
		}
		candidate.SourceRevision = v
	}
	if rev.RecipeDigest != nil {
		v, err := normalizeDigestOrSafeText("recipe_digest", *rev.RecipeDigest, 256)
		if err != nil {
			return err
		}
		candidate.RecipeDigest = v
	}
	if rev.Revoked != nil {
		candidate.Revoked = *rev.Revoked
		if !*rev.Revoked {
			candidate.RevocationRef = ""
			candidate.RevocationReason = ""
			candidate.RevokedAt = time.Time{}
		} else if candidate.RevokedAt.IsZero() {
			candidate.RevokedAt = nowUTC
		}
	} else if candidate.Verdict == "revoked" && !candidate.Revoked {
		candidate.Revoked = true
		if candidate.RevokedAt.IsZero() {
			candidate.RevokedAt = nowUTC
		}
	}
	if rev.RevokedAt != nil {
		if rev.RevokedAt.IsZero() {
			candidate.RevokedAt = time.Time{}
		} else {
			candidate.RevokedAt = rev.RevokedAt.UTC()
		}
	}
	return nil
}

// Validate checks every structural invariant of the graph: valid claim fields,
// existing dependency references, no duplicates, and no dependency cycles.
func (g *Graph) Validate() error {
	for _, id := range g.sortedIDs() {
		c := g.claims[id]
		if c.ID != id {
			return fmt.Errorf("%w: map key %q does not match claim id %q", ErrCorruptGraph, id, c.ID)
		}
		if err := validateClaimID(c.ID); err != nil {
			return err
		}
		if _, err := validateStatement(c.Statement); err != nil {
			return err
		}
		if _, err := NormalizeSHA256(c.EvidenceSHA256); err != nil {
			return fmt.Errorf("%w (claim %s)", err, c.ID)
		}
		if _, err := validateAuthor(c.Author); err != nil {
			return fmt.Errorf("%w (claim %s)", err, c.ID)
		}
		if err := validateConfidence(c.Confidence); err != nil {
			return fmt.Errorf("%w (claim %s)", err, c.ID)
		}
		if _, err := validateExpiry(c.Expiry); err != nil {
			return fmt.Errorf("%w (claim %s)", err, c.ID)
		}
		if c.Revision == 0 {
			return fmt.Errorf("%w: claim %s revision must be >= 1", ErrInvalidInput, c.ID)
		}
		if c.CreatedAt.IsZero() {
			return fmt.Errorf("%w: claim %s created_at must be a non-zero timestamp", ErrInvalidInput, c.ID)
		}
		if c.UpdatedAt.IsZero() {
			return fmt.Errorf("%w: claim %s updated_at must be a non-zero timestamp", ErrInvalidInput, c.ID)
		}
		if c.UpdatedAt.Before(c.CreatedAt) {
			return fmt.Errorf("%w: claim %s updated_at precedes created_at", ErrInvalidInput, c.ID)
		}
		if err := validateClaimExtras(c); err != nil {
			return fmt.Errorf("%w (claim %s)", err, c.ID)
		}
		deps, err := g.validateDependencies(c.ID, c.Dependencies)
		if err != nil {
			return err
		}
		depSet := make(map[string]struct{}, len(deps))
		for _, dep := range deps {
			depSet[dep] = struct{}{}
			snap, ok := c.DependencySnapshots[dep]
			if !ok {
				return fmt.Errorf("%w: claim %s is missing dependency snapshot for %q", ErrCorruptGraph, c.ID, dep)
			}
			if snap.Revision == 0 {
				return fmt.Errorf("%w: claim %s snapshot for %q has revision 0", ErrCorruptGraph, c.ID, dep)
			}
			if _, err := NormalizeSHA256(snap.EvidenceSHA256); err != nil {
				return fmt.Errorf("%w: claim %s snapshot for %q has invalid digest", ErrCorruptGraph, c.ID, dep)
			}
		}
		for snapDep := range c.DependencySnapshots {
			if _, ok := depSet[snapDep]; !ok {
				return fmt.Errorf("%w: claim %s has snapshot for non-dependency %q", ErrCorruptGraph, c.ID, snapDep)
			}
		}
	}
	return g.detectCycle()
}

// RevalidationQueue returns all claims that are stale at explicit timestamp now,
// sorted in deterministic topological revalidation order: upstream depth asc,
// then expiry asc, then claim ID asc.
func (g *Graph) RevalidationQueue(now time.Time) ([]RevalidationItem, error) {
	evals, err := g.evaluateAt(now)
	if err != nil {
		return nil, err
	}

	staleIDs := make([]string, 0)
	for id, ev := range evals {
		if ev.stale {
			staleIDs = append(staleIDs, id)
		}
	}
	slices.SortFunc(staleIDs, func(a, b string) int {
		return comparePriority(g.claims[a], evals[a].depth, g.claims[b], evals[b].depth)
	})

	queue := make([]RevalidationItem, 0, len(staleIDs))
	for i, id := range staleIDs {
		c := g.claims[id]
		ev := evals[id]
		queue = append(queue, RevalidationItem{
			Priority:             i + 1,
			ClaimID:              c.ID,
			Depth:                ev.depth,
			Revision:             c.Revision,
			Author:               c.Author,
			Confidence:           c.Confidence,
			Expiry:               c.Expiry.UTC(),
			Expired:              ev.expired,
			Revoked:              ev.revoked,
			Verdict:              c.Verdict,
			VerificationMethod:   c.VerificationMethod,
			ComponentKind:        c.ComponentKind,
			CapsuleSHA256:        c.CapsuleSHA256,
			RevocationRef:        c.RevocationRef,
			Reasons:              slices.Clone(ev.reasons),
			BlockingDependencies: slices.Clone(ev.blockingDeps),
		})
	}
	return queue, nil
}

// StaleAt returns detailed statuses for all stale claims at explicit time now,
// ordered identically to RevalidationQueue.
func (g *Graph) StaleAt(now time.Time) ([]ClaimStatus, error) {
	evals, err := g.evaluateAt(now)
	if err != nil {
		return nil, err
	}

	staleIDs := make([]string, 0)
	for id, ev := range evals {
		if ev.stale {
			staleIDs = append(staleIDs, id)
		}
	}
	slices.SortFunc(staleIDs, func(a, b string) int {
		return comparePriority(g.claims[a], evals[a].depth, g.claims[b], evals[b].depth)
	})

	out := make([]ClaimStatus, 0, len(staleIDs))
	for _, id := range staleIDs {
		ev := evals[id]
		out = append(out, ClaimStatus{
			Claim:        cloneClaim(g.claims[id]),
			Depth:        ev.depth,
			Stale:        ev.stale,
			Expired:      ev.expired,
			Revoked:      ev.revoked,
			StaleReasons: slices.Clone(ev.reasons),
		})
	}
	return out, nil
}

// SummaryAt returns evaluated statuses for every claim in the graph at now,
// sorted ascending by claim ID.
func (g *Graph) SummaryAt(now time.Time) ([]ClaimStatus, error) {
	evals, err := g.evaluateAt(now)
	if err != nil {
		return nil, err
	}
	ids := g.sortedIDs()
	out := make([]ClaimStatus, 0, len(ids))
	for _, id := range ids {
		ev := evals[id]
		out = append(out, ClaimStatus{
			Claim:        cloneClaim(g.claims[id]),
			Depth:        ev.depth,
			Stale:        ev.stale,
			Expired:      ev.expired,
			Revoked:      ev.revoked,
			StaleReasons: slices.Clone(ev.reasons),
		})
	}
	return out, nil
}

// Provenance inspects the full upstream lineage, dependency snapshots,
// staleness causes, and downstream dependents of id at explicit time now.
func (g *Graph) Provenance(id string, now time.Time) (ProvenanceReport, error) {
	nowUTC, err := validateNow(now)
	if err != nil {
		return ProvenanceReport{}, err
	}
	target, ok := g.claims[id]
	if !ok {
		return ProvenanceReport{}, fmt.Errorf("%w: %s", ErrClaimNotFound, id)
	}
	evals, err := g.evaluateAt(nowUTC)
	if err != nil {
		return ProvenanceReport{}, err
	}

	ancestorSet := make(map[string]struct{})
	edgeSet := make(map[Edge]struct{})
	var walkUp func(currID string)
	walkUp = func(currID string) {
		curr := g.claims[currID]
		for _, depID := range curr.Dependencies {
			edgeSet[Edge{From: depID, To: currID}] = struct{}{}
			if _, seen := ancestorSet[depID]; !seen {
				ancestorSet[depID] = struct{}{}
				walkUp(depID)
			}
		}
	}
	walkUp(id)

	ancestorIDs := make([]string, 0, len(ancestorSet))
	for aid := range ancestorSet {
		ancestorIDs = append(ancestorIDs, aid)
	}
	slices.SortFunc(ancestorIDs, func(a, b string) int {
		if evals[a].depth != evals[b].depth {
			return evals[a].depth - evals[b].depth
		}
		return strings.Compare(a, b)
	})

	ancestors := make([]ProvenanceNode, 0, len(ancestorIDs))
	for _, aid := range ancestorIDs {
		ac := g.claims[aid]
		aev := evals[aid]
		node := ProvenanceNode{
			ID:                 ac.ID,
			Statement:          ac.Statement,
			Revision:           ac.Revision,
			EvidenceSHA256:     ac.EvidenceSHA256,
			Author:             ac.Author,
			Confidence:         ac.Confidence,
			Expiry:             ac.Expiry.UTC(),
			Depth:              aev.depth,
			Stale:              aev.stale,
			Expired:            aev.expired,
			Revoked:            aev.revoked,
			Verdict:            ac.Verdict,
			VerificationMethod: ac.VerificationMethod,
			ComponentKind:      ac.ComponentKind,
			CapsuleSHA256:      ac.CapsuleSHA256,
			RevocationRef:      ac.RevocationRef,
			StaleReasons:       slices.Clone(aev.reasons),
			Dependencies:       slices.Clone(ac.Dependencies),
		}
		if snap, ok := target.DependencySnapshots[aid]; ok {
			node.SnapshotRevision = snap.Revision
			node.SnapshotEvidenceSHA256 = snap.EvidenceSHA256
		}
		ancestors = append(ancestors, node)
	}

	edges := make([]Edge, 0, len(edgeSet))
	for e := range edgeSet {
		edges = append(edges, e)
	}
	slices.SortFunc(edges, func(a, b Edge) int {
		if c := strings.Compare(a.From, b.From); c != 0 {
			return c
		}
		return strings.Compare(a.To, b.To)
	})

	directDeps := slices.Clone(target.Dependencies)
	if directDeps == nil {
		directDeps = []string{}
	}
	directDependents := g.directDependents(id)
	allDependents := g.transitiveDependents(id)
	slices.SortFunc(allDependents, func(a, b string) int {
		if evals[a].depth != evals[b].depth {
			return evals[a].depth - evals[b].depth
		}
		return strings.Compare(a, b)
	})

	ev := evals[id]
	return ProvenanceReport{
		Claim:              cloneClaim(target),
		EvaluatedAt:        nowUTC,
		Depth:              ev.depth,
		Stale:              ev.stale,
		Expired:            ev.expired,
		Revoked:            ev.revoked,
		StaleReasons:       slices.Clone(ev.reasons),
		DirectDependencies: directDeps,
		DirectDependents:   directDependents,
		Ancestors:          ancestors,
		Dependents:         allDependents,
		Edges:              edges,
	}, nil
}

// RevokeClaim marks a single claim revoked and transitively marks all downstream
// dependents stale with ReasonUpstreamRevoked.
func (g *Graph) RevokeClaim(id, reason, ref string, now time.Time) (RevokeResult, error) {
	nowUTC, err := validateNow(now)
	if err != nil {
		return RevokeResult{}, err
	}
	existing, ok := g.claims[id]
	if !ok {
		return RevokeResult{}, fmt.Errorf("%w: %s", ErrClaimNotFound, id)
	}
	if !existing.CreatedAt.IsZero() && nowUTC.Before(existing.CreatedAt) {
		return RevokeResult{}, fmt.Errorf("%w: revocation timestamp %s precedes claim %s created_at %s",
			ErrInvalidInput, nowUTC.Format(time.RFC3339Nano), existing.ID, existing.CreatedAt.UTC().Format(time.RFC3339Nano))
	}
	cleanReason, err := validateOptionalSafeText("revocation_reason", reason, 1024)
	if err != nil {
		return RevokeResult{}, err
	}
	if cleanReason == "" {
		cleanReason = "claim revoked"
	}
	cleanRef, err := validateOptionalSafeText("revocation_ref", ref, 256)
	if err != nil {
		return RevokeResult{}, err
	}

	g.applyClaimRevocation(id, cleanReason, cleanRef, nowUTC)
	g.recomputeRevisionStaleness()

	depths := g.computeDepths()
	dependents := g.transitiveDependents(id)
	slices.SortFunc(dependents, func(a, b string) int {
		return comparePriority(g.claims[a], depths[a], g.claims[b], depths[b])
	})

	return RevokeResult{
		TargetKind:            "claim",
		TargetValue:           id,
		RevokedClaims:         []string{id},
		InvalidatedDependents: dependents,
		RevocationRef:         cleanRef,
		Reason:                cleanReason,
		EffectiveAt:           nowUTC,
	}, nil
}

// RevokeIdentity revokes every claim bound to the given signing identity
// (matching signer_id, signer_ed25519_sha256, author, or identity-claim
// evidence digest) and transitively invalidates all downstream dependents.
func (g *Graph) RevokeIdentity(identity, reason, ref string, now time.Time) (RevokeResult, error) {
	nowUTC, err := validateNow(now)
	if err != nil {
		return RevokeResult{}, err
	}
	normID, err := normalizeDigestOrSafeText("identity", identity, 256)
	if err != nil {
		return RevokeResult{}, err
	}
	if normID == "" {
		return RevokeResult{}, fmt.Errorf("%w: identity must not be empty", ErrInvalidInput)
	}
	cleanReason, err := validateOptionalSafeText("revocation_reason", reason, 1024)
	if err != nil {
		return RevokeResult{}, err
	}
	if cleanReason == "" {
		cleanReason = "identity revoked"
	}
	cleanRef, err := validateOptionalSafeText("revocation_ref", ref, 256)
	if err != nil {
		return RevokeResult{}, err
	}

	matched := make([]string, 0)
	for _, id := range g.sortedIDs() {
		c := g.claims[id]
		if claimMatchesIdentity(c, identity, normID) {
			if !c.CreatedAt.IsZero() && nowUTC.Before(c.CreatedAt) {
				return RevokeResult{}, fmt.Errorf("%w: revocation timestamp %s precedes claim %s created_at %s",
					ErrInvalidInput, nowUTC.Format(time.RFC3339Nano), c.ID, c.CreatedAt.UTC().Format(time.RFC3339Nano))
			}
			matched = append(matched, id)
		}
	}

	return g.finalizeMultiRevoke("identity", normID, matched, cleanReason, cleanRef, nowUTC), nil
}

func claimMatchesIdentity(c Claim, rawIdentity, normIdentity string) bool {
	if c.SignerID == normIdentity || c.SignerEd25519SHA256 == normIdentity {
		return true
	}
	if c.Author == rawIdentity || c.Author == normIdentity {
		return true
	}
	if c.ComponentKind == "identity" && c.EvidenceSHA256 == normIdentity {
		return true
	}
	return false
}

func (g *Graph) finalizeMultiRevoke(targetKind, targetValue string, matched []string, reason, ref string, nowUTC time.Time) RevokeResult {
	revokedSet := make(map[string]struct{}, len(matched))
	for _, id := range matched {
		revokedSet[id] = struct{}{}
		g.applyClaimRevocation(id, reason, ref, nowUTC)
	}
	if len(matched) > 0 {
		g.recomputeRevisionStaleness()
	}

	depSet := make(map[string]struct{})
	for _, id := range matched {
		for _, depID := range g.transitiveDependents(id) {
			if _, alsoRevoked := revokedSet[depID]; !alsoRevoked {
				depSet[depID] = struct{}{}
			}
		}
	}
	dependents := make([]string, 0, len(depSet))
	for depID := range depSet {
		dependents = append(dependents, depID)
	}
	depths := g.computeDepths()
	slices.SortFunc(dependents, func(a, b string) int {
		return comparePriority(g.claims[a], depths[a], g.claims[b], depths[b])
	})
	slices.Sort(matched)

	return RevokeResult{
		TargetKind:            targetKind,
		TargetValue:           targetValue,
		RevokedClaims:         matched,
		InvalidatedDependents: dependents,
		RevocationRef:         ref,
		Reason:                reason,
		EffectiveAt:           nowUTC,
	}
}

func (g *Graph) applyClaimRevocation(id, reason, ref string, nowUTC time.Time) {
	c := g.claims[id]
	c.Revoked = true
	c.RevocationReason = reason
	c.RevocationRef = ref
	c.RevokedAt = nowUTC
	c.UpdatedAt = nowUTC
	if c.Verdict != "" {
		c.Verdict = "revoked"
	}
	g.claims[id] = c
}

type claimEval struct {
	depth        int
	expired      bool
	revoked      bool
	stale        bool
	reasons      []StaleReason
	blockingDeps []string
}

func (g *Graph) evaluateAt(now time.Time) (map[string]claimEval, error) {
	nowUTC, err := validateNow(now)
	if err != nil {
		return nil, err
	}
	order, depths, err := g.topoOrderAndDepths()
	if err != nil {
		return nil, err
	}

	evals := make(map[string]claimEval, len(g.claims))
	for _, id := range order {
		c := g.claims[id]
		expired := !nowUTC.Before(c.Expiry) || c.Verdict == "expired"
		revoked := c.Revoked || c.Verdict == "revoked"
		reasons := make([]StaleReason, 0)
		if !nowUTC.Before(c.Expiry) {
			reasons = append(reasons, StaleReason{
				Kind:     ReasonExpired,
				SourceID: c.ID,
				Detail:   fmt.Sprintf("claim %s expired at %s", c.ID, c.Expiry.UTC().Format(time.RFC3339Nano)),
			})
		}

		selfExtra := selfLifecycleReasons(c)
		nonExpiryDetected := false
		for _, r := range selfExtra {
			reasons = append(reasons, r)
			if r.Kind != ReasonExpired {
				nonExpiryDetected = true
			}
		}

		blocking := make([]string, 0)
		for _, depID := range c.Dependencies {
			dep := g.claims[depID]
			depEval := evals[depID]
			snap, ok := c.DependencySnapshots[depID]
			if !ok {
				nonExpiryDetected = true
				reasons = append(reasons, StaleReason{
					Kind:     ReasonUpstreamRevised,
					SourceID: depID,
					ViaID:    depID,
					Detail:   fmt.Sprintf("upstream claim %s missing dependency snapshot", depID),
				})
			} else if snap.Revision != dep.Revision || snap.EvidenceSHA256 != dep.EvidenceSHA256 {
				nonExpiryDetected = true
				reasons = append(reasons, StaleReason{
					Kind:     ReasonUpstreamRevised,
					SourceID: depID,
					ViaID:    depID,
					Detail:   fmt.Sprintf("upstream claim %s revised from rev %d to rev %d", depID, snap.Revision, dep.Revision),
				})
			}
			if depEval.stale {
				blocking = append(blocking, depID)
				for _, r := range depEval.reasons {
					upReason, isNonExpiry := propagateUpstreamReason(r, depID)
					if isNonExpiry {
						nonExpiryDetected = true
					}
					reasons = append(reasons, upReason)
				}
			}
		}

		if c.Stale && !nonExpiryDetected {
			if len(c.StaleReasons) > 0 {
				reasons = append(reasons, c.StaleReasons...)
			} else {
				reasons = append(reasons, StaleReason{
					Kind:     ReasonUpstreamStale,
					SourceID: c.ID,
					Detail:   fmt.Sprintf("claim %s marked stale in persisted graph", c.ID),
				})
			}
		}

		reasons = dedupeAndSortReasons(reasons)
		slices.Sort(blocking)
		evals[id] = claimEval{
			depth:        depths[id],
			expired:      expired,
			revoked:      revoked,
			stale:        len(reasons) > 0,
			reasons:      reasons,
			blockingDeps: blocking,
		}
	}
	return evals, nil
}

// recomputeRevisionStaleness updates the persisted revision-driven staleness
// flags across the DAG in topological order.
func (g *Graph) recomputeRevisionStaleness() {
	order, _, err := g.topoOrderAndDepths()
	if err != nil {
		return
	}
	for _, id := range order {
		c := g.claims[id]
		reasons := selfLifecycleReasons(c)
		for _, depID := range c.Dependencies {
			dep := g.claims[depID]
			snap, ok := c.DependencySnapshots[depID]
			if !ok {
				reasons = append(reasons, StaleReason{
					Kind:     ReasonUpstreamRevised,
					SourceID: depID,
					ViaID:    depID,
					Detail:   fmt.Sprintf("upstream claim %s missing dependency snapshot", depID),
				})
			} else if snap.Revision != dep.Revision || snap.EvidenceSHA256 != dep.EvidenceSHA256 {
				reasons = append(reasons, StaleReason{
					Kind:     ReasonUpstreamRevised,
					SourceID: depID,
					ViaID:    depID,
					Detail:   fmt.Sprintf("upstream claim %s revised from rev %d to rev %d", depID, snap.Revision, dep.Revision),
				})
			}
			if dep.Stale {
				for _, r := range dep.StaleReasons {
					upReason, _ := propagateUpstreamReason(r, depID)
					reasons = append(reasons, upReason)
				}
			}
		}
		reasons = dedupeAndSortReasons(reasons)
		c.Stale = len(reasons) > 0
		if len(reasons) == 0 {
			c.StaleReasons = nil
		} else {
			c.StaleReasons = reasons
		}
		g.claims[id] = c
	}
}

func selfLifecycleReasons(c Claim) []StaleReason {
	var out []StaleReason
	if c.Revoked || c.Verdict == "revoked" {
		detail := fmt.Sprintf("claim %s revoked", c.ID)
		if c.RevocationReason != "" {
			detail = fmt.Sprintf("claim %s revoked: %s", c.ID, c.RevocationReason)
		}
		if c.RevocationRef != "" {
			detail += fmt.Sprintf(" (ref %s)", c.RevocationRef)
		}
		out = append(out, StaleReason{
			Kind:     ReasonRevoked,
			SourceID: c.ID,
			Detail:   detail,
		})
		return out
	}
	if c.Verdict == "" || c.Verdict == "reproduced" {
		return nil
	}
	switch c.Verdict {
	case "signed_mismatch":
		out = append(out, StaleReason{
			Kind:     ReasonSpeculumMismatch,
			SourceID: c.ID,
			Detail:   fmt.Sprintf("claim %s speculum verdict is signed_mismatch", c.ID),
		})
	case "expired":
		out = append(out, StaleReason{
			Kind:     ReasonExpired,
			SourceID: c.ID,
			Detail:   fmt.Sprintf("claim %s speculum verdict is expired", c.ID),
		})
	default:
		out = append(out, StaleReason{
			Kind:     ReasonSpeculumStale,
			SourceID: c.ID,
			Detail:   fmt.Sprintf("claim %s speculum verdict is %s", c.ID, c.Verdict),
		})
	}
	return out
}

func propagateUpstreamReason(r StaleReason, depID string) (StaleReason, bool) {
	switch r.Kind {
	case ReasonRevoked, ReasonUpstreamRevoked:
		return StaleReason{
			Kind:     ReasonUpstreamRevoked,
			SourceID: r.SourceID,
			ViaID:    depID,
			Detail:   fmt.Sprintf("upstream claim %s revoked (via %s)", r.SourceID, depID),
		}, true
	case ReasonExpired, ReasonUpstreamExpired:
		return StaleReason{
			Kind:     ReasonUpstreamExpired,
			SourceID: r.SourceID,
			ViaID:    depID,
			Detail:   fmt.Sprintf("upstream claim %s expired (via %s)", r.SourceID, depID),
		}, false
	default:
		return StaleReason{
			Kind:     ReasonUpstreamStale,
			SourceID: r.SourceID,
			ViaID:    depID,
			Detail:   fmt.Sprintf("upstream claim %s changed (via %s)", r.SourceID, depID),
		}, true
	}
}

func validateClaimExtras(c Claim) error {
	if _, err := validateOptionalSHA256("capsule_sha256", c.CapsuleSHA256); err != nil {
		return err
	}
	if _, err := validateVerdict(c.Verdict); err != nil {
		return err
	}
	if _, err := validateOptionalSafeText("verification_method", c.VerificationMethod, 64); err != nil {
		return err
	}
	if _, err := validateOptionalSafeText("revocation_ref", c.RevocationRef, 256); err != nil {
		return err
	}
	if _, err := validateOptionalSafeText("revocation_reason", c.RevocationReason, 1024); err != nil {
		return err
	}
	if _, err := validateOptionalSafeText("component_kind", c.ComponentKind, 64); err != nil {
		return err
	}
	if _, err := normalizeDigestOrSafeText("signer_id", c.SignerID, 256); err != nil {
		return err
	}
	if _, err := validateOptionalSHA256("signer_ed25519_sha256", c.SignerEd25519SHA256); err != nil {
		return err
	}
	if _, err := normalizeDigestOrSafeText("source_revision", c.SourceRevision, 256); err != nil {
		return err
	}
	if _, err := normalizeDigestOrSafeText("recipe_digest", c.RecipeDigest, 256); err != nil {
		return err
	}
	return nil
}

func (g *Graph) validateDependencies(claimID string, rawDeps []string) ([]string, error) {
	if len(rawDeps) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(rawDeps))
	deps := make([]string, 0, len(rawDeps))
	for _, dep := range rawDeps {
		if dep == "" {
			return nil, fmt.Errorf("%w: dependency id must not be empty", ErrInvalidInput)
		}
		if dep == claimID {
			return nil, fmt.Errorf("%w: claim %s cannot depend on itself", ErrCycle, claimID)
		}
		if _, dup := seen[dep]; dup {
			return nil, fmt.Errorf("%w: duplicate dependency %q on claim %s", ErrInvalidInput, dep, claimID)
		}
		if _, exists := g.claims[dep]; !exists {
			return nil, fmt.Errorf("%w: claim %s references unknown dependency %q", ErrMissingReference, claimID, dep)
		}
		seen[dep] = struct{}{}
		deps = append(deps, dep)
	}
	slices.Sort(deps)
	return deps, nil
}

func (g *Graph) snapshotDependencies(deps []string) map[string]DependencySnapshot {
	if len(deps) == 0 {
		return nil
	}
	snaps := make(map[string]DependencySnapshot, len(deps))
	for _, depID := range deps {
		dep := g.claims[depID]
		snaps[depID] = DependencySnapshot{
			Revision:       dep.Revision,
			EvidenceSHA256: dep.EvidenceSHA256,
		}
	}
	return snaps
}

// detectCycle runs deterministic 3-color DFS over dependency edges to detect
// any cycle and report its exact path.
func (g *Graph) detectCycle() error {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(g.claims))
	stack := make([]string, 0, len(g.claims))
	stackIndex := make(map[string]int, len(g.claims))

	var dfs func(id string) error
	dfs = func(id string) error {
		state[id] = visiting
		stackIndex[id] = len(stack)
		stack = append(stack, id)

		c := g.claims[id]
		deps := slices.Clone(c.Dependencies)
		slices.Sort(deps)
		for _, dep := range deps {
			switch state[dep] {
			case visiting:
				cycle := append(slices.Clone(stack[stackIndex[dep]:]), dep)
				return fmt.Errorf("%w: %s", ErrCycle, strings.Join(cycle, " -> "))
			case unvisited:
				if err := dfs(dep); err != nil {
					return err
				}
			}
		}

		stack = stack[:len(stack)-1]
		delete(stackIndex, id)
		state[id] = visited
		return nil
	}

	for _, id := range g.sortedIDs() {
		if state[id] == unvisited {
			if err := dfs(id); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *Graph) topoOrderAndDepths() ([]string, map[string]int, error) {
	if err := g.detectCycle(); err != nil {
		return nil, nil, err
	}
	depths := g.computeDepths()
	order := g.sortedIDs()
	slices.SortFunc(order, func(a, b string) int {
		if depths[a] != depths[b] {
			return depths[a] - depths[b]
		}
		return strings.Compare(a, b)
	})
	return order, depths, nil
}

func (g *Graph) computeDepths() map[string]int {
	depths := make(map[string]int, len(g.claims))
	var compute func(id string) int
	compute = func(id string) int {
		if d, ok := depths[id]; ok {
			return d
		}
		c := g.claims[id]
		maxParent := -1
		for _, dep := range c.Dependencies {
			if pd := compute(dep); pd > maxParent {
				maxParent = pd
			}
		}
		d := maxParent + 1
		depths[id] = d
		return d
	}
	for _, id := range g.sortedIDs() {
		compute(id)
	}
	return depths
}

func (g *Graph) directDependents(id string) []string {
	out := make([]string, 0)
	for _, cid := range g.sortedIDs() {
		if slices.Contains(g.claims[cid].Dependencies, id) {
			out = append(out, cid)
		}
	}
	return out
}

func (g *Graph) transitiveDependents(id string) []string {
	reverseAdj := make(map[string][]string, len(g.claims))
	for _, cid := range g.sortedIDs() {
		for _, dep := range g.claims[cid].Dependencies {
			reverseAdj[dep] = append(reverseAdj[dep], cid)
		}
	}
	visited := make(map[string]struct{})
	queue := slices.Clone(reverseAdj[id])
	for _, d := range queue {
		visited[d] = struct{}{}
	}
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, next := range reverseAdj[curr] {
			if _, seen := visited[next]; !seen {
				visited[next] = struct{}{}
				queue = append(queue, next)
			}
		}
	}
	out := make([]string, 0, len(visited))
	for dep := range visited {
		out = append(out, dep)
	}
	slices.Sort(out)
	return out
}

func (g *Graph) sortedIDs() []string {
	ids := make([]string, 0, len(g.claims))
	for id := range g.claims {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func comparePriority(a Claim, depthA int, b Claim, depthB int) int {
	if depthA != depthB {
		return depthA - depthB
	}
	if !a.Expiry.Equal(b.Expiry) {
		if a.Expiry.Before(b.Expiry) {
			return -1
		}
		return 1
	}
	return strings.Compare(a.ID, b.ID)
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
