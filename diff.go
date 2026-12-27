package vestigium

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/vestigium/internal/farigraph"
)

const diffCursorPrefix = "v1."

type diffCursorPayload struct {
	Version           string `json:"v"`
	Offset            int    `json:"offset"`
	BeforeHead        string `json:"before_head"`
	AfterHead         string `json:"after_head"`
	BeforeEvaluatedAt string `json:"before_evaluated_at"`
	EvaluatedAt       string `json:"evaluated_at"`
	RootFilterDigest  string `json:"root_filter_digest,omitempty"`
}

// Head returns the deterministic lowercase hex SHA-256 digest of the
// validated canonical JSON representation of g. It never mutates g.
func (g *Graph) Head() (string, error) {
	data, err := MarshalJSONGraph(g)
	if err != nil {
		return "", err
	}
	return DigestBytes(data), nil
}

// EvidenceDiff exports a read-only, dependency-ordered change result comparing
// verified before and current graph g at explicit timestamp now.
func (g *Graph) EvidenceDiff(before *Graph, now time.Time, opts EvidenceDiffOptions) (EvidenceDiffResult, error) {
	return DiffEvidence(before, g, now, opts)
}

// DiffEvidence exports a read-only, dependency-ordered change result over
// verified before and after snapshots at explicit evaluation timestamp now.
// It reuses Graph validation and evaluation semantics, preserves multiple
// independent causes without scheduling any claim twice, enforces explicit walk
// and payload bounds, and binds pagination to graph heads and evaluation time.
func DiffEvidence(before, after *Graph, now time.Time, opts EvidenceDiffOptions) (EvidenceDiffResult, error) {
	if before == nil || after == nil {
		return EvidenceDiffResult{}, fmt.Errorf("%w: before and after graphs must not be nil", ErrInvalidInput)
	}
	nowUTC, err := validateNow(now)
	if err != nil {
		return EvidenceDiffResult{}, err
	}
	bounds, err := resolveDiffBounds(opts)
	if err != nil {
		return EvidenceDiffResult{}, err
	}
	expBeforeHead, err := validateOptionalSHA256("expected_before_head", opts.ExpectedBeforeHead)
	if err != nil {
		return EvidenceDiffResult{}, err
	}
	expAfterHead, err := validateOptionalSHA256("expected_after_head", opts.ExpectedAfterHead)
	if err != nil {
		return EvidenceDiffResult{}, err
	}
	filterSet, filterDigest, err := validateRootFilter(opts.RootClaimIDs)
	if err != nil {
		return EvidenceDiffResult{}, err
	}

	beforeHead, err := before.Head()
	if err != nil {
		return EvidenceDiffResult{}, err
	}
	afterHead, err := after.Head()
	if err != nil {
		return EvidenceDiffResult{}, err
	}
	if expBeforeHead != "" && expBeforeHead != beforeHead {
		return EvidenceDiffResult{}, fmt.Errorf("%w: before head %s does not match expected %s", ErrGraphHeadChanged, beforeHead, expBeforeHead)
	}
	if expAfterHead != "" && expAfterHead != afterHead {
		return EvidenceDiffResult{}, fmt.Errorf("%w: after head %s does not match expected %s", ErrGraphHeadChanged, afterHead, expAfterHead)
	}

	beforeAtUTC, err := resolveBeforeEvalTime(before, opts.BeforeEvaluatedAt, nowUTC)
	if err != nil {
		return EvidenceDiffResult{}, err
	}

	offset := 0
	if opts.Cursor != "" {
		cur, err := decodeDiffCursor(opts.Cursor)
		if err != nil {
			return EvidenceDiffResult{}, err
		}
		if cur.BeforeHead != beforeHead || cur.AfterHead != afterHead {
			return EvidenceDiffResult{}, fmt.Errorf("%w: cursor heads (%s -> %s) differ from current heads (%s -> %s)", ErrGraphHeadChanged, cur.BeforeHead, cur.AfterHead, beforeHead, afterHead)
		}
		if cur.EvaluatedAt != nowUTC.Format(time.RFC3339Nano) {
			return EvidenceDiffResult{}, fmt.Errorf("%w: cursor evaluated_at %s differs from %s", ErrPaginationMismatch, cur.EvaluatedAt, nowUTC.Format(time.RFC3339Nano))
		}
		if cur.BeforeEvaluatedAt != beforeAtUTC.Format(time.RFC3339Nano) {
			return EvidenceDiffResult{}, fmt.Errorf("%w: cursor before_evaluated_at %s differs from %s", ErrPaginationMismatch, cur.BeforeEvaluatedAt, beforeAtUTC.Format(time.RFC3339Nano))
		}
		if cur.RootFilterDigest != filterDigest {
			return EvidenceDiffResult{}, fmt.Errorf("%w: cursor root filter differs from current options", ErrPaginationMismatch)
		}
		offset = cur.Offset
	}

	var beforeEval graphEvalSnapshot
	if before.Len() > 0 {
		beforeEval, err = evaluateGraphSnapshot(before, beforeAtUTC)
		if err != nil {
			return EvidenceDiffResult{}, err
		}
	}
	afterEval, err := evaluateGraphSnapshot(after, nowUTC)
	if err != nil {
		return EvidenceDiffResult{}, err
	}

	allChanges, walkSteps, err := computeOrderedChanges(before, after, beforeEval, afterEval, filterSet, bounds)
	if err != nil {
		return EvidenceDiffResult{}, err
	}
	if offset > len(allChanges) {
		return EvidenceDiffResult{}, fmt.Errorf("%w: cursor offset %d exceeds total changes %d", ErrPaginationMismatch, offset, len(allChanges))
	}

	var updatedCurrentCount, staleRootCount, staleDescendantCount int
	for _, ch := range allChanges {
		switch ch.Kind {
		case ChangeUpdatedCurrent:
			updatedCurrentCount++
		case ChangeStaleDescendant:
			staleDescendantCount++
		default:
			staleRootCount++
		}
	}

	end := min(offset+bounds.PageSize, len(allChanges))
	pageItems := make([]EvidenceChange, end-offset)
	copy(pageItems, allChanges[offset:end])

	hasMore := end < len(allChanges)
	var nextCursor string
	if hasMore {
		nextCursor, err = encodeDiffCursor(diffCursorPayload{
			Version:           "v1",
			Offset:            end,
			BeforeHead:        beforeHead,
			AfterHead:         afterHead,
			BeforeEvaluatedAt: beforeAtUTC.Format(time.RFC3339Nano),
			EvaluatedAt:       nowUTC.Format(time.RFC3339Nano),
			RootFilterDigest:  filterDigest,
		})
		if err != nil {
			return EvidenceDiffResult{}, err
		}
	}

	bounds.WalkStepsUsed = walkSteps
	result := EvidenceDiffResult{
		Schema:               EvidenceDiffSchema,
		BeforeHead:           beforeHead,
		AfterHead:            afterHead,
		BeforeEvaluatedAt:    beforeAtUTC,
		EvaluatedAt:          nowUTC,
		TotalChanges:         len(allChanges),
		UpdatedCurrentCount:  updatedCurrentCount,
		StaleRootCount:       staleRootCount,
		StaleDescendantCount: staleDescendantCount,
		Bounds:               bounds,
		Page: EvidenceDiffPage{
			Offset:     offset,
			Limit:      bounds.PageSize,
			Returned:   len(pageItems),
			HasMore:    hasMore,
			NextCursor: nextCursor,
		},
		Changes: pageItems,
	}

	for i := 0; i < 4; i++ {
		encoded, err := json.Marshal(result)
		if err != nil {
			return EvidenceDiffResult{}, err
		}
		if len(encoded) == result.Bounds.PayloadBytes {
			break
		}
		result.Bounds.PayloadBytes = len(encoded)
	}
	if result.Bounds.PayloadBytes > bounds.MaxPayloadBytes {
		return EvidenceDiffResult{}, fmt.Errorf("%w: diff payload size %d exceeds max_payload_bytes %d", ErrBoundExceeded, result.Bounds.PayloadBytes, bounds.MaxPayloadBytes)
	}
	return result, nil
}

type graphEvalSnapshot struct {
	ordered []farigraph.EvaluatedClaimRecord
	byID    map[string]farigraph.EvaluatedClaimRecord
}

func evaluateGraphSnapshot(g *Graph, nowUTC time.Time) (graphEvalSnapshot, error) {
	sec, nsec, zero, _ := splitTime(nowUTC)
	res, err := farigraph.TryEvaluateAt(claimsToFariRecords(g), sec, nsec, zero)
	if err != nil {
		return graphEvalSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !res.Ok {
		return graphEvalSnapshot{}, mapFariReasonErr(res.Reason, res.Message)
	}
	byID := make(map[string]farigraph.EvaluatedClaimRecord, len(res.SummaryOrdered))
	for _, ev := range res.SummaryOrdered {
		byID[ev.ClaimId] = ev
	}
	// Preserve exact topological+expiry+id order for all evaluated claims.
	ordered := slices.Clone(res.SummaryOrdered)
	claims := g.claims
	slices.SortFunc(ordered, func(a, b farigraph.EvaluatedClaimRecord) int {
		if a.Depth != b.Depth {
			if a.Depth < b.Depth {
				return -1
			}
			return 1
		}
		ca := claims[a.ClaimId]
		cb := claims[b.ClaimId]
		if !ca.Expiry.Equal(cb.Expiry) {
			if ca.Expiry.Before(cb.Expiry) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ClaimId, b.ClaimId)
	})
	return graphEvalSnapshot{
		ordered: ordered,
		byID:    byID,
	}, nil
}

func resolveDiffBounds(opts EvidenceDiffOptions) (EvidenceDiffBounds, error) {
	pageSize := opts.PageSize
	if pageSize == 0 {
		pageSize = DefaultDiffPageSize
	} else if pageSize < 0 || pageSize > MaxDiffPageSize {
		return EvidenceDiffBounds{}, fmt.Errorf("%w: page_size %d out of [1, %d]", ErrInvalidInput, opts.PageSize, MaxDiffPageSize)
	}

	maxDepth := opts.MaxWalkDepth
	if maxDepth == 0 {
		maxDepth = DefaultDiffMaxWalkDepth
	} else if maxDepth < 0 || maxDepth > MaxDiffWalkDepthCeiling {
		return EvidenceDiffBounds{}, fmt.Errorf("%w: max_walk_depth %d out of [1, %d]", ErrInvalidInput, opts.MaxWalkDepth, MaxDiffWalkDepthCeiling)
	}

	maxSteps := opts.MaxWalkSteps
	if maxSteps == 0 {
		maxSteps = DefaultDiffMaxWalkSteps
	} else if maxSteps < 0 || maxSteps > MaxDiffWalkStepsCeiling {
		return EvidenceDiffBounds{}, fmt.Errorf("%w: max_walk_steps %d out of [1, %d]", ErrInvalidInput, opts.MaxWalkSteps, MaxDiffWalkStepsCeiling)
	}

	maxPayload := opts.MaxPayloadBytes
	if maxPayload == 0 {
		maxPayload = DefaultDiffMaxPayloadBytes
	} else if maxPayload < 0 || maxPayload > MaxDiffPayloadBytesCeiling {
		return EvidenceDiffBounds{}, fmt.Errorf("%w: max_payload_bytes %d out of [1, %d]", ErrInvalidInput, opts.MaxPayloadBytes, MaxDiffPayloadBytesCeiling)
	}

	return EvidenceDiffBounds{
		PageSize:        pageSize,
		MaxWalkDepth:    maxDepth,
		MaxWalkSteps:    maxSteps,
		MaxPayloadBytes: maxPayload,
	}, nil
}

func validateRootFilter(raw []string) (map[string]struct{}, string, error) {
	if len(raw) == 0 {
		return nil, "", nil
	}
	if len(raw) > 128 {
		return nil, "", fmt.Errorf("%w: root_claim_ids exceeds maximum of 128", ErrInvalidInput)
	}
	set := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, id := range raw {
		if err := validateClaimID(id); err != nil {
			return nil, "", err
		}
		if _, dup := set[id]; dup {
			continue
		}
		set[id] = struct{}{}
		out = append(out, id)
	}
	slices.Sort(out)
	return set, DigestString(strings.Join(out, "\x00")), nil
}

func resolveBeforeEvalTime(before *Graph, explicitBefore, nowUTC time.Time) (time.Time, error) {
	if !explicitBefore.IsZero() {
		beforeUTC := explicitBefore.UTC()
		if beforeUTC.After(nowUTC) {
			return time.Time{}, fmt.Errorf("%w: before_evaluated_at %s exceeds evaluation time %s", ErrInvalidInput, beforeUTC.Format(time.RFC3339Nano), nowUTC.Format(time.RFC3339Nano))
		}
		return beforeUTC, nil
	}
	var maxUpdated time.Time
	for _, id := range before.sortedIDs() {
		c := before.claims[id]
		if maxUpdated.IsZero() || c.UpdatedAt.After(maxUpdated) {
			maxUpdated = c.UpdatedAt.UTC()
		}
	}
	if maxUpdated.IsZero() || maxUpdated.After(nowUTC) {
		return nowUTC, nil
	}
	return maxUpdated, nil
}

func encodeDiffCursor(p diffCursorPayload) (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return diffCursorPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

func decodeDiffCursor(token string) (diffCursorPayload, error) {
	if !strings.HasPrefix(token, diffCursorPrefix) {
		return diffCursorPayload{}, fmt.Errorf("%w: invalid diff cursor prefix", ErrInvalidInput)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, diffCursorPrefix))
	if err != nil {
		return diffCursorPayload{}, fmt.Errorf("%w: invalid diff cursor encoding: %v", ErrInvalidInput, err)
	}
	var p diffCursorPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return diffCursorPayload{}, fmt.Errorf("%w: invalid diff cursor payload: %v", ErrInvalidInput, err)
	}
	if p.Version != "v1" || p.Offset < 0 || p.BeforeHead == "" || p.AfterHead == "" || p.EvaluatedAt == "" || p.BeforeEvaluatedAt == "" {
		return diffCursorPayload{}, fmt.Errorf("%w: incomplete diff cursor payload", ErrInvalidInput)
	}
	return p, nil
}

func computeOrderedChanges(
	before, after *Graph,
	beforeEval, afterEval graphEvalSnapshot,
	filterSet map[string]struct{},
	bounds EvidenceDiffBounds,
) ([]EvidenceChange, int, error) {
	if after.Len() == 0 {
		return []EvidenceChange{}, 0, nil
	}

	changedDirectly := make(map[string]bool, after.Len())
	hasChangedAncestor := make(map[string]bool, after.Len())

	for _, aev := range afterEval.ordered {
		id := aev.ClaimId
		ac := after.claims[id]
		bc, hasBefore := before.claims[id]
		bev, hasBeforeEv := beforeEval.byID[id]

		direct := !hasBefore || !hasBeforeEv ||
			claimStateChanged(bc, ac) ||
			bev.Expired != aev.Expired ||
			bev.Revoked != aev.Revoked ||
			bev.Stale != aev.Stale ||
			!staleReasonsEqual(bev.Reasons, aev.Reasons) ||
			!slices.Equal(bev.BlockingDependencies, aev.BlockingDependencies)
		changedDirectly[id] = direct

		for _, depID := range ac.Dependencies {
			if changedDirectly[depID] || hasChangedAncestor[depID] {
				hasChangedAncestor[id] = true
				break
			}
		}
	}

	// Build sorted forward adjacency for deterministic shortest-path lookup.
	dependents := make(map[string][]string, after.Len())
	for _, id := range after.sortedIDs() {
		c := after.claims[id]
		for _, depID := range c.Dependencies {
			dependents[depID] = append(dependents[depID], id)
		}
	}

	walker := &diffPathWalker{
		after:      after,
		afterEval:  afterEval.byID,
		dependents: dependents,
		maxDepth:   bounds.MaxWalkDepth,
		maxSteps:   bounds.MaxWalkSteps,
		bySource:   make(map[string]map[string]string),
	}

	out := make([]EvidenceChange, 0)
	for _, aev := range afterEval.ordered {
		id := aev.ClaimId
		affected := changedDirectly[id] || (aev.Stale && hasChangedAncestor[id])
		if !affected {
			continue
		}
		if err := walker.step(); err != nil {
			return nil, walker.steps, err
		}
		if int(aev.Depth) > bounds.MaxWalkDepth {
			return nil, walker.steps, fmt.Errorf("%w: claim %q depth %d exceeds max_walk_depth %d", ErrBoundExceeded, id, aev.Depth, bounds.MaxWalkDepth)
		}

		item, err := buildEvidenceChange(before, after, aev, walker)
		if err != nil {
			return nil, walker.steps, err
		}
		if len(filterSet) > 0 && !matchesRootFilter(item, filterSet) {
			continue
		}
		out = append(out, item)
	}
	return out, walker.steps, nil
}

func buildEvidenceChange(
	before, after *Graph,
	aev farigraph.EvaluatedClaimRecord,
	walker *diffPathWalker,
) (EvidenceChange, error) {
	id := aev.ClaimId
	ac := after.claims[id]
	bc, hasBefore := before.claims[id]
	var priorRev uint64
	var priorSHA string
	if hasBefore {
		priorRev = bc.Revision
		priorSHA = bc.EvidenceSHA256
	}

	reasons := reasonsFromFari(aev.Reasons)
	blocking := nonNilStrs(aev.BlockingDependencies)
	kind := classifyEvidenceChangeKind(id, aev.Stale, aev.Expired, aev.Revoked, reasons)

	item := EvidenceChange{
		ClaimID:               id,
		Kind:                  kind,
		Depth:                 int(aev.Depth),
		Current:               !aev.Stale && !aev.Expired && !aev.Revoked,
		Stale:                 aev.Stale,
		Expired:               aev.Expired,
		Revoked:               aev.Revoked,
		RequiresRevalidation:  aev.Stale,
		Expiry:                ac.Expiry.UTC(),
		PriorRevision:         priorRev,
		CurrentRevision:       ac.Revision,
		PriorEvidenceSHA256:   priorSHA,
		CurrentEvidenceSHA256: ac.EvidenceSHA256,
		StaleReasons:          reasons,
		BlockingDependencies:  blocking,
	}

	if !aev.Stale {
		item.RootClaimID = id
		item.RootClaimIDs = []string{id}
		item.PinnedPriorRevision = priorRev
		item.PinnedCurrentRevision = ac.Revision
		item.PinnedPriorEvidenceSHA256 = priorSHA
		item.PinnedCurrentEvidenceSHA256 = ac.EvidenceSHA256
		item.DependencyPath = []string{id}
		item.DependencyPaths = [][]string{{id}}
		item.Causes = []CausePin{{
			RootClaimID:           id,
			PinnedPriorRevision:   priorRev,
			PinnedCurrentRevision: ac.Revision,
			PriorEvidenceSHA256:   priorSHA,
			CurrentEvidenceSHA256: ac.EvidenceSHA256,
			DependencyPath:        []string{id},
		}}
		return item, nil
	}

	causes := make([]CausePin, 0, len(reasons))
	rootSet := make(map[string]struct{}, len(reasons))
	immSet := make(map[string]struct{}, len(reasons))
	paths := make([][]string, 0, len(reasons))
	pathSeen := make(map[string]struct{}, len(reasons))

	for _, r := range reasons {
		if err := walker.step(); err != nil {
			return EvidenceChange{}, err
		}
		path, err := walker.dependencyPath(r.SourceID, r.ViaID, id)
		if err != nil {
			return EvidenceChange{}, err
		}
		pin := resolveCausePin(before, after, ac, r, path)
		causes = append(causes, pin)
		if pin.RootClaimID != "" {
			rootSet[pin.RootClaimID] = struct{}{}
		}
		if pin.ImmediateCauseID != "" {
			immSet[pin.ImmediateCauseID] = struct{}{}
		}
		pathKey := strings.Join(path, "\x00")
		if _, dup := pathSeen[pathKey]; !dup {
			pathSeen[pathKey] = struct{}{}
			paths = append(paths, path)
		}
	}

	if len(causes) == 0 {
		rootSet[id] = struct{}{}
		paths = append(paths, []string{id})
		causes = append(causes, CausePin{
			RootClaimID:           id,
			PinnedPriorRevision:   priorRev,
			PinnedCurrentRevision: ac.Revision,
			PriorEvidenceSHA256:   priorSHA,
			CurrentEvidenceSHA256: ac.EvidenceSHA256,
			DependencyPath:        []string{id},
		})
	}

	rootIDs := sortedSetKeys(rootSet)
	immIDs := sortedSetKeys(immSet)

	primary := causes[0]
	item.RootClaimID = primary.RootClaimID
	item.RootClaimIDs = rootIDs
	if len(immIDs) > 0 {
		if primary.ImmediateCauseID != "" {
			item.ImmediateCause = primary.ImmediateCauseID
		} else {
			item.ImmediateCause = immIDs[0]
		}
		item.ImmediateCauses = immIDs
	}
	item.PinnedPriorRevision = primary.PinnedPriorRevision
	item.PinnedCurrentRevision = primary.PinnedCurrentRevision
	item.PinnedPriorEvidenceSHA256 = primary.PriorEvidenceSHA256
	item.PinnedCurrentEvidenceSHA256 = primary.CurrentEvidenceSHA256
	item.DependencyPath = slices.Clone(primary.DependencyPath)
	item.DependencyPaths = paths
	item.Causes = causes
	return item, nil
}

func resolveCausePin(
	before, after *Graph,
	ac Claim,
	r StaleReason,
	path []string,
) CausePin {
	rootID := r.SourceID
	if rootID == "" {
		rootID = ac.ID
	}
	pin := CausePin{
		RootClaimID:      rootID,
		ImmediateCauseID: r.ViaID,
		ReasonKind:       r.Kind,
		ReasonDetail:     r.Detail,
		DependencyPath:   path,
	}

	afterRoot, hasAfterRoot := after.claims[rootID]
	beforeRoot, hasBeforeRoot := before.claims[rootID]
	if hasAfterRoot {
		pin.PinnedCurrentRevision = afterRoot.Revision
		pin.CurrentEvidenceSHA256 = afterRoot.EvidenceSHA256
	}

	// Self-cause: report prior state of the root claim itself from before.
	if rootID == ac.ID || r.ViaID == "" {
		if hasBeforeRoot {
			pin.PinnedPriorRevision = beforeRoot.Revision
			pin.PriorEvidenceSHA256 = beforeRoot.EvidenceSHA256
		}
		return pin
	}

	// Direct dependency cause: prefer the dependent's pinned snapshot when it
	// diverges from afterRoot (captures tampered digests and stale revisions),
	// otherwise fall back to beforeRoot (captures time-only expiry or revocation).
	if rootID == r.ViaID {
		if snap, ok := ac.DependencySnapshots[rootID]; ok {
			if !hasAfterRoot || snap.Revision != afterRoot.Revision || snap.EvidenceSHA256 != afterRoot.EvidenceSHA256 {
				pin.PinnedPriorRevision = snap.Revision
				pin.PriorEvidenceSHA256 = snap.EvidenceSHA256
				return pin
			}
			if hasBeforeRoot {
				pin.PinnedPriorRevision = beforeRoot.Revision
				pin.PriorEvidenceSHA256 = beforeRoot.EvidenceSHA256
				return pin
			}
			pin.PinnedPriorRevision = snap.Revision
			pin.PriorEvidenceSHA256 = snap.EvidenceSHA256
			return pin
		}
	}

	// Transitive ancestor cause: prefer beforeRoot when it differs from afterRoot
	// (or for expiry/revocation), or fall back to the first hop's pinned snapshot
	// if beforeRoot already carried a tampered digest.
	if hasBeforeRoot {
		if !hasAfterRoot || beforeRoot.Revision != afterRoot.Revision || beforeRoot.EvidenceSHA256 != afterRoot.EvidenceSHA256 ||
			r.Kind == ReasonUpstreamExpired || r.Kind == ReasonUpstreamRevoked {
			pin.PinnedPriorRevision = beforeRoot.Revision
			pin.PriorEvidenceSHA256 = beforeRoot.EvidenceSHA256
			return pin
		}
	}
	if len(path) >= 2 {
		if hopClaim, ok := after.claims[path[1]]; ok {
			if snap, ok := hopClaim.DependencySnapshots[rootID]; ok {
				pin.PinnedPriorRevision = snap.Revision
				pin.PriorEvidenceSHA256 = snap.EvidenceSHA256
				return pin
			}
		}
	}
	if hasBeforeRoot {
		pin.PinnedPriorRevision = beforeRoot.Revision
		pin.PriorEvidenceSHA256 = beforeRoot.EvidenceSHA256
	}
	return pin
}

func classifyEvidenceChangeKind(id string, stale, expired, revoked bool, reasons []StaleReason) EvidenceChangeKind {
	if !stale {
		return ChangeUpdatedCurrent
	}
	if revoked {
		return ChangeRevokedRoot
	}
	hasSelfMismatch := false
	hasSelfStale := false
	for _, r := range reasons {
		if r.SourceID != id && r.ViaID != "" {
			continue
		}
		switch r.Kind {
		case ReasonRevoked:
			return ChangeRevokedRoot
		case ReasonSpeculumMismatch, ReasonSpeculumStale:
			hasSelfMismatch = true
		case ReasonExpired:
			// Evaluated below after checking higher-precedence mismatch reasons.
		default:
			if r.SourceID == id {
				hasSelfStale = true
			}
		}
	}
	if hasSelfMismatch {
		return ChangeMismatchRoot
	}
	if expired {
		return ChangeExpiredRoot
	}
	if hasSelfStale {
		return ChangeStaleRoot
	}
	return ChangeStaleDescendant
}

type diffPathWalker struct {
	after      *Graph
	afterEval  map[string]farigraph.EvaluatedClaimRecord
	dependents map[string][]string
	maxDepth   int
	maxSteps   int
	steps      int
	bySource   map[string]map[string]string
}

func (w *diffPathWalker) step() error {
	w.steps++
	if w.steps > w.maxSteps {
		return fmt.Errorf("%w: walk steps exceeded max_walk_steps %d", ErrBoundExceeded, w.maxSteps)
	}
	return nil
}

func (w *diffPathWalker) dependencyPath(sourceID, viaID, claimID string) ([]string, error) {
	if sourceID == "" || viaID == "" || sourceID == claimID {
		return []string{claimID}, nil
	}
	if sourceID == viaID {
		if w.maxDepth < 1 {
			return nil, fmt.Errorf("%w: dependency path exceeds max_walk_depth %d", ErrBoundExceeded, w.maxDepth)
		}
		return []string{sourceID, claimID}, nil
	}

	parentMap, ok := w.bySource[sourceID]
	if !ok {
		var err error
		parentMap, err = w.bfsFromSource(sourceID)
		if err != nil {
			return nil, err
		}
		w.bySource[sourceID] = parentMap
	}

	if _, reachable := parentMap[viaID]; !reachable {
		// Defensive fallback if a persisted stale reason references an indirect source
		// without a live stale chain to viaID; still enforce walk depth bound.
		if w.maxDepth < 2 {
			return nil, fmt.Errorf("%w: dependency path exceeds max_walk_depth %d", ErrBoundExceeded, w.maxDepth)
		}
		return []string{sourceID, viaID, claimID}, nil
	}

	rev := []string{viaID}
	cur := viaID
	for cur != sourceID {
		if err := w.step(); err != nil {
			return nil, err
		}
		prev, ok := parentMap[cur]
		if !ok || prev == cur {
			break
		}
		rev = append(rev, prev)
		cur = prev
	}
	slices.Reverse(rev)
	rev = append(rev, claimID)
	if len(rev)-1 > w.maxDepth {
		return nil, fmt.Errorf("%w: dependency path length %d exceeds max_walk_depth %d", ErrBoundExceeded, len(rev)-1, w.maxDepth)
	}
	return rev, nil
}

func (w *diffPathWalker) bfsFromSource(sourceID string) (map[string]string, error) {
	parent := make(map[string]string)
	if _, exists := w.after.claims[sourceID]; !exists {
		return parent, nil
	}
	parent[sourceID] = sourceID
	dist := map[string]int{sourceID: 0}
	queue := []string{sourceID}
	for qi := 0; qi < len(queue); qi++ {
		u := queue[qi]
		du := dist[u]
		if du >= w.maxDepth {
			continue
		}
		for _, v := range w.dependents[u] {
			if err := w.step(); err != nil {
				return nil, err
			}
			if !w.afterEval[v].Stale {
				continue
			}
			if _, seen := parent[v]; seen {
				continue
			}
			parent[v] = u
			dist[v] = du + 1
			queue = append(queue, v)
		}
	}
	return parent, nil
}

func claimStateChanged(a, b Claim) bool {
	if a.Revision != b.Revision ||
		a.EvidenceSHA256 != b.EvidenceSHA256 ||
		a.Statement != b.Statement ||
		a.Author != b.Author ||
		a.Confidence != b.Confidence ||
		!a.Expiry.UTC().Equal(b.Expiry.UTC()) ||
		a.CapsuleSHA256 != b.CapsuleSHA256 ||
		a.Verdict != b.Verdict ||
		a.VerificationMethod != b.VerificationMethod ||
		a.Revoked != b.Revoked ||
		a.RevocationRef != b.RevocationRef ||
		a.RevocationReason != b.RevocationReason ||
		!a.RevokedAt.UTC().Equal(b.RevokedAt.UTC()) ||
		a.ComponentKind != b.ComponentKind ||
		a.SignerID != b.SignerID ||
		a.SignerEd25519SHA256 != b.SignerEd25519SHA256 ||
		a.SourceRevision != b.SourceRevision ||
		a.RecipeDigest != b.RecipeDigest {
		return true
	}
	if !slices.Equal(a.Dependencies, b.Dependencies) {
		return true
	}
	return !maps.Equal(a.DependencySnapshots, b.DependencySnapshots)
}

func staleReasonsEqual(a, b []farigraph.StaleReasonRecord) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Kind != b[i].Kind || a[i].SourceId != b[i].SourceId || a[i].ViaId != b[i].ViaId || a[i].Detail != b[i].Detail {
			return false
		}
	}
	return true
}

func matchesRootFilter(item EvidenceChange, filterSet map[string]struct{}) bool {
	if _, ok := filterSet[item.ClaimID]; ok {
		return true
	}
	for _, r := range item.RootClaimIDs {
		if _, ok := filterSet[r]; ok {
			return true
		}
	}
	return false
}

func sortedSetKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
