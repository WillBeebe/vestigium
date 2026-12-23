package vestigium

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/vestigium/internal/fariclaims"
	"github.com/WillBeebe/vestigium/internal/farigraph"
	"github.com/WillBeebe/vestigium/internal/farireceipt"
	"github.com/WillBeebe/vestigium/internal/farispeculum"
)

const (
	speculumReceiptSchema          = "speculum/receipt/v1"
	vestigiumSpeculumReceiptSchema = "vestigium/speculum-receipt/v1"
	speculumComparisonSchema       = "speculum/comparison-report/v1"
	speculumQuorumReportSchema     = "speculum/quorum-report/v1"
	nectereReceiptSchema           = "nectere/reproduction-receipt/v1"
)

// SpeculumDependencyInput represents an upstream artifact or claim dependency
// recorded in a Speculum receipt or capsule.
type SpeculumDependencyInput struct {
	Name    string `json:"name"`
	ClaimID string `json:"claim_id,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Author  string `json:"author,omitempty"`
}

// SpeculumIdentityInput represents a signing builder, witness, or capsule
// sealer identity bound to a Speculum verification.
type SpeculumIdentityInput struct {
	BuilderID     string `json:"builder_id,omitempty"`
	Role          string `json:"role,omitempty"`
	SignerID      string `json:"signer_id"`
	Ed25519SHA256 string `json:"ed25519_sha256,omitempty"`
	OperatorID    string `json:"operator_id,omitempty"`
	HostID        string `json:"host_id,omitempty"`
	Revoked       bool   `json:"revoked,omitempty"`
}

// SpeculumReceiptInput supplies normalized Speculum capsule/receipt inputs
// mapped into Vestigium claims for selective continuous re-reproduction.
type SpeculumReceiptInput struct {
	Schema             string                    `json:"schema,omitempty"`
	ClaimPrefix        string                    `json:"claim_prefix,omitempty"`
	TargetClaimID      string                    `json:"target_claim_id,omitempty"`
	ArtifactName       string                    `json:"artifact_name,omitempty"`
	ArtifactSHA256     string                    `json:"artifact_sha256,omitempty"`
	CapsuleSHA256      string                    `json:"capsule_sha256,omitempty"`
	SourceRevision     string                    `json:"source_revision,omitempty"`
	SourceSHA256       string                    `json:"source_sha256,omitempty"`
	RecipeDigest       string                    `json:"recipe_digest,omitempty"`
	ToolchainDigest    string                    `json:"toolchain_digest,omitempty"`
	EnvironmentDigest  string                    `json:"environment_digest,omitempty"`
	EnvironmentClaims  map[string]string         `json:"environment_claims,omitempty"`
	Dependencies       []SpeculumDependencyInput `json:"dependencies,omitempty"`
	ModelDigest        string                    `json:"model_digest,omitempty"`
	ModelName          string                    `json:"model_name,omitempty"`
	TestSuiteDigest    string                    `json:"test_suite_digest,omitempty"`
	TestSuiteName      string                    `json:"test_suite_name,omitempty"`
	Verdict            string                    `json:"verdict"`
	VerificationMethod string                    `json:"verification_method,omitempty"`
	MethodPolicySHA256 string                    `json:"method_policy_sha256,omitempty"`
	Author             string                    `json:"author,omitempty"`
	Signers            []SpeculumIdentityInput   `json:"signers,omitempty"`
	ExtraDependencies  []string                  `json:"extra_dependencies,omitempty"`
	Confidence         *float64                  `json:"confidence,omitempty"`
	Expiry             time.Time                 `json:"expiry,omitzero"`
	ExpiresAtUTC       string                    `json:"expires_at_utc,omitempty"`
}

// IngestOptions configures verification and claim mapping for IngestReceipt
// and IngestCapsule.
type IngestOptions struct {
	ClaimPrefix       string
	TargetClaimID     string
	PinnedKeys        []NexPublic
	RevocationKeys    []NexPublic
	ExtraDependencies []string
	Confidence        *float64
	Expiry            time.Time
}

// IngestResult summarizes the claims created, updated, or invalidated when
// ingesting a Speculum capsule or receipt.
type IngestResult struct {
	TargetClaimID      string         `json:"target_claim_id"`
	Verdict            string         `json:"verdict"`
	VerificationMethod string         `json:"verification_method,omitempty"`
	CapsuleSHA256      string         `json:"capsule_sha256,omitempty"`
	AddedClaims        []string       `json:"added_claims"`
	RevisedClaims      []string       `json:"revised_claims"`
	UnchangedClaims    []string       `json:"unchanged_claims"`
	InputClaims        []string       `json:"input_claims"`
	AppliedRevocations []RevokeResult `json:"applied_revocations,omitempty"`
	ReproPlan          ReproPlan      `json:"repro_plan"`
}

// ReproPlanOptions controls filtering when computing a selective
// re-reproduction plan.
type ReproPlanOptions struct {
	TargetIDs      []string
	ComponentKinds []string
}

// ReproPlanItem describes a single claim scheduled for selective re-reproduction
// or credential replacement in topological order.
type ReproPlanItem struct {
	Priority             int           `json:"priority"`
	ClaimID              string        `json:"claim_id"`
	ComponentKind        string        `json:"component_kind,omitempty"`
	Depth                int           `json:"depth"`
	Revision             uint64        `json:"revision"`
	Author               string        `json:"author"`
	SignerID             string        `json:"signer_id,omitempty"`
	Verdict              string        `json:"verdict,omitempty"`
	VerificationMethod   string        `json:"verification_method,omitempty"`
	CapsuleSHA256        string        `json:"capsule_sha256,omitempty"`
	SourceRevision       string        `json:"source_revision,omitempty"`
	RecipeDigest         string        `json:"recipe_digest,omitempty"`
	EvidenceSHA256       string        `json:"evidence_sha256"`
	Expiry               time.Time     `json:"expiry"`
	Expired              bool          `json:"expired"`
	Revoked              bool          `json:"revoked,omitempty"`
	RevocationRef        string        `json:"revocation_ref,omitempty"`
	Action               string        `json:"action"`
	Reasons              []StaleReason `json:"reasons"`
	BlockingDependencies []string      `json:"blocking_dependencies"`
	TriggeringInputs     []string      `json:"triggering_inputs,omitempty"`
}

// ReproPlan captures the topologically sorted selective re-reproduction queue
// alongside unaffected fresh claims.
type ReproPlan struct {
	EvaluatedAt      time.Time       `json:"evaluated_at"`
	TotalClaims      int             `json:"total_claims"`
	AffectedCount    int             `json:"affected_count"`
	UnaffectedClaims []string        `json:"unaffected_claims"`
	Queue            []ReproPlanItem `json:"queue"`
}

// Revoke verifies a signed speculum/revocation/v1 record against pinnedKeys
// and revokes all matching claims when EffectiveAt <= now, transitively
// invalidating downstream dependents.
func (g *Graph) Revoke(rec RevocationRecord, pinnedKeys []NexPublic, now time.Time) (RevokeResult, error) {
	nowUTC, err := validateNow(now)
	if err != nil {
		return RevokeResult{}, err
	}
	vr, err := VerifyRevocationRecord(rec, pinnedKeys)
	if err != nil {
		return RevokeResult{}, err
	}
	if nowUTC.Before(vr.EffectiveAt) {
		return RevokeResult{
			TargetKind:            vr.Payload.TargetKind,
			TargetValue:           vr.Payload.TargetValue,
			RevokedClaims:         []string{},
			InvalidatedDependents: []string{},
			RevocationRef:         vr.PacketHash,
			Reason:                vr.Payload.Reason,
			EffectiveAt:           vr.EffectiveAt,
		}, nil
	}
	return g.applyVerifiedRevocation(vr, nowUTC)
}

func (g *Graph) applyVerifiedRevocation(vr VerifiedRevocation, nowUTC time.Time) (RevokeResult, error) {
	sec, nsec, zero, _ := splitTime(nowUTC)
	res, err := farigraph.TryApplyVerifiedRevocation(
		claimsToFariRecords(g),
		vr.Payload.TargetKind,
		vr.Payload.TargetValue,
		vr.Payload.Reason,
		vr.PacketHash,
		sec, nsec, zero,
	)
	return g.finishRevoke(res, err, nowUTC)
}

// IngestSpeculumReceipt maps normalized Speculum inputs (source, recipe,
// toolchain/environment, dependencies, model, signing identities, test suite)
// and the target reproduced artifact claim into the Vestigium DAG atomically.
func (g *Graph) IngestSpeculumReceipt(in SpeculumReceiptInput, now time.Time) (IngestResult, error) {
	nowUTC, err := validateNow(now)
	if err != nil {
		return IngestResult{}, err
	}
	plan, err := farispeculum.TryPrepareIngest(toFariReceiptInput(in), existingSummaries(g), now.IsZero())
	if err != nil {
		return IngestResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !plan.Ok {
		return IngestResult{}, mapFariReasonErr(plan.Reason, plan.Message)
	}

	var expiryUTC time.Time
	switch {
	case plan.ExpiryFromNow24h:
		expiryUTC = nowUTC.Add(24 * time.Hour)
	case plan.NeedsParseExpiresUtc:
		parsed, err := time.Parse(time.RFC3339Nano, plan.ExpiresAtUtc)
		if err != nil {
			return IngestResult{}, fmt.Errorf("%w: invalid expires_at_utc %q: %v", ErrInvalidInput, plan.ExpiresAtUtc, err)
		}
		expiryUTC = parsed.UTC()
	default:
		expiryUTC = time.Unix(plan.ExpirySec, plan.ExpiryNsec).UTC()
	}

	envSHA := ""
	if plan.EnvRawSha != "" {
		if norm, err := NormalizeSHA256(plan.EnvRawSha); err == nil {
			envSHA = norm
		} else {
			envSHA = DigestString("env:" + plan.EnvRawSha)
		}
	} else if plan.EnvClaimsPreimage != "" {
		envSHA = DigestString(plan.EnvClaimsPreimage)
	}
	tcSHA := envSHA
	if plan.TcRawSha != "" {
		rawTC, err := NormalizeSHA256(plan.TcRawSha)
		if err != nil {
			rawTC = DigestString("toolchain:" + plan.TcRawSha)
		}
		if envSHA == "" {
			tcSHA = rawTC
		} else {
			tcSHA = DigestString("toolchain:" + rawTC + "\nenv:" + envSHA)
		}
	}

	candidate := g.Clone()
	added := make([]string, 0)
	revised := make([]string, 0)
	unchanged := make([]string, 0)
	inputClaimIDs := make([]string, 0)
	depSet := make(map[string]struct{})
	addDep := func(id string) {
		if _, seen := depSet[id]; !seen {
			depSet[id] = struct{}{}
			inputClaimIDs = append(inputClaimIDs, id)
		}
	}

	targetID := plan.TargetClaimId
	for _, op := range plan.Ops {
		if op.Kind == "link" {
			addDep(op.Id)
			continue
		}
		claimID := op.Id
		if op.IdNeedsHash {
			claimID, err = buildChildClaimID(op.IdPrefix, op.IdSuffix)
			if err != nil {
				return IngestResult{}, err
			}
		}
		sha := op.EvidenceSha256
		switch {
		case op.DigestKind == "toolchain_env":
			sha = tcSHA
		case op.IsTarget && sha == "":
			sha = DigestString(fmt.Sprintf("speculum-target:%s:%s:%s:%s", claimID, plan.Verdict, in.SourceRevision, in.RecipeDigest))
		case sha == "":
			sha = DigestString(op.DigestPreimage)
		}

		stmt := op.Statement
		if op.IsTarget {
			targetID = claimID
			if op.IdNeedsHash && strings.TrimSpace(in.ArtifactName) == "" {
				stmt = fmt.Sprintf("Speculum artifact %s verdict=%s", claimID, plan.Verdict)
				if plan.VerificationMethod != "" {
					stmt += " method=" + plan.VerificationMethod
				}
			}
		} else if stmt == "" {
			switch {
			case op.DigestKind == "dep_sha":
				base := op.StmtPrefix
				if op.IdNeedsHash && base == "Dependency " {
					base = "Dependency " + claimID
				}
				stmt = base + " (" + sha[:12] + ")"
			case strings.HasSuffix(op.StmtPrefix, " "):
				stmt = op.StmtPrefix + sha[:12]
			default:
				stmt = op.StmtPrefix
			}
		}

		var deps []string
		if op.IsTarget {
			deps = slices.Clone(inputClaimIDs)
			slices.Sort(deps)
		} else {
			addDep(claimID)
		}

		state, err := candidate.upsertClaim(ClaimInput{
			ID:                  claimID,
			Statement:           stmt,
			EvidenceSHA256:      sha,
			Author:              op.Author,
			Dependencies:        deps,
			Confidence:          op.Confidence,
			Expiry:              expiryUTC,
			CapsuleSHA256:       op.CapsuleSha256,
			Verdict:             op.Verdict,
			VerificationMethod:  op.VerificationMethod,
			Revoked:             op.Revoked,
			ComponentKind:       op.ComponentKind,
			SignerID:            op.SignerId,
			SignerEd25519SHA256: op.SignerEd25519Sha256,
			SourceRevision:      op.SourceRevision,
			RecipeDigest:        op.RecipeDigest,
		}, nowUTC)
		if err != nil {
			return IngestResult{}, err
		}
		switch state {
		case "added":
			added = append(added, claimID)
		case "revised":
			revised = append(revised, claimID)
		case "unchanged":
			unchanged = append(unchanged, claimID)
		}
	}

	reproPlan, err := candidate.BuildReproPlan(nowUTC, ReproPlanOptions{})
	if err != nil {
		return IngestResult{}, err
	}

	g.claims = candidate.claims
	slices.Sort(added)
	slices.Sort(revised)
	slices.Sort(unchanged)
	slices.Sort(inputClaimIDs)

	return IngestResult{
		TargetClaimID:      targetID,
		Verdict:            plan.Verdict,
		VerificationMethod: plan.VerificationMethod,
		CapsuleSHA256:      plan.CapsuleSha256,
		AddedClaims:        added,
		RevisedClaims:      revised,
		UnchangedClaims:    unchanged,
		InputClaims:        inputClaimIDs,
		ReproPlan:          reproPlan,
	}, nil
}

// IngestReceipt decodes an external Speculum or Nectere reproduction receipt
// JSON payload and maps it into Vestigium claims.
func (g *Graph) IngestReceipt(raw []byte, opts IngestOptions, now time.Time) (IngestResult, error) {
	nowUTC, err := validateNow(now)
	if err != nil {
		return IngestResult{}, err
	}
	in, err := parseReceiptInputJSON(raw)
	if err != nil {
		return IngestResult{}, err
	}
	applyIngestOptions(&in, opts)
	return g.IngestSpeculumReceipt(in, nowUTC)
}

// IngestCapsule verifies a .speculum deterministic ZIP archive (seal.faris
// against PinnedKeys, manifest.json tree_sha256, entry presence/redactions, and
// revocations/* against RevocationKeys), registers its claims, and cascades
// any verified revocations.
func (g *Graph) IngestCapsule(capsuleBytes []byte, opts IngestOptions, now time.Time) (IngestResult, error) {
	nowUTC, err := validateNow(now)
	if err != nil {
		return IngestResult{}, err
	}
	parsed, err := verifyAndParseCapsule(capsuleBytes, opts.PinnedKeys, opts.RevocationKeys, nowUTC)
	if err != nil {
		return IngestResult{}, err
	}
	in, err := buildReceiptInputFromCapsule(parsed)
	if err != nil {
		return IngestResult{}, err
	}
	applyIngestOptions(&in, opts)

	candidate := g.Clone()
	res, err := candidate.IngestSpeculumReceipt(in, nowUTC)
	if err != nil {
		return IngestResult{}, err
	}
	for _, vr := range parsed.Revocations {
		if nowUTC.Before(vr.EffectiveAt) {
			continue
		}
		revRes, err := candidate.applyVerifiedRevocation(vr, nowUTC)
		if err != nil {
			return IngestResult{}, err
		}
		res.AppliedRevocations = append(res.AppliedRevocations, revRes)
	}
	res.ReproPlan, err = candidate.BuildReproPlan(nowUTC, ReproPlanOptions{})
	if err != nil {
		return IngestResult{}, err
	}
	g.claims = candidate.claims
	return res, nil
}

// BuildReproPlan computes a topologically sorted selective re-reproduction
// queue at explicit timestamp now, isolating affected stale/expired/revoked
// claims while listing unaffected fresh claims.
func (g *Graph) BuildReproPlan(now time.Time, opts ReproPlanOptions) (ReproPlan, error) {
	sec, nsec, zero, _ := splitTime(now)
	res, err := farigraph.TryBuildReproPlan(
		claimsToFariRecords(g),
		nonNilStrs(opts.TargetIDs),
		nonNilStrs(opts.ComponentKinds),
		sec, nsec, zero,
	)
	if err != nil {
		return ReproPlan{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !res.Ok {
		return ReproPlan{}, mapFariReasonErr(res.Reason, res.Message)
	}
	queue := make([]ReproPlanItem, 0, len(res.Queue))
	for _, item := range res.Queue {
		c := g.claims[item.ClaimId]
		queue = append(queue, ReproPlanItem{
			Priority:             int(item.Priority),
			ClaimID:              c.ID,
			ComponentKind:        c.ComponentKind,
			Depth:                int(item.Depth),
			Revision:             c.Revision,
			Author:               c.Author,
			SignerID:             c.SignerID,
			Verdict:              c.Verdict,
			VerificationMethod:   c.VerificationMethod,
			CapsuleSHA256:        c.CapsuleSHA256,
			SourceRevision:       c.SourceRevision,
			RecipeDigest:         c.RecipeDigest,
			EvidenceSHA256:       c.EvidenceSHA256,
			Expiry:               c.Expiry.UTC(),
			Expired:              item.Expired,
			Revoked:              item.Revoked,
			RevocationRef:        c.RevocationRef,
			Action:               item.Action,
			Reasons:              reasonsFromFari(item.Reasons),
			BlockingDependencies: nonNilStrs(item.BlockingDependencies),
			TriggeringInputs:     nonNilStrs(item.TriggeringInputs),
		})
	}
	return ReproPlan{
		EvaluatedAt:      now.UTC(),
		TotalClaims:      int(res.TotalClaims),
		AffectedCount:    int(res.AffectedCount),
		UnaffectedClaims: nonNilStrs(res.UnaffectedClaims),
		Queue:            queue,
	}, nil
}

func (g *Graph) upsertClaim(in ClaimInput, nowUTC time.Time) (string, error) {
	existing, exists := g.claims[in.ID]
	if !exists {
		if _, err := g.Add(in, nowUTC); err != nil {
			return "", err
		}
		return "added", nil
	}

	seen := make(map[string]struct{}, len(in.Dependencies))
	deps := make([]string, 0, len(in.Dependencies))
	for _, dep := range in.Dependencies {
		if dep == "" {
			return "", fmt.Errorf("%w: dependency id must not be empty", ErrInvalidInput)
		}
		if dep == in.ID {
			return "", fmt.Errorf("%w: claim %s cannot depend on itself", ErrCycle, in.ID)
		}
		if _, dup := seen[dep]; dup {
			return "", fmt.Errorf("%w: duplicate dependency %q on claim %s", ErrInvalidInput, dep, in.ID)
		}
		if _, ok := g.claims[dep]; !ok {
			return "", fmt.Errorf("%w: claim %s references unknown dependency %q", ErrMissingReference, in.ID, dep)
		}
		seen[dep] = struct{}{}
		deps = append(deps, dep)
	}
	slices.Sort(deps)

	snapsMatch := true
	for _, depID := range deps {
		dep := g.claims[depID]
		snap, ok := existing.DependencySnapshots[depID]
		if !ok || snap.Revision != dep.Revision || snap.EvidenceSHA256 != dep.EvidenceSHA256 {
			snapsMatch = false
			break
		}
	}

	expiryUTC, err := validateExpiry(in.Expiry)
	if err != nil {
		return "", err
	}
	dec, err := farispeculum.TryDecideUpsert(
		toExistingSummary(existing),
		in.EvidenceSHA256, in.Author, deps, snapsMatch,
		in.Verdict, in.VerificationMethod, in.CapsuleSHA256, in.ComponentKind,
		in.SignerID, in.SignerEd25519SHA256, in.SourceRevision, in.RecipeDigest,
		expiryUTC.Unix(), int64(expiryUTC.Nanosecond()), expiryUTC.IsZero(), in.Revoked,
	)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !dec.Ok {
		return "", mapFariReasonErr(dec.Reason, dec.Message)
	}
	if !dec.Changed {
		return "unchanged", nil
	}

	stmt := in.Statement
	rev := ClaimRevision{
		ID:                  in.ID,
		Statement:           &stmt,
		EvidenceSHA256:      &dec.EvidenceSha256,
		Author:              &dec.Author,
		Dependencies:        &deps,
		Confidence:          &in.Confidence,
		Expiry:              &expiryUTC,
		CapsuleSHA256:       &dec.CapsuleSha256,
		Verdict:             &dec.Verdict,
		VerificationMethod:  &dec.VerificationMethod,
		ComponentKind:       &dec.ComponentKind,
		SignerID:            &dec.SignerId,
		SignerEd25519SHA256: &dec.SignerEd25519Sha256,
		SourceRevision:      &dec.SourceRevision,
		RecipeDigest:        &dec.RecipeDigest,
	}
	if in.Revoked && !existing.Revoked {
		t := true
		rev.Revoked = &t
	}
	if _, err := g.Revise(rev, nowUTC); err != nil {
		return "", err
	}
	return "revised", nil
}

func applyIngestOptions(in *SpeculumReceiptInput, opts IngestOptions) {
	if opts.ClaimPrefix != "" {
		in.ClaimPrefix = opts.ClaimPrefix
	}
	if opts.TargetClaimID != "" {
		in.TargetClaimID = opts.TargetClaimID
	}
	if len(opts.ExtraDependencies) > 0 {
		in.ExtraDependencies = append(in.ExtraDependencies, opts.ExtraDependencies...)
	}
	if opts.Confidence != nil {
		in.Confidence = opts.Confidence
	}
	if !opts.Expiry.IsZero() {
		in.Expiry = opts.Expiry.UTC()
	}
}

func buildChildClaimID(prefix, suffix string) (string, error) {
	h := DigestString(prefix + "/" + suffix)
	res, err := fariclaims.TryPlanChildClaimId(prefix, suffix, h[:12], h[:24])
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !res.Ok {
		return "", mapFariReasonErr(res.Reason, res.Message)
	}
	return res.Id, nil
}

func sanitizeIDToken(raw string) string {
	res, err := fariclaims.TrySanitizeIdToken(raw)
	if err != nil {
		return ""
	}
	return res
}

func earliestNonEmptyUTC(candidates ...string) string {
	res, err := farireceipt.TryEarliestUtc(nonNilStrs(candidates))
	if err != nil {
		return ""
	}
	return res
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func toExistingSummary(c Claim) farispeculum.ExistingSummary {
	return farispeculum.ExistingSummary{
		Id:                  c.ID,
		Revision:            c.Revision,
		EvidenceSha256:      c.EvidenceSHA256,
		Author:              c.Author,
		Dependencies:        nonNilStrs(c.Dependencies),
		ExpirySec:           c.Expiry.UTC().Unix(),
		ExpiryNsec:          int64(c.Expiry.UTC().Nanosecond()),
		ExpiryZero:          c.Expiry.IsZero(),
		Stale:               c.Stale,
		Verdict:             c.Verdict,
		VerificationMethod:  c.VerificationMethod,
		CapsuleSha256:       c.CapsuleSHA256,
		ComponentKind:       c.ComponentKind,
		SignerId:            c.SignerID,
		SignerEd25519Sha256: c.SignerEd25519SHA256,
		SourceRevision:      c.SourceRevision,
		RecipeDigest:        c.RecipeDigest,
		Revoked:             c.Revoked,
	}
}

func existingSummaries(g *Graph) []farispeculum.ExistingSummary {
	out := make([]farispeculum.ExistingSummary, 0, len(g.claims))
	for _, id := range g.sortedIDs() {
		out = append(out, toExistingSummary(g.claims[id]))
	}
	return out
}

func toFariReceiptInput(in SpeculumReceiptInput) farispeculum.ReceiptInput {
	envClaims := make([]farispeculum.EnvClaimKV, 0, len(in.EnvironmentClaims))
	for k, v := range in.EnvironmentClaims {
		envClaims = append(envClaims, farispeculum.EnvClaimKV{Key: k, Val: v})
	}
	deps := make([]farispeculum.DepInputItem, 0, len(in.Dependencies))
	for _, d := range in.Dependencies {
		deps = append(deps, farispeculum.DepInputItem{Name: d.Name, ClaimId: d.ClaimID, Sha256: d.SHA256, Author: d.Author})
	}
	signers := make([]farispeculum.SignerInputItem, 0, len(in.Signers))
	for _, s := range in.Signers {
		signers = append(signers, farispeculum.SignerInputItem{
			BuilderId: s.BuilderID, Role: s.Role, SignerId: s.SignerID,
			Ed25519Sha256: s.Ed25519SHA256, OperatorId: s.OperatorID, HostId: s.HostID, Revoked: s.Revoked,
		})
	}
	var conf float64
	if in.Confidence != nil {
		conf = *in.Confidence
	}
	return farispeculum.ReceiptInput{
		Schema: in.Schema, ClaimPrefix: in.ClaimPrefix, TargetClaimId: in.TargetClaimID,
		ArtifactName: in.ArtifactName, ArtifactSha256: in.ArtifactSHA256, CapsuleSha256: in.CapsuleSHA256,
		SourceRevision: in.SourceRevision, SourceSha256: in.SourceSHA256, RecipeDigest: in.RecipeDigest,
		ToolchainDigest: in.ToolchainDigest, EnvironmentDigest: in.EnvironmentDigest,
		EnvClaims: envClaims, Dependencies: deps,
		ModelDigest: in.ModelDigest, ModelName: in.ModelName,
		TestSuiteDigest: in.TestSuiteDigest, TestSuiteName: in.TestSuiteName,
		Verdict: in.Verdict, VerificationMethod: in.VerificationMethod,
		MethodPolicySha256: in.MethodPolicySHA256, Author: in.Author,
		Signers: signers, ExtraDependencies: nonNilStrs(in.ExtraDependencies),
		HasConfidence: in.Confidence != nil, Confidence: conf,
		ExpirySec: in.Expiry.UTC().Unix(), ExpiryNsec: int64(in.Expiry.UTC().Nanosecond()), ExpiryZero: in.Expiry.IsZero(),
		ExpiresAtUtc:  in.ExpiresAtUTC,
		OptExpiryZero: true,
	}
}
