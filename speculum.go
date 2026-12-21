package vestigium

import (
	"fmt"
	"slices"
	"strings"
	"time"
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
	matched := make([]string, 0)
	target := vr.Payload.TargetValue
	for _, id := range g.sortedIDs() {
		c := g.claims[id]
		var hit bool
		switch vr.Payload.TargetKind {
		case "signer_id":
			hit = claimMatchesIdentity(c, target, target)
		case "ed25519_sha256":
			hit = c.SignerEd25519SHA256 == target || (c.ComponentKind == "identity" && c.EvidenceSHA256 == target)
		case "artifact_sha256":
			hit = c.EvidenceSHA256 == target
		case "recipe_digest":
			hit = c.RecipeDigest == target || (c.ComponentKind == "recipe" && c.EvidenceSHA256 == target)
		case "capsule_sha256":
			hit = c.CapsuleSHA256 == target
		}
		if hit {
			if !c.CreatedAt.IsZero() && nowUTC.Before(c.CreatedAt) {
				return RevokeResult{}, fmt.Errorf("%w: revocation timestamp %s precedes claim %s created_at %s",
					ErrInvalidInput, nowUTC.Format(time.RFC3339Nano), c.ID, c.CreatedAt.UTC().Format(time.RFC3339Nano))
			}
			matched = append(matched, id)
		}
	}
	return g.finalizeMultiRevoke(vr.Payload.TargetKind, target, matched, vr.Payload.Reason, vr.PacketHash, nowUTC), nil
}

// IngestSpeculumReceipt maps normalized Speculum inputs (source, recipe,
// toolchain/environment, dependencies, model, signing identities, test suite)
// and the target reproduced artifact claim into the Vestigium DAG atomically.
func (g *Graph) IngestSpeculumReceipt(in SpeculumReceiptInput, now time.Time) (IngestResult, error) {
	nowUTC, err := validateNow(now)
	if err != nil {
		return IngestResult{}, err
	}
	verdict, err := validateVerdict(in.Verdict)
	if err != nil {
		return IngestResult{}, err
	}
	if verdict == "" {
		return IngestResult{}, fmt.Errorf("%w: speculum verdict is required", ErrInvalidInput)
	}
	method, err := validateOptionalSafeText("verification_method", in.VerificationMethod, 64)
	if err != nil {
		return IngestResult{}, err
	}
	method = strings.ToLower(method)
	capsuleSHA, err := validateOptionalSHA256("capsule_sha256", in.CapsuleSHA256)
	if err != nil {
		return IngestResult{}, err
	}
	expiryUTC, err := resolveIngestExpiry(in.Expiry, in.ExpiresAtUTC, nowUTC)
	if err != nil {
		return IngestResult{}, err
	}
	conf, err := resolveIngestConfidence(in.Confidence, verdict)
	if err != nil {
		return IngestResult{}, err
	}

	prefix := strings.TrimSpace(in.ClaimPrefix)
	if prefix == "" {
		prefix = deriveClaimPrefix(in)
	}
	if err := validateClaimID(prefix); err != nil {
		return IngestResult{}, fmt.Errorf("%w: invalid claim prefix %q: %v", ErrInvalidInput, prefix, err)
	}

	targetID := strings.TrimSpace(in.TargetClaimID)
	if targetID == "" {
		var err error
		targetID, err = buildChildClaimID(prefix, "artifact")
		if err != nil {
			return IngestResult{}, err
		}
	} else if err := validateClaimID(targetID); err != nil {
		return IngestResult{}, err
	}

	defaultAuthor := strings.TrimSpace(in.Author)
	if defaultAuthor == "" {
		if len(in.Signers) > 0 {
			defaultAuthor = firstNonEmpty(in.Signers[0].BuilderID, in.Signers[0].SignerID)
		}
	}
	if defaultAuthor == "" {
		defaultAuthor = "speculum"
	}
	if _, err := validateAuthor(defaultAuthor); err != nil {
		return IngestResult{}, err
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

	recordUpsert := func(ci ClaimInput) error {
		state, err := candidate.upsertClaim(ci, nowUTC)
		if err != nil {
			return err
		}
		switch state {
		case "added":
			added = append(added, ci.ID)
		case "revised":
			revised = append(revised, ci.ID)
		case "unchanged":
			unchanged = append(unchanged, ci.ID)
		}
		return nil
	}

	// 1. Source input claim.
	if in.SourceSHA256 != "" || in.SourceRevision != "" {
		srcID, err := buildChildClaimID(prefix, "source")
		if err != nil {
			return IngestResult{}, err
		}
		srcDigest, err := resolveComponentDigest("source", in.SourceSHA256, in.SourceRevision)
		if err != nil {
			return IngestResult{}, err
		}
		if err := recordUpsert(ClaimInput{
			ID:             srcID,
			Statement:      fmt.Sprintf("Source revision %s", firstNonEmpty(in.SourceRevision, srcDigest[:12])),
			EvidenceSHA256: srcDigest,
			Author:         defaultAuthor,
			Confidence:     1.0,
			Expiry:         expiryUTC,
			CapsuleSHA256:  capsuleSHA,
			ComponentKind:  "source",
			SourceRevision: in.SourceRevision,
		}); err != nil {
			return IngestResult{}, err
		}
		addDep(srcID)
	}

	// 2. Recipe input claim.
	if in.RecipeDigest != "" {
		recID, err := buildChildClaimID(prefix, "recipe")
		if err != nil {
			return IngestResult{}, err
		}
		recSHA, err := resolveComponentDigest("recipe", in.RecipeDigest, in.RecipeDigest)
		if err != nil {
			return IngestResult{}, err
		}
		if err := recordUpsert(ClaimInput{
			ID:             recID,
			Statement:      fmt.Sprintf("Build recipe %s", recSHA[:12]),
			EvidenceSHA256: recSHA,
			Author:         defaultAuthor,
			Confidence:     1.0,
			Expiry:         expiryUTC,
			CapsuleSHA256:  capsuleSHA,
			ComponentKind:  "recipe",
			RecipeDigest:   in.RecipeDigest,
		}); err != nil {
			return IngestResult{}, err
		}
		addDep(recID)
	}

	// 3. Toolchain / Environment input claim.
	if in.ToolchainDigest != "" || in.EnvironmentDigest != "" || len(in.EnvironmentClaims) > 0 {
		tcID, err := buildChildClaimID(prefix, "toolchain")
		if err != nil {
			return IngestResult{}, err
		}
		tcSHA, compKind, err := resolveToolchainEnvDigest(in.ToolchainDigest, in.EnvironmentDigest, in.EnvironmentClaims)
		if err != nil {
			return IngestResult{}, err
		}
		if err := recordUpsert(ClaimInput{
			ID:             tcID,
			Statement:      fmt.Sprintf("Build %s %s", compKind, tcSHA[:12]),
			EvidenceSHA256: tcSHA,
			Author:         defaultAuthor,
			Confidence:     1.0,
			Expiry:         expiryUTC,
			CapsuleSHA256:  capsuleSHA,
			ComponentKind:  compKind,
		}); err != nil {
			return IngestResult{}, err
		}
		addDep(tcID)
	}

	// 4. Dependency input claims (either link existing claim IDs or upsert digest claims).
	for i, dep := range in.Dependencies {
		if dep.ClaimID != "" && dep.SHA256 == "" {
			if _, exists := candidate.claims[dep.ClaimID]; !exists {
				return IngestResult{}, fmt.Errorf("%w: dependency claim %q not found", ErrMissingReference, dep.ClaimID)
			}
			addDep(dep.ClaimID)
			continue
		}
		depID := strings.TrimSpace(dep.ClaimID)
		if depID == "" {
			label := sanitizeIDToken(dep.Name)
			if label == "" {
				label = fmt.Sprintf("item-%d", i)
			}
			depID, err = buildChildClaimID(prefix, "dep/"+label)
			if err != nil {
				return IngestResult{}, err
			}
		}
		depSHA, err := NormalizeSHA256(dep.SHA256)
		if err != nil {
			return IngestResult{}, fmt.Errorf("%w: dependency %q: %v", ErrInvalidInput, firstNonEmpty(dep.Name, depID), err)
		}
		depAuthor := firstNonEmpty(dep.Author, defaultAuthor)
		if err := recordUpsert(ClaimInput{
			ID:             depID,
			Statement:      fmt.Sprintf("Dependency %s (%s)", firstNonEmpty(dep.Name, depID), depSHA[:12]),
			EvidenceSHA256: depSHA,
			Author:         depAuthor,
			Confidence:     1.0,
			Expiry:         expiryUTC,
			CapsuleSHA256:  capsuleSHA,
			ComponentKind:  "dependency",
		}); err != nil {
			return IngestResult{}, err
		}
		addDep(depID)
	}

	// 5. Model input claim.
	if in.ModelDigest != "" || in.ModelName != "" {
		modelID, err := buildChildClaimID(prefix, "model")
		if err != nil {
			return IngestResult{}, err
		}
		modelSHA, err := resolveComponentDigest("model", in.ModelDigest, in.ModelName)
		if err != nil {
			return IngestResult{}, err
		}
		if err := recordUpsert(ClaimInput{
			ID:             modelID,
			Statement:      fmt.Sprintf("Model %s", firstNonEmpty(in.ModelName, modelSHA[:12])),
			EvidenceSHA256: modelSHA,
			Author:         defaultAuthor,
			Confidence:     1.0,
			Expiry:         expiryUTC,
			CapsuleSHA256:  capsuleSHA,
			ComponentKind:  "model",
		}); err != nil {
			return IngestResult{}, err
		}
		addDep(modelID)
	}

	// 6. Signing identity input claims.
	for i, s := range in.Signers {
		signerKey := firstNonEmpty(s.SignerID, s.Ed25519SHA256, s.BuilderID)
		if signerKey == "" {
			return IngestResult{}, fmt.Errorf("%w: signer entry %d requires signer_id, ed25519_sha256, or builder_id", ErrInvalidInput, i)
		}
		token := sanitizeIDToken(signerKey)
		if len(token) > 12 {
			token = token[:12]
		}
		if token == "" {
			token = fmt.Sprintf("signer-%d", i)
		}
		sigClaimID, err := buildChildClaimID(prefix, "identity/"+token)
		if err != nil {
			return IngestResult{}, err
		}
		sigSHA, err := resolveComponentDigest("identity", firstNonEmpty(s.SignerID, s.Ed25519SHA256), signerKey)
		if err != nil {
			return IngestResult{}, err
		}
		idAuthor := firstNonEmpty(s.BuilderID, s.SignerID, defaultAuthor)
		idRevoked := s.Revoked || candidate.hasRevokedIdentity(s.SignerID, s.Ed25519SHA256, idAuthor)
		idVerdict := ""
		if idRevoked {
			idVerdict = "revoked"
		}
		if err := recordUpsert(ClaimInput{
			ID:                  sigClaimID,
			Statement:           fmt.Sprintf("Signing identity %s (%s)", firstNonEmpty(s.BuilderID, signerKey), firstNonEmpty(s.Role, "signer")),
			EvidenceSHA256:      sigSHA,
			Author:              idAuthor,
			Confidence:          1.0,
			Expiry:              expiryUTC,
			CapsuleSHA256:       capsuleSHA,
			ComponentKind:       "identity",
			SignerID:            s.SignerID,
			SignerEd25519SHA256: s.Ed25519SHA256,
			Revoked:             idRevoked,
			Verdict:             idVerdict,
		}); err != nil {
			return IngestResult{}, err
		}
		addDep(sigClaimID)
	}

	// 7. Test suite input claim.
	if in.TestSuiteDigest != "" || in.TestSuiteName != "" {
		tsID, err := buildChildClaimID(prefix, "test-suite")
		if err != nil {
			return IngestResult{}, err
		}
		tsSHA, err := resolveComponentDigest("test_suite", in.TestSuiteDigest, in.TestSuiteName)
		if err != nil {
			return IngestResult{}, err
		}
		if err := recordUpsert(ClaimInput{
			ID:             tsID,
			Statement:      fmt.Sprintf("Test suite %s", firstNonEmpty(in.TestSuiteName, tsSHA[:12])),
			EvidenceSHA256: tsSHA,
			Author:         defaultAuthor,
			Confidence:     1.0,
			Expiry:         expiryUTC,
			CapsuleSHA256:  capsuleSHA,
			ComponentKind:  "test_suite",
		}); err != nil {
			return IngestResult{}, err
		}
		addDep(tsID)
	}

	for _, extraDep := range in.ExtraDependencies {
		trimmed := strings.TrimSpace(extraDep)
		if trimmed == "" {
			continue
		}
		if _, exists := candidate.claims[trimmed]; !exists {
			return IngestResult{}, fmt.Errorf("%w: extra dependency %q not found", ErrMissingReference, trimmed)
		}
		addDep(trimmed)
	}

	targetDeps := slices.Clone(inputClaimIDs)
	slices.Sort(targetDeps)

	artifactSHA := strings.TrimSpace(in.ArtifactSHA256)
	if artifactSHA != "" {
		artifactSHA, err = NormalizeSHA256(artifactSHA)
		if err != nil {
			return IngestResult{}, fmt.Errorf("%w: artifact_sha256: %v", ErrInvalidInput, err)
		}
	} else {
		artifactSHA = DigestString(fmt.Sprintf("speculum-target:%s:%s:%s:%s", targetID, verdict, in.SourceRevision, in.RecipeDigest))
	}

	var primarySignerID, primarySignerEd string
	if len(in.Signers) > 0 {
		primarySignerID = in.Signers[0].SignerID
		primarySignerEd = in.Signers[0].Ed25519SHA256
	}

	targetStmt := fmt.Sprintf("Speculum artifact %s verdict=%s", firstNonEmpty(in.ArtifactName, targetID), verdict)
	if method != "" {
		targetStmt += " method=" + method
	}
	if err := recordUpsert(ClaimInput{
		ID:                  targetID,
		Statement:           targetStmt,
		EvidenceSHA256:      artifactSHA,
		Author:              defaultAuthor,
		Dependencies:        targetDeps,
		Confidence:          conf,
		Expiry:              expiryUTC,
		CapsuleSHA256:       capsuleSHA,
		Verdict:             verdict,
		VerificationMethod:  method,
		Revoked:             verdict == "revoked",
		ComponentKind:       "artifact",
		SignerID:            primarySignerID,
		SignerEd25519SHA256: primarySignerEd,
		SourceRevision:      in.SourceRevision,
		RecipeDigest:        in.RecipeDigest,
	}); err != nil {
		return IngestResult{}, err
	}

	plan, err := candidate.BuildReproPlan(nowUTC, ReproPlanOptions{})
	if err != nil {
		return IngestResult{}, err
	}

	// Commit atomically only after all validations and plan generation succeed.
	g.claims = candidate.claims
	slices.Sort(added)
	slices.Sort(revised)
	slices.Sort(unchanged)
	slices.Sort(inputClaimIDs)

	return IngestResult{
		TargetClaimID:      targetID,
		Verdict:            verdict,
		VerificationMethod: method,
		CapsuleSHA256:      capsuleSHA,
		AddedClaims:        added,
		RevisedClaims:      revised,
		UnchangedClaims:    unchanged,
		InputClaims:        inputClaimIDs,
		ReproPlan:          plan,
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
	nowUTC, err := validateNow(now)
	if err != nil {
		return ReproPlan{}, err
	}
	var scope map[string]struct{}
	if len(opts.TargetIDs) > 0 {
		scope = make(map[string]struct{})
		var walkUp func(id string)
		walkUp = func(id string) {
			if _, seen := scope[id]; seen {
				return
			}
			scope[id] = struct{}{}
			for _, dep := range g.claims[id].Dependencies {
				walkUp(dep)
			}
		}
		for _, tid := range opts.TargetIDs {
			if _, exists := g.claims[tid]; !exists {
				return ReproPlan{}, fmt.Errorf("%w: target claim %s not found", ErrClaimNotFound, tid)
			}
			walkUp(tid)
		}
	}

	var kindFilter map[string]struct{}
	if len(opts.ComponentKinds) > 0 {
		kindFilter = make(map[string]struct{}, len(opts.ComponentKinds))
		for _, k := range opts.ComponentKinds {
			clean := strings.ToLower(strings.TrimSpace(k))
			if clean != "" {
				kindFilter[clean] = struct{}{}
			}
		}
	}

	evals, err := g.evaluateAt(nowUTC)
	if err != nil {
		return ReproPlan{}, err
	}

	staleIDs := make([]string, 0)
	unaffected := make([]string, 0)
	for _, id := range g.sortedIDs() {
		if scope != nil {
			if _, inScope := scope[id]; !inScope {
				continue
			}
		}
		ev := evals[id]
		if !ev.stale {
			unaffected = append(unaffected, id)
			continue
		}
		if kindFilter != nil {
			if _, ok := kindFilter[g.claims[id].ComponentKind]; !ok {
				continue
			}
		}
		staleIDs = append(staleIDs, id)
	}

	slices.SortFunc(staleIDs, func(a, b string) int {
		return comparePriority(g.claims[a], evals[a].depth, g.claims[b], evals[b].depth)
	})

	queue := make([]ReproPlanItem, 0, len(staleIDs))
	for i, id := range staleIDs {
		c := g.claims[id]
		ev := evals[id]
		trigSet := make(map[string]struct{})
		for _, r := range ev.reasons {
			if r.SourceID != "" {
				trigSet[r.SourceID] = struct{}{}
			}
		}
		triggers := make([]string, 0, len(trigSet))
		for t := range trigSet {
			triggers = append(triggers, t)
		}
		slices.Sort(triggers)

		action := "reproduce"
		if ev.revoked {
			action = "replace_revoked"
		} else if len(ev.blockingDeps) == 0 && ev.expired && c.ComponentKind != "artifact" && c.ComponentKind != "capsule" {
			action = "revalidate"
		}

		queue = append(queue, ReproPlanItem{
			Priority:             i + 1,
			ClaimID:              c.ID,
			ComponentKind:        c.ComponentKind,
			Depth:                ev.depth,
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
			Expired:              ev.expired,
			Revoked:              ev.revoked,
			RevocationRef:        c.RevocationRef,
			Action:               action,
			Reasons:              slices.Clone(ev.reasons),
			BlockingDependencies: slices.Clone(ev.blockingDeps),
			TriggeringInputs:     triggers,
		})
	}

	return ReproPlan{
		EvaluatedAt:      nowUTC,
		TotalClaims:      g.Len(),
		AffectedCount:    len(queue),
		UnaffectedClaims: unaffected,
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

	deps, err := g.validateDependencies(in.ID, in.Dependencies)
	if err != nil {
		return "", err
	}
	shaNorm, err := NormalizeSHA256(in.EvidenceSHA256)
	if err != nil {
		return "", err
	}
	author, err := validateAuthor(in.Author)
	if err != nil {
		return "", err
	}
	verdict, err := validateVerdict(in.Verdict)
	if err != nil {
		return "", err
	}
	method, err := validateOptionalSafeText("verification_method", in.VerificationMethod, 64)
	if err != nil {
		return "", err
	}
	method = strings.ToLower(method)
	capsuleSHA, err := validateOptionalSHA256("capsule_sha256", in.CapsuleSHA256)
	if err != nil {
		return "", err
	}
	compKind, err := validateOptionalSafeText("component_kind", in.ComponentKind, 64)
	if err != nil {
		return "", err
	}
	compKind = strings.ToLower(compKind)
	signerID, err := normalizeDigestOrSafeText("signer_id", in.SignerID, 256)
	if err != nil {
		return "", err
	}
	signerEd, err := validateOptionalSHA256("signer_ed25519_sha256", in.SignerEd25519SHA256)
	if err != nil {
		return "", err
	}
	srcRev, err := normalizeDigestOrSafeText("source_revision", in.SourceRevision, 256)
	if err != nil {
		return "", err
	}
	recDig, err := normalizeDigestOrSafeText("recipe_digest", in.RecipeDigest, 256)
	if err != nil {
		return "", err
	}
	expiryUTC, err := validateExpiry(in.Expiry)
	if err != nil {
		return "", err
	}

	depsMatch := slices.Equal(existing.Dependencies, deps)
	snapsMatch := true
	for _, depID := range deps {
		dep := g.claims[depID]
		snap, ok := existing.DependencySnapshots[depID]
		if !ok || snap.Revision != dep.Revision || snap.EvidenceSHA256 != dep.EvidenceSHA256 {
			snapsMatch = false
			break
		}
	}

	changed := existing.EvidenceSHA256 != shaNorm ||
		existing.Author != author ||
		!depsMatch ||
		!snapsMatch ||
		existing.Verdict != verdict ||
		existing.VerificationMethod != method ||
		existing.CapsuleSHA256 != capsuleSHA ||
		existing.ComponentKind != compKind ||
		existing.SignerID != signerID ||
		existing.SignerEd25519SHA256 != signerEd ||
		existing.SourceRevision != srcRev ||
		existing.RecipeDigest != recDig ||
		expiryUTC.After(existing.Expiry) ||
		(in.Revoked && !existing.Revoked) ||
		(existing.Stale && !existing.Revoked && verdict == "reproduced")

	if !changed {
		return "unchanged", nil
	}

	stmt := in.Statement
	rev := ClaimRevision{
		ID:                  in.ID,
		Statement:           &stmt,
		EvidenceSHA256:      &shaNorm,
		Author:              &author,
		Dependencies:        &deps,
		Confidence:          &in.Confidence,
		Expiry:              &expiryUTC,
		CapsuleSHA256:       &capsuleSHA,
		Verdict:             &verdict,
		VerificationMethod:  &method,
		ComponentKind:       &compKind,
		SignerID:            &signerID,
		SignerEd25519SHA256: &signerEd,
		SourceRevision:      &srcRev,
		RecipeDigest:        &recDig,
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

func (g *Graph) hasRevokedIdentity(signerID, signerEd, author string) bool {
	normSig, _ := normalizeDigestOrSafeText("signer_id", signerID, 256)
	normEd, _ := validateOptionalSHA256("signer_ed25519_sha256", signerEd)
	for _, c := range g.claims {
		if !c.Revoked {
			continue
		}
		if normSig != "" && (c.SignerID == normSig || c.Author == normSig || (c.ComponentKind == "identity" && c.EvidenceSHA256 == normSig)) {
			return true
		}
		if normEd != "" && (c.SignerEd25519SHA256 == normEd || (c.ComponentKind == "identity" && c.EvidenceSHA256 == normEd)) {
			return true
		}
		if author != "" && c.Author == author && c.ComponentKind == "identity" {
			return true
		}
	}
	return false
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

func resolveIngestExpiry(explicit time.Time, rawUTC string, nowUTC time.Time) (time.Time, error) {
	if !explicit.IsZero() {
		return explicit.UTC(), nil
	}
	if strings.TrimSpace(rawUTC) != "" {
		t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(rawUTC))
		if err != nil {
			return time.Time{}, fmt.Errorf("%w: invalid expires_at_utc %q: %v", ErrInvalidInput, rawUTC, err)
		}
		return t.UTC(), nil
	}
	return nowUTC.Add(24 * time.Hour), nil
}

func resolveIngestConfidence(override *float64, verdict string) (float64, error) {
	if override != nil {
		if err := validateConfidence(*override); err != nil {
			return 0, err
		}
		return *override, nil
	}
	switch verdict {
	case "reproduced":
		return 0.95, nil
	case "unavailable", "inconclusive", "stale":
		return 0.50, nil
	default:
		return 0.10, nil
	}
}

func resolveComponentDigest(kind, shaCandidate, fallback string) (string, error) {
	if strings.TrimSpace(shaCandidate) != "" {
		if norm, err := NormalizeSHA256(shaCandidate); err == nil {
			return norm, nil
		}
	}
	val := firstNonEmpty(strings.TrimSpace(shaCandidate), strings.TrimSpace(fallback))
	if val == "" {
		return "", fmt.Errorf("%w: %s input requires a digest or identifier", ErrInvalidInput, kind)
	}
	return DigestString(kind + ":" + val), nil
}

func resolveToolchainEnvDigest(toolchain, envDigest string, envClaims map[string]string) (string, string, error) {
	var envSHA string
	if strings.TrimSpace(envDigest) != "" {
		norm, err := NormalizeSHA256(envDigest)
		if err != nil {
			envSHA = DigestString("env:" + strings.TrimSpace(envDigest))
		} else {
			envSHA = norm
		}
	} else if len(envClaims) > 0 {
		keys := make([]string, 0, len(envClaims))
		for k := range envClaims {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		var b strings.Builder
		for _, k := range keys {
			b.WriteString(k)
			b.WriteByte('=')
			b.WriteString(envClaims[k])
			b.WriteByte('\n')
		}
		envSHA = DigestString("env-claims:" + b.String())
	}

	if strings.TrimSpace(toolchain) != "" {
		tcSHA, err := NormalizeSHA256(toolchain)
		if err != nil {
			tcSHA = DigestString("toolchain:" + strings.TrimSpace(toolchain))
		}
		if envSHA == "" {
			return tcSHA, "toolchain", nil
		}
		return DigestString("toolchain:" + tcSHA + "\nenv:" + envSHA), "toolchain", nil
	}
	if envSHA == "" {
		return "", "", fmt.Errorf("%w: toolchain or environment input is empty", ErrInvalidInput)
	}
	return envSHA, "environment", nil
}

func deriveClaimPrefix(in SpeculumReceiptInput) string {
	base := firstNonEmpty(sanitizeIDToken(in.ArtifactName), sanitizeIDToken(in.CapsuleSHA256), sanitizeIDToken(in.SourceRevision))
	if len(base) > 32 {
		base = base[:32]
	}
	if base == "" {
		return "speculum"
	}
	return "speculum-" + base
}

func buildChildClaimID(prefix, suffix string) (string, error) {
	id := prefix + "/" + suffix
	if len(id) > 128 {
		h := DigestString(id)[:12]
		maxPre := 128 - 1 - len(suffix) - 13
		if maxPre < 1 {
			id = "s-" + DigestString(id)[:24]
		} else {
			id = prefix[:maxPre] + "-" + h + "/" + suffix
		}
	}
	if err := validateClaimID(id); err != nil {
		return "", err
	}
	return id, nil
}

func sanitizeIDToken(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		isPunct := ch == '.' || ch == '_' || ch == '-' || ch == ':'
		if b.Len() == 0 && !isAlphaNum {
			continue
		}
		if isAlphaNum || isPunct {
			b.WriteByte(ch)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-._:")
}

func earliestNonEmptyUTC(candidates ...string) string {
	var best time.Time
	var bestRaw string
	for _, raw := range candidates {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339Nano, trimmed)
		if err != nil {
			continue
		}
		utc := parsed.UTC()
		if best.IsZero() || utc.Before(best) {
			best = utc
			bestRaw = utc.Format(time.RFC3339Nano)
		}
	}
	return bestRaw
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
