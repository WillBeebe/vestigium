package vestigium

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"
)

func parseReceiptInputJSON(raw []byte) (SpeculumReceiptInput, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return SpeculumReceiptInput{}, fmt.Errorf("%w: empty receipt JSON", ErrInvalidInput)
	}
	if len(raw) > maxJSONConfigBytes {
		return SpeculumReceiptInput{}, fmt.Errorf("%w: receipt exceeds %d bytes", ErrInvalidInput, maxJSONConfigBytes)
	}
	if !utf8.Valid(raw) {
		return SpeculumReceiptInput{}, fmt.Errorf("%w: invalid UTF-8 in receipt JSON", ErrInvalidInput)
	}
	var probe struct {
		Schema string          `json:"schema"`
		Policy json.RawMessage `json:"policy"`
		Result json.RawMessage `json:"result"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&probe); err != nil {
		return SpeculumReceiptInput{}, fmt.Errorf("%w: decode receipt JSON: %v", ErrInvalidInput, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return SpeculumReceiptInput{}, fmt.Errorf("%w: trailing tokens after receipt JSON", ErrInvalidInput)
	}

	switch probe.Schema {
	case speculumReceiptSchema, vestigiumSpeculumReceiptSchema:
		var in SpeculumReceiptInput
		if err := json.Unmarshal(raw, &in); err != nil {
			return SpeculumReceiptInput{}, fmt.Errorf("%w: decode %s: %v", ErrInvalidInput, probe.Schema, err)
		}
		return in, nil
	case speculumComparisonSchema:
		return parseComparisonReportReceipt(raw)
	case speculumQuorumReportSchema:
		return parseQuorumReportReceipt(raw)
	case nectereReceiptSchema:
		return parseNectereReceipt(raw)
	case "":
		if len(probe.Policy) > 0 && len(probe.Result) > 0 {
			return parseNectereReceipt(raw)
		}
		return SpeculumReceiptInput{}, fmt.Errorf("%w: receipt schema is required", ErrInvalidInput)
	default:
		return SpeculumReceiptInput{}, fmt.Errorf("%w: unsupported receipt schema %q", ErrUnsupportedSchema, probe.Schema)
	}
}

type jsonAttestationSummary struct {
	Verified          bool                `json:"verified"`
	SignerID          string              `json:"signer_id"`
	SignerEd25519Hash string              `json:"signer_ed25519_sha256"`
	BuilderLabel      string              `json:"builder_label"`
	ArtifactName      string              `json:"artifact_name"`
	ArtifactSHA256    string              `json:"artifact_sha256"`
	SourceRevision    string              `json:"source_revision"`
	RecipeDigest      string              `json:"recipe_digest"`
	CreatedAtUTC      string              `json:"created_at_utc"`
	ExpiresAtUTC      string              `json:"expires_at_utc"`
	Method            string              `json:"method"`
	MethodPolicySHA   string              `json:"method_policy_sha256"`
	OperatorID        string              `json:"operator_id"`
	HostID            string              `json:"host_id"`
	MethodEvidence    *jsonMethodEvidence `json:"method_evidence"`
}

type jsonMethodEvidence struct {
	BehavioralTranscriptSHA256 string `json:"behavioral_transcript_sha256"`
	ToolchainDigest            string `json:"toolchain_digest"`
	ProvenanceDigest           string `json:"provenance_digest"`
	EnvironmentClaims          []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"environment_claims"`
}

func parseComparisonReportReceipt(raw []byte) (SpeculumReceiptInput, error) {
	var rep struct {
		Schema         string                 `json:"schema"`
		Verdict        string                 `json:"verdict"`
		Method         string                 `json:"method"`
		CapsuleSHA256  string                 `json:"capsule_sha256"`
		SourceRevision string                 `json:"source_revision"`
		RecipeDigest   string                 `json:"recipe_digest"`
		ExpectedSource string                 `json:"expected_source_revision"`
		ExpectedRecipe string                 `json:"expected_recipe_digest"`
		AttestationA   jsonAttestationSummary `json:"attestation_a"`
		AttestationB   jsonAttestationSummary `json:"attestation_b"`
		SignedMismatch *struct {
			ArtifactSHA256A string `json:"artifact_sha256_a"`
			SignerIDA       string `json:"signer_id_a"`
			SignerIDB       string `json:"signer_id_b"`
		} `json:"signed_mismatch"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		return SpeculumReceiptInput{}, fmt.Errorf("%w: decode comparison report: %v", ErrInvalidInput, err)
	}
	in := SpeculumReceiptInput{
		Schema:             rep.Schema,
		ArtifactName:       firstNonEmpty(rep.AttestationA.ArtifactName, rep.AttestationB.ArtifactName),
		ArtifactSHA256:     firstNonEmpty(rep.AttestationA.ArtifactSHA256, rep.AttestationB.ArtifactSHA256),
		CapsuleSHA256:      rep.CapsuleSHA256,
		SourceRevision:     firstNonEmpty(rep.SourceRevision, rep.ExpectedSource, rep.AttestationA.SourceRevision, rep.AttestationB.SourceRevision),
		RecipeDigest:       firstNonEmpty(rep.RecipeDigest, rep.ExpectedRecipe, rep.AttestationA.RecipeDigest, rep.AttestationB.RecipeDigest),
		Verdict:            rep.Verdict,
		VerificationMethod: firstNonEmpty(rep.Method, rep.AttestationA.Method, "byte"),
		MethodPolicySHA256: firstNonEmpty(rep.AttestationA.MethodPolicySHA, rep.AttestationB.MethodPolicySHA),
		ExpiresAtUTC:       earliestNonEmptyUTC(rep.AttestationA.ExpiresAtUTC, rep.AttestationB.ExpiresAtUTC),
	}
	if in.ArtifactSHA256 == "" && rep.SignedMismatch != nil {
		in.ArtifactSHA256 = rep.SignedMismatch.ArtifactSHA256A
	}
	addSummarySigner(&in.Signers, rep.AttestationA, "owner")
	addSummarySigner(&in.Signers, rep.AttestationB, "witness")
	applyMethodEvidence(&in, rep.AttestationA.MethodEvidence)
	applyMethodEvidence(&in, rep.AttestationB.MethodEvidence)
	return in, nil
}

func parseQuorumReportReceipt(raw []byte) (SpeculumReceiptInput, error) {
	var rep struct {
		Schema             string `json:"schema"`
		Verdict            string `json:"verdict"`
		Method             string `json:"method"`
		MethodPolicySHA256 string `json:"method_policy_sha256"`
		CapsuleSHA256      string `json:"capsule_sha256"`
		SourceRevision     string `json:"source_revision"`
		RecipeDigest       string `json:"recipe_digest"`
		AgreedArtifactSHA  string `json:"agreed_artifact_sha256"`
		Builders           []struct {
			BuilderID   string                 `json:"builder_id"`
			Role        string                 `json:"role"`
			OperatorID  string                 `json:"operator_id"`
			HostID      string                 `json:"host_id"`
			Verified    bool                   `json:"verified"`
			Revoked     bool                   `json:"revoked"`
			Attestation jsonAttestationSummary `json:"attestation"`
		} `json:"builders"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		return SpeculumReceiptInput{}, fmt.Errorf("%w: decode quorum report: %v", ErrInvalidInput, err)
	}
	in := SpeculumReceiptInput{
		Schema:             rep.Schema,
		ArtifactSHA256:     rep.AgreedArtifactSHA,
		CapsuleSHA256:      rep.CapsuleSHA256,
		SourceRevision:     rep.SourceRevision,
		RecipeDigest:       rep.RecipeDigest,
		Verdict:            rep.Verdict,
		VerificationMethod: firstNonEmpty(rep.Method, "byte"),
		MethodPolicySHA256: rep.MethodPolicySHA256,
	}
	var expiryCandidates []string
	for _, b := range rep.Builders {
		if in.ArtifactName == "" && b.Attestation.ArtifactName != "" {
			in.ArtifactName = b.Attestation.ArtifactName
		}
		if in.ArtifactSHA256 == "" && b.Attestation.ArtifactSHA256 != "" {
			in.ArtifactSHA256 = b.Attestation.ArtifactSHA256
		}
		if in.SourceRevision == "" {
			in.SourceRevision = b.Attestation.SourceRevision
		}
		if in.RecipeDigest == "" {
			in.RecipeDigest = b.Attestation.RecipeDigest
		}
		if b.Attestation.ExpiresAtUTC != "" {
			expiryCandidates = append(expiryCandidates, b.Attestation.ExpiresAtUTC)
		}
		if b.Attestation.SignerID != "" || b.Attestation.SignerEd25519Hash != "" || b.BuilderID != "" {
			in.Signers = append(in.Signers, SpeculumIdentityInput{
				BuilderID:     firstNonEmpty(b.BuilderID, b.Attestation.BuilderLabel),
				Role:          b.Role,
				SignerID:      b.Attestation.SignerID,
				Ed25519SHA256: b.Attestation.SignerEd25519Hash,
				OperatorID:    b.OperatorID,
				HostID:        b.HostID,
				Revoked:       b.Revoked,
			})
		}
		applyMethodEvidence(&in, b.Attestation.MethodEvidence)
	}
	in.ExpiresAtUTC = earliestNonEmptyUTC(expiryCandidates...)
	return in, nil
}

func parseNectereReceipt(raw []byte) (SpeculumReceiptInput, error) {
	type nectereAttPayload struct {
		ArtifactName   string `json:"artifact_name"`
		ArtifactSHA256 string `json:"artifact_sha256"`
		SourceRevision string `json:"source_revision"`
		RecipeDigest   string `json:"recipe_digest"`
		SignerID       string `json:"signer_id"`
		SignerEd25519  string `json:"signer_ed25519_sha256"`
		ExpiresAtUTC   string `json:"expires_at_utc"`
	}
	var rec struct {
		Schema             string `json:"schema"`
		Method             string `json:"method"`
		MethodPolicySHA256 string `json:"method_policy_sha256"`
		CapsuleSHA256      string `json:"capsule_sha256"`
		Verdict            string `json:"verdict"`
		Policy             struct {
			Pair struct {
				Owner   NexPublic `json:"owner"`
				Witness NexPublic `json:"witness"`
			} `json:"pair"`
			Inputs struct {
				SourceSHA256 string `json:"source_sha256"`
				RecipeSHA256 string `json:"recipe_sha256"`
			} `json:"inputs"`
			OwnerID            string `json:"owner_id"`
			WitnessID          string `json:"witness_id"`
			Method             string `json:"method"`
			MethodPolicySHA256 string `json:"method_policy_sha256"`
			Quorum             *struct {
				Builders []struct {
					BuilderID  string    `json:"builder_id"`
					Role       string    `json:"role"`
					Key        NexPublic `json:"key"`
					OperatorID string    `json:"operator_id"`
					HostID     string    `json:"host_id"`
				} `json:"builders"`
			} `json:"quorum"`
		} `json:"policy"`
		Evidence struct {
			Owner *struct {
				Payload nectereAttPayload `json:"payload"`
			} `json:"owner"`
			Witness *struct {
				Payload nectereAttPayload `json:"payload"`
			} `json:"witness"`
			CapsuleSHA256 string `json:"capsule_sha256"`
		} `json:"evidence"`
		Result struct {
			Verdict            string `json:"verdict"`
			Method             string `json:"method"`
			MethodPolicySHA256 string `json:"method_policy_sha256"`
			CapsuleSHA256      string `json:"capsule_sha256"`
			OwnerSHA256        string `json:"owner_sha256"`
			WitnessSHA256      string `json:"witness_sha256"`
			AgreedArtifactSHA  string `json:"agreed_artifact_sha256"`
			SourceRevision     string `json:"source_revision"`
			RecipeDigest       string `json:"recipe_digest"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return SpeculumReceiptInput{}, fmt.Errorf("%w: decode nectere receipt: %v", ErrInvalidInput, err)
	}

	var ownerArt, ownerSrc, ownerRec, ownerExp string
	if rec.Evidence.Owner != nil {
		ownerArt = rec.Evidence.Owner.Payload.ArtifactName
		ownerSrc = rec.Evidence.Owner.Payload.SourceRevision
		ownerRec = rec.Evidence.Owner.Payload.RecipeDigest
		ownerExp = rec.Evidence.Owner.Payload.ExpiresAtUTC
	}
	var witnessArt, witnessExp string
	if rec.Evidence.Witness != nil {
		witnessArt = rec.Evidence.Witness.Payload.ArtifactName
		witnessExp = rec.Evidence.Witness.Payload.ExpiresAtUTC
	}

	in := SpeculumReceiptInput{
		Schema:             firstNonEmpty(rec.Schema, nectereReceiptSchema),
		ArtifactName:       firstNonEmpty(ownerArt, witnessArt),
		ArtifactSHA256:     firstNonEmpty(rec.Result.AgreedArtifactSHA, rec.Result.OwnerSHA256, rec.Result.WitnessSHA256),
		CapsuleSHA256:      firstNonEmpty(rec.CapsuleSHA256, rec.Result.CapsuleSHA256, rec.Evidence.CapsuleSHA256),
		SourceRevision:     firstNonEmpty(rec.Result.SourceRevision, ownerSrc, rec.Policy.Inputs.SourceSHA256),
		SourceSHA256:       rec.Policy.Inputs.SourceSHA256,
		RecipeDigest:       firstNonEmpty(rec.Result.RecipeDigest, ownerRec, rec.Policy.Inputs.RecipeSHA256),
		Verdict:            firstNonEmpty(rec.Verdict, rec.Result.Verdict),
		VerificationMethod: firstNonEmpty(rec.Method, rec.Result.Method, rec.Policy.Method, "byte"),
		MethodPolicySHA256: firstNonEmpty(rec.MethodPolicySHA256, rec.Result.MethodPolicySHA256, rec.Policy.MethodPolicySHA256),
		ExpiresAtUTC:       earliestNonEmptyUTC(ownerExp, witnessExp),
	}
	if in.ArtifactSHA256 == "" && rec.Evidence.Owner != nil {
		in.ArtifactSHA256 = rec.Evidence.Owner.Payload.ArtifactSHA256
	}
	if rec.Policy.Quorum != nil {
		for _, b := range rec.Policy.Quorum.Builders {
			in.Signers = append(in.Signers, identityFromNexPublic(b.BuilderID, b.Role, "", b.Key, b.OperatorID, b.HostID))
		}
	} else {
		parties := []struct {
			role string
			id   string
			key  NexPublic
		}{
			{"owner", rec.Policy.OwnerID, rec.Policy.Pair.Owner},
			{"witness", rec.Policy.WitnessID, rec.Policy.Pair.Witness},
		}
		for _, party := range parties {
			if party.id != "" || len(party.key.Signing) > 0 {
				in.Signers = append(in.Signers, identityFromNexPublic(party.role, party.role, party.id, party.key, "", ""))
			}
		}
	}
	return in, nil
}

func identityFromNexPublic(builderID, role, fallbackID string, key NexPublic, operatorID, hostID string) SpeculumIdentityInput {
	sid := fallbackID
	if len(key.Signing) > 0 || len(key.Encryption) > 0 {
		sid = firstNonEmpty(sid, key.ID())
	}
	var ed string
	if len(key.Signing) > 0 {
		ed = DigestBytes(key.Signing)
	}
	return SpeculumIdentityInput{
		BuilderID:     builderID,
		Role:          role,
		SignerID:      sid,
		Ed25519SHA256: ed,
		OperatorID:    operatorID,
		HostID:        hostID,
	}
}

func buildReceiptInputFromCapsule(p parsedCapsule) (SpeculumReceiptInput, error) {
	in := SpeculumReceiptInput{
		Schema:             speculumCapsuleSchema,
		ClaimPrefix:        sanitizeIDToken(p.Manifest.CapsuleID),
		CapsuleSHA256:      p.CapsuleSHA256,
		SourceRevision:     p.Manifest.SourceRevision,
		RecipeDigest:       p.Manifest.RecipeDigest,
		Verdict:            p.Manifest.Verdict,
		VerificationMethod: strings.ToLower(p.Manifest.Method),
		MethodPolicySHA256: p.Manifest.MethodPolicySHA256,
		ExpiresAtUTC:       earliestNonEmptyUTC(p.Manifest.ExpiresAtUTC, p.SealHeader.ExpiresAtUTC),
	}

	if compBytes, ok := p.Files["verdict/comparison.json"]; ok {
		compIn, err := parseReceiptInputJSON(compBytes)
		if err != nil {
			return SpeculumReceiptInput{}, fmt.Errorf("%w: invalid verdict/comparison.json: %v", ErrTamperedCapsule, err)
		}
		if compIn.Verdict != p.Manifest.Verdict {
			return SpeculumReceiptInput{}, fmt.Errorf("%w: verdict/comparison.json verdict %q disagrees with manifest %q", ErrTamperedCapsule, compIn.Verdict, p.Manifest.Verdict)
		}
		if compIn.SourceRevision != "" && p.Manifest.SourceRevision != "" && compIn.SourceRevision != p.Manifest.SourceRevision {
			return SpeculumReceiptInput{}, fmt.Errorf("%w: verdict/comparison.json source_revision mismatch", ErrTamperedCapsule)
		}
		if compIn.RecipeDigest != "" && p.Manifest.RecipeDigest != "" && compIn.RecipeDigest != p.Manifest.RecipeDigest {
			return SpeculumReceiptInput{}, fmt.Errorf("%w: verdict/comparison.json recipe_digest mismatch", ErrTamperedCapsule)
		}
		if compIn.VerificationMethod != "" && p.Manifest.Method != "" && compIn.VerificationMethod != strings.ToLower(p.Manifest.Method) {
			return SpeculumReceiptInput{}, fmt.Errorf("%w: verdict/comparison.json method mismatch", ErrTamperedCapsule)
		}
		in.ArtifactName = compIn.ArtifactName
		in.ArtifactSHA256 = compIn.ArtifactSHA256
		in.ToolchainDigest = firstNonEmpty(in.ToolchainDigest, compIn.ToolchainDigest)
		in.TestSuiteDigest = firstNonEmpty(in.TestSuiteDigest, compIn.TestSuiteDigest)
		if len(compIn.EnvironmentClaims) > 0 {
			in.EnvironmentClaims = compIn.EnvironmentClaims
		}
		in.Signers = append(in.Signers, compIn.Signers...)
		if compIn.ExpiresAtUTC != "" {
			in.ExpiresAtUTC = earliestNonEmptyUTC(in.ExpiresAtUTC, compIn.ExpiresAtUTC)
		}
	}

	if methodBytes, ok := p.Files["policy/method.json"]; ok {
		if err := extractCapsuleMethodPolicy(&in, methodBytes); err != nil {
			return SpeculumReceiptInput{}, err
		}
	}

	if quorumBytes, ok := p.Files["policy/quorum.json"]; ok {
		if err := extractCapsuleQuorumSigners(&in, quorumBytes); err != nil {
			return SpeculumReceiptInput{}, err
		}
	}

	if err := extractCapsuleAttestations(&in, p.Files); err != nil {
		return SpeculumReceiptInput{}, err
	}
	extractCapsuleInteropDeps(&in, p.Files)

	hasSealer := false
	for _, s := range in.Signers {
		if s.SignerID == p.SealHeader.SignerID {
			hasSealer = true
			break
		}
	}
	if !hasSealer && p.SealHeader.SignerID != "" {
		in.Signers = append(in.Signers, SpeculumIdentityInput{
			BuilderID:     "capsule-sealer",
			Role:          "sealer",
			SignerID:      p.SealHeader.SignerID,
			Ed25519SHA256: p.SealHeader.SignerEd25519SHA256,
		})
	}

	if in.ArtifactSHA256 == "" {
		for _, e := range p.Manifest.Entries {
			if strings.HasPrefix(e.Path, "artifacts/") {
				if in.ArtifactName == "" {
					in.ArtifactName = strings.TrimPrefix(e.Path, "artifacts/")
				}
				in.ArtifactSHA256 = e.SHA256
				break
			}
		}
	}
	return in, nil
}

func extractCapsuleMethodPolicy(in *SpeculumReceiptInput, methodBytes []byte) error {
	var mp struct {
		Behavioral *struct {
			InputVectorSHA256 string `json:"input_vector_sha256"`
		} `json:"behavioral"`
		Environment *struct {
			GOOS            string `json:"goos"`
			GOARCH          string `json:"goarch"`
			CompilerDigest  string `json:"compiler_digest"`
			ToolchainDigest string `json:"toolchain_digest"`
			SysrootDigest   string `json:"sysroot_digest"`
		} `json:"environment"`
	}
	if err := json.Unmarshal(methodBytes, &mp); err != nil {
		return fmt.Errorf("%w: invalid policy/method.json: %v", ErrTamperedCapsule, err)
	}
	if mp.Behavioral != nil && mp.Behavioral.InputVectorSHA256 != "" && in.TestSuiteDigest == "" {
		in.TestSuiteDigest = mp.Behavioral.InputVectorSHA256
		in.TestSuiteName = "behavioral-vector"
	}
	if mp.Environment != nil {
		if mp.Environment.ToolchainDigest != "" && in.ToolchainDigest == "" {
			in.ToolchainDigest = mp.Environment.ToolchainDigest
		}
		if in.EnvironmentClaims == nil {
			in.EnvironmentClaims = make(map[string]string)
		}
		if mp.Environment.GOOS != "" {
			in.EnvironmentClaims["goos"] = mp.Environment.GOOS
		}
		if mp.Environment.GOARCH != "" {
			in.EnvironmentClaims["goarch"] = mp.Environment.GOARCH
		}
		if mp.Environment.CompilerDigest != "" {
			in.EnvironmentClaims["compiler_digest"] = mp.Environment.CompilerDigest
		}
		if mp.Environment.SysrootDigest != "" {
			in.EnvironmentClaims["sysroot_digest"] = mp.Environment.SysrootDigest
		}
	}
	return nil
}

func extractCapsuleQuorumSigners(in *SpeculumReceiptInput, quorumBytes []byte) error {
	var qp struct {
		Builders []struct {
			BuilderID  string    `json:"builder_id"`
			Role       string    `json:"role"`
			Key        NexPublic `json:"key"`
			OperatorID string    `json:"operator_id"`
			HostID     string    `json:"host_id"`
		} `json:"builders"`
	}
	if err := json.Unmarshal(quorumBytes, &qp); err != nil {
		return fmt.Errorf("%w: invalid policy/quorum.json: %v", ErrTamperedCapsule, err)
	}
	seenSigners := make(map[string]struct{}, len(in.Signers))
	for _, s := range in.Signers {
		if s.SignerID != "" {
			seenSigners[s.SignerID] = struct{}{}
		}
	}
	for _, b := range qp.Builders {
		s := identityFromNexPublic(b.BuilderID, b.Role, "", b.Key, b.OperatorID, b.HostID)
		if _, exists := seenSigners[s.SignerID]; exists {
			continue
		}
		seenSigners[s.SignerID] = struct{}{}
		in.Signers = append(in.Signers, s)
	}
	return nil
}

func addSummarySigner(dst *[]SpeculumIdentityInput, s jsonAttestationSummary, defaultRole string) {
	if s.SignerID == "" && s.SignerEd25519Hash == "" && s.BuilderLabel == "" {
		return
	}
	for _, existing := range *dst {
		if s.SignerID != "" && existing.SignerID == s.SignerID {
			return
		}
	}
	*dst = append(*dst, SpeculumIdentityInput{
		BuilderID:     s.BuilderLabel,
		Role:          defaultRole,
		SignerID:      s.SignerID,
		Ed25519SHA256: s.SignerEd25519Hash,
		OperatorID:    s.OperatorID,
		HostID:        s.HostID,
	})
}

func applyMethodEvidence(in *SpeculumReceiptInput, ev *jsonMethodEvidence) {
	if ev == nil {
		return
	}
	if ev.ToolchainDigest != "" && in.ToolchainDigest == "" {
		in.ToolchainDigest = ev.ToolchainDigest
	}
	if ev.BehavioralTranscriptSHA256 != "" && in.TestSuiteDigest == "" {
		in.TestSuiteDigest = ev.BehavioralTranscriptSHA256
		in.TestSuiteName = "behavioral-transcript"
	}
	if len(ev.EnvironmentClaims) > 0 {
		if in.EnvironmentClaims == nil {
			in.EnvironmentClaims = make(map[string]string, len(ev.EnvironmentClaims))
		}
		for _, ec := range ev.EnvironmentClaims {
			if ec.Key != "" {
				in.EnvironmentClaims[ec.Key] = ec.Value
			}
		}
	}
}

func extractCapsuleAttestations(in *SpeculumReceiptInput, files map[string][]byte) error {
	paths := make([]string, 0)
	for p := range files {
		if strings.HasPrefix(p, "attestations/") && strings.HasSuffix(p, ".json") {
			paths = append(paths, p)
		}
	}
	slices.Sort(paths)
	for _, p := range paths {
		var env struct {
			Payload struct {
				ArtifactName      string              `json:"artifact_name"`
				ArtifactSHA256    string              `json:"artifact_sha256"`
				BuilderLabel      string              `json:"builder_label"`
				SignerID          string              `json:"signer_id"`
				SignerEd25519Hash string              `json:"signer_ed25519_sha256"`
				ExpiresAtUTC      string              `json:"expires_at_utc"`
				OperatorID        string              `json:"operator_id"`
				HostID            string              `json:"host_id"`
				MethodEvidence    *jsonMethodEvidence `json:"method_evidence"`
			} `json:"payload"`
		}
		if err := json.Unmarshal(files[p], &env); err != nil {
			return fmt.Errorf("%w: invalid attestation %s: %v", ErrTamperedCapsule, p, err)
		}
		if in.ArtifactName == "" {
			in.ArtifactName = env.Payload.ArtifactName
		}
		if in.ArtifactSHA256 == "" {
			in.ArtifactSHA256 = env.Payload.ArtifactSHA256
		}
		if env.Payload.ExpiresAtUTC != "" {
			in.ExpiresAtUTC = earliestNonEmptyUTC(in.ExpiresAtUTC, env.Payload.ExpiresAtUTC)
		}
		addSummarySigner(&in.Signers, jsonAttestationSummary{
			SignerID:          env.Payload.SignerID,
			SignerEd25519Hash: env.Payload.SignerEd25519Hash,
			BuilderLabel:      env.Payload.BuilderLabel,
			OperatorID:        env.Payload.OperatorID,
			HostID:            env.Payload.HostID,
		}, "builder")
		applyMethodEvidence(in, env.Payload.MethodEvidence)
	}
	return nil
}

func extractCapsuleInteropDeps(in *SpeculumReceiptInput, files map[string][]byte) {
	seen := make(map[string]struct{}, len(in.Dependencies))
	for _, d := range in.Dependencies {
		seen[d.Name+":"+d.SHA256] = struct{}{}
	}
	addDep := func(name, shaRaw string) {
		shaNorm, err := NormalizeSHA256(shaRaw)
		if err != nil || name == "" {
			return
		}
		if in.ArtifactSHA256 != "" && strings.EqualFold(in.ArtifactSHA256, shaNorm) {
			return
		}
		key := name + ":" + shaNorm
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		in.Dependencies = append(in.Dependencies, SpeculumDependencyInput{
			Name:   name,
			SHA256: shaNorm,
		})
	}

	if cdxBytes, ok := files["interop/cyclonedx-1.6.json"]; ok {
		var cdx struct {
			Components []struct {
				Name   string `json:"name"`
				Hashes []struct {
					Alg     string `json:"alg"`
					Content string `json:"content"`
				} `json:"hashes"`
			} `json:"components"`
		}
		if json.Unmarshal(cdxBytes, &cdx) == nil {
			for _, comp := range cdx.Components {
				for _, h := range comp.Hashes {
					if strings.EqualFold(h.Alg, "SHA-256") || strings.EqualFold(h.Alg, "SHA256") {
						addDep(comp.Name, h.Content)
						break
					}
				}
			}
		}
	}
	if spdxBytes, ok := files["interop/spdx-2.3.json"]; ok {
		var spdx struct {
			Packages []struct {
				Name      string `json:"name"`
				Checksums []struct {
					Algorithm     string `json:"algorithm"`
					ChecksumValue string `json:"checksumValue"`
				} `json:"checksums"`
			} `json:"packages"`
		}
		if json.Unmarshal(spdxBytes, &spdx) == nil {
			for _, pkg := range spdx.Packages {
				for _, cs := range pkg.Checksums {
					if strings.EqualFold(cs.Algorithm, "SHA256") || strings.EqualFold(cs.Algorithm, "SHA-256") {
						addDep(pkg.Name, cs.ChecksumValue)
						break
					}
				}
			}
		}
	}
}
