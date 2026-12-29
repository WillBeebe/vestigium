package vestigium

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/vestigium/internal/farireceipt"
)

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

func parseReceiptInputJSON(raw []byte) (SpeculumReceiptInput, error) {
	emptyBody := len(bytes.TrimSpace(raw)) == 0
	if emptyBody || len(raw) > maxJSONConfigBytes || !utf8.Valid(raw) {
		disp, err := farireceipt.TryClassifyReceiptSchema(emptyBody, int64(len(raw)), utf8.Valid(raw), "", false, false)
		if err != nil {
			return SpeculumReceiptInput{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		return SpeculumReceiptInput{}, mapFariReasonErr(disp.Reason, disp.Message)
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
	disp, err := farireceipt.TryClassifyReceiptSchema(false, int64(len(raw)), true, probe.Schema, len(probe.Policy) > 0, len(probe.Result) > 0)
	if err != nil {
		return SpeculumReceiptInput{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !disp.Ok {
		return SpeculumReceiptInput{}, mapFariReasonErr(disp.Reason, disp.Message)
	}
	switch disp.Kind {
	case "direct":
		var in SpeculumReceiptInput
		if err := json.Unmarshal(raw, &in); err != nil {
			return SpeculumReceiptInput{}, fmt.Errorf("%w: decode %s: %v", ErrInvalidInput, probe.Schema, err)
		}
		return in, nil
	case "comparison":
		return parseComparisonReportReceipt(raw)
	case "quorum":
		return parseQuorumReportReceipt(raw)
	case "nectere":
		return parseNectereReceipt(raw)
	default:
		return SpeculumReceiptInput{}, mapFariReasonErr(disp.Reason, disp.Message)
	}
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
		} `json:"signed_mismatch"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		return SpeculumReceiptInput{}, fmt.Errorf("%w: decode comparison report: %v", ErrInvalidInput, err)
	}
	var mismatchSHA string
	if rep.SignedMismatch != nil {
		mismatchSHA = rep.SignedMismatch.ArtifactSHA256A
	}
	res, err := farireceipt.TryNormalizeComparisonReceipt(farireceipt.ComparisonReportInput{
		Schema:                  rep.Schema,
		Verdict:                 rep.Verdict,
		Method:                  rep.Method,
		CapsuleSha256:           rep.CapsuleSHA256,
		SourceRevision:          rep.SourceRevision,
		RecipeDigest:            rep.RecipeDigest,
		ExpectedSource:          rep.ExpectedSource,
		ExpectedRecipe:          rep.ExpectedRecipe,
		AttestationA:            toFariAttestationSummary(rep.AttestationA),
		AttestationB:            toFariAttestationSummary(rep.AttestationB),
		HasSignedMismatch:       rep.SignedMismatch != nil,
		MismatchArtifactSha256A: mismatchSHA,
	})
	return evalFariNormalizedReceipt(res, err)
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
	builders := make([]farireceipt.QuorumBuilderInput, 0, len(rep.Builders))
	for _, b := range rep.Builders {
		builders = append(builders, farireceipt.QuorumBuilderInput{
			BuilderId:   b.BuilderID,
			Role:        b.Role,
			OperatorId:  b.OperatorID,
			HostId:      b.HostID,
			Verified:    b.Verified,
			Revoked:     b.Revoked,
			Attestation: toFariAttestationSummary(b.Attestation),
		})
	}
	res, err := farireceipt.TryNormalizeQuorumReceipt(farireceipt.QuorumReportInput{
		Schema:               rep.Schema,
		Verdict:              rep.Verdict,
		Method:               rep.Method,
		MethodPolicySha256:   rep.MethodPolicySHA256,
		CapsuleSha256:        rep.CapsuleSHA256,
		SourceRevision:       rep.SourceRevision,
		RecipeDigest:         rep.RecipeDigest,
		AgreedArtifactSha256: rep.AgreedArtifactSHA,
		Builders:             builders,
	})
	return evalFariNormalizedReceipt(res, err)
}

func parseNectereReceipt(raw []byte) (SpeculumReceiptInput, error) {
	type nectereAttPayload struct {
		ArtifactName   string `json:"artifact_name"`
		ArtifactSHA256 string `json:"artifact_sha256"`
		SourceRevision string `json:"source_revision"`
		RecipeDigest   string `json:"recipe_digest"`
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
	var parties []farireceipt.IdentityInput
	if rec.Policy.Quorum != nil {
		for _, b := range rec.Policy.Quorum.Builders {
			parties = append(parties, toFariIdentity(identityFromNexPublic(b.BuilderID, b.Role, "", b.Key, b.OperatorID, b.HostID)))
		}
	} else {
		for _, p := range []struct {
			role string
			id   string
			key  NexPublic
		}{
			{"owner", rec.Policy.OwnerID, rec.Policy.Pair.Owner},
			{"witness", rec.Policy.WitnessID, rec.Policy.Pair.Witness},
		} {
			if p.id != "" || len(p.key.Signing) > 0 {
				parties = append(parties, toFariIdentity(identityFromNexPublic(p.role, p.role, p.id, p.key, "", "")))
			}
		}
	}
	inp := farireceipt.NectereReceiptInput{
		Schema:                   rec.Schema,
		Method:                   rec.Method,
		MethodPolicySha256:       rec.MethodPolicySHA256,
		CapsuleSha256:            rec.CapsuleSHA256,
		Verdict:                  rec.Verdict,
		PolicySourceSha256:       rec.Policy.Inputs.SourceSHA256,
		PolicyRecipeSha256:       rec.Policy.Inputs.RecipeSHA256,
		PolicyMethod:             rec.Policy.Method,
		PolicyMethodPolicySha256: rec.Policy.MethodPolicySHA256,
		HasQuorum:                rec.Policy.Quorum != nil,
		Parties:                  parties,
		HasOwnerEv:               rec.Evidence.Owner != nil,
		HasWitnessEv:             rec.Evidence.Witness != nil,
		EvidenceCapsuleSha256:    rec.Evidence.CapsuleSHA256,
		ResultVerdict:            rec.Result.Verdict,
		ResultMethod:             rec.Result.Method,
		ResultMethodPolicySha256: rec.Result.MethodPolicySHA256,
		ResultCapsuleSha256:      rec.Result.CapsuleSHA256,
		ResultOwnerSha256:        rec.Result.OwnerSHA256,
		ResultWitnessSha256:      rec.Result.WitnessSHA256,
		ResultAgreedArtifactSha:  rec.Result.AgreedArtifactSHA,
		ResultSourceRevision:     rec.Result.SourceRevision,
		ResultRecipeDigest:       rec.Result.RecipeDigest,
	}
	if rec.Evidence.Owner != nil {
		inp.OwnerArtifactName = rec.Evidence.Owner.Payload.ArtifactName
		inp.OwnerArtifactSha256 = rec.Evidence.Owner.Payload.ArtifactSHA256
		inp.OwnerSourceRevision = rec.Evidence.Owner.Payload.SourceRevision
		inp.OwnerRecipeDigest = rec.Evidence.Owner.Payload.RecipeDigest
		inp.OwnerExpiresAtUtc = rec.Evidence.Owner.Payload.ExpiresAtUTC
	}
	if rec.Evidence.Witness != nil {
		inp.WitnessArtifactName = rec.Evidence.Witness.Payload.ArtifactName
		inp.WitnessExpiresAtUtc = rec.Evidence.Witness.Payload.ExpiresAtUTC
	}
	res, err := farireceipt.TryNormalizeNectereReceipt(inp)
	return evalFariNormalizedReceipt(res, err)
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
	asm := farireceipt.CapsuleReceiptAssembleInput{
		CapsuleId:               p.Manifest.CapsuleID,
		CapsuleSha256:           p.CapsuleSHA256,
		SourceRevision:          p.Manifest.SourceRevision,
		RecipeDigest:            p.Manifest.RecipeDigest,
		Verdict:                 p.Manifest.Verdict,
		Method:                  p.Manifest.Method,
		MethodPolicySha256:      p.Manifest.MethodPolicySHA256,
		ManifestExpiresAtUtc:    p.Manifest.ExpiresAtUTC,
		SealExpiresAtUtc:        p.SealHeader.ExpiresAtUTC,
		SealSignerId:            p.SealHeader.SignerID,
		SealSignerEd25519Sha256: p.SealHeader.SignerEd25519SHA256,
	}
	if compBytes, ok := p.Files["verdict/comparison.json"]; ok {
		asm.HasComparison = true
		compIn, compErr := parseReceiptInputJSON(compBytes)
		if compErr != nil {
			asm.Comparison = farireceipt.NormalizedReceipt{Ok: false, Message: compErr.Error()}
		} else {
			asm.Comparison = speculumInputToFariNormalized(compIn)
		}
	}
	if methodBytes, ok := p.Files["policy/method.json"]; ok {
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
			return SpeculumReceiptInput{}, fmt.Errorf("%w: invalid policy/method.json: %v", ErrTamperedCapsule, err)
		}
		if mp.Behavioral != nil {
			asm.MethodBehavioralSha256 = mp.Behavioral.InputVectorSHA256
		}
		if mp.Environment != nil {
			asm.MethodEnvToolchain = mp.Environment.ToolchainDigest
			asm.MethodEnvGoos = mp.Environment.GOOS
			asm.MethodEnvGoarch = mp.Environment.GOARCH
			asm.MethodEnvCompiler = mp.Environment.CompilerDigest
			asm.MethodEnvSysroot = mp.Environment.SysrootDigest
		}
	}
	if quorumBytes, ok := p.Files["policy/quorum.json"]; ok {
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
			return SpeculumReceiptInput{}, fmt.Errorf("%w: invalid policy/quorum.json: %v", ErrTamperedCapsule, err)
		}
		for _, b := range qp.Builders {
			asm.QuorumSigners = append(asm.QuorumSigners, toFariIdentity(identityFromNexPublic(b.BuilderID, b.Role, "", b.Key, b.OperatorID, b.HostID)))
		}
	}
	attPaths := make([]string, 0)
	for path := range p.Files {
		if strings.HasPrefix(path, "attestations/") && strings.HasSuffix(path, ".json") {
			attPaths = append(attPaths, path)
		}
	}
	slices.Sort(attPaths)
	for _, path := range attPaths {
		var env struct {
			Payload jsonAttestationSummary `json:"payload"`
		}
		if err := json.Unmarshal(p.Files[path], &env); err != nil {
			return SpeculumReceiptInput{}, fmt.Errorf("%w: invalid attestation %s: %v", ErrTamperedCapsule, path, err)
		}
		asm.Attestations = append(asm.Attestations, toFariAttestationSummary(env.Payload))
	}
	if cdxBytes, ok := p.Files["interop/cyclonedx-1.6.json"]; ok {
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
						asm.InteropDeps = append(asm.InteropDeps, farireceipt.DepInput{Name: comp.Name, Sha256: h.Content})
						break
					}
				}
			}
		}
	}
	if spdxBytes, ok := p.Files["interop/spdx-2.3.json"]; ok {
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
						asm.InteropDeps = append(asm.InteropDeps, farireceipt.DepInput{Name: pkg.Name, Sha256: cs.ChecksumValue})
						break
					}
				}
			}
		}
	}
	for _, e := range p.Manifest.Entries {
		if strings.HasPrefix(e.Path, "artifacts/") {
			asm.FirstArtifactPath = strings.TrimPrefix(e.Path, "artifacts/")
			asm.FirstArtifactSha256 = e.SHA256
			break
		}
	}
	res, err := farireceipt.TryAssembleCapsuleReceipt(asm)
	return evalFariNormalizedReceipt(res, err)
}

func toFariAttestationSummary(s jsonAttestationSummary) farireceipt.AttestationSummaryInput {
	var me farireceipt.MethodEvidenceInput
	if s.MethodEvidence != nil {
		me.Present = true
		me.BehavioralTranscriptSha256 = s.MethodEvidence.BehavioralTranscriptSHA256
		me.ToolchainDigest = s.MethodEvidence.ToolchainDigest
		me.ProvenanceDigest = s.MethodEvidence.ProvenanceDigest
		for _, ec := range s.MethodEvidence.EnvironmentClaims {
			if ec.Key != "" {
				me.EnvClaims = append(me.EnvClaims, farireceipt.EnvKV{Key: ec.Key, Val: ec.Value})
			}
		}
	}
	return farireceipt.AttestationSummaryInput{
		Verified:            s.Verified,
		SignerId:            s.SignerID,
		SignerEd25519Sha256: s.SignerEd25519Hash,
		BuilderLabel:        s.BuilderLabel,
		ArtifactName:        s.ArtifactName,
		ArtifactSha256:      s.ArtifactSHA256,
		SourceRevision:      s.SourceRevision,
		RecipeDigest:        s.RecipeDigest,
		CreatedAtUtc:        s.CreatedAtUTC,
		ExpiresAtUtc:        s.ExpiresAtUTC,
		Method:              s.Method,
		MethodPolicySha256:  s.MethodPolicySHA,
		OperatorId:          s.OperatorID,
		HostId:              s.HostID,
		MethodEvidence:      me,
	}
}

func toFariIdentity(s SpeculumIdentityInput) farireceipt.IdentityInput {
	return farireceipt.IdentityInput{
		BuilderId:     s.BuilderID,
		Role:          s.Role,
		SignerId:      s.SignerID,
		Ed25519Sha256: s.Ed25519SHA256,
		OperatorId:    s.OperatorID,
		HostId:        s.HostID,
		Revoked:       s.Revoked,
	}
}

func speculumInputToFariNormalized(in SpeculumReceiptInput) farireceipt.NormalizedReceipt {
	out := farireceipt.NormalizedReceipt{
		Ok:                 true,
		Schema:             in.Schema,
		ClaimPrefix:        in.ClaimPrefix,
		ArtifactName:       in.ArtifactName,
		ArtifactSha256:     in.ArtifactSHA256,
		CapsuleSha256:      in.CapsuleSHA256,
		SourceRevision:     in.SourceRevision,
		SourceSha256:       in.SourceSHA256,
		RecipeDigest:       in.RecipeDigest,
		ToolchainDigest:    in.ToolchainDigest,
		TestSuiteDigest:    in.TestSuiteDigest,
		TestSuiteName:      in.TestSuiteName,
		Verdict:            in.Verdict,
		VerificationMethod: in.VerificationMethod,
		MethodPolicySha256: in.MethodPolicySHA256,
		ExpiresAtUtc:       in.ExpiresAtUTC,
	}
	for k, v := range in.EnvironmentClaims {
		out.EnvClaims = append(out.EnvClaims, farireceipt.EnvKV{Key: k, Val: v})
	}
	for _, d := range in.Dependencies {
		out.Dependencies = append(out.Dependencies, farireceipt.DepInput{
			Name: d.Name, ClaimId: d.ClaimID, Sha256: d.SHA256, Author: d.Author,
		})
	}
	for _, s := range in.Signers {
		out.Signers = append(out.Signers, toFariIdentity(s))
	}
	return out
}

func evalFariNormalizedReceipt(res farireceipt.NormalizedReceipt, callErr error) (SpeculumReceiptInput, error) {
	if callErr != nil {
		return SpeculumReceiptInput{}, fmt.Errorf("%w: %v", ErrInvalidInput, callErr)
	}
	if !res.Ok {
		return SpeculumReceiptInput{}, mapFariReasonErr(res.Reason, res.Message)
	}
	return fariNormalizedToSpeculumInput(res), nil
}

func fariNormalizedToSpeculumInput(nr farireceipt.NormalizedReceipt) SpeculumReceiptInput {
	in := SpeculumReceiptInput{
		Schema:             nr.Schema,
		ClaimPrefix:        nr.ClaimPrefix,
		ArtifactName:       nr.ArtifactName,
		ArtifactSHA256:     nr.ArtifactSha256,
		CapsuleSHA256:      nr.CapsuleSha256,
		SourceRevision:     nr.SourceRevision,
		SourceSHA256:       nr.SourceSha256,
		RecipeDigest:       nr.RecipeDigest,
		ToolchainDigest:    nr.ToolchainDigest,
		TestSuiteDigest:    nr.TestSuiteDigest,
		TestSuiteName:      nr.TestSuiteName,
		Verdict:            nr.Verdict,
		VerificationMethod: nr.VerificationMethod,
		MethodPolicySHA256: nr.MethodPolicySha256,
		ExpiresAtUTC:       nr.ExpiresAtUtc,
	}
	if len(nr.EnvClaims) > 0 {
		in.EnvironmentClaims = make(map[string]string, len(nr.EnvClaims))
		for _, kv := range nr.EnvClaims {
			in.EnvironmentClaims[kv.Key] = kv.Val
		}
	}
	for _, d := range nr.Dependencies {
		in.Dependencies = append(in.Dependencies, SpeculumDependencyInput{
			Name: d.Name, ClaimID: d.ClaimId, SHA256: d.Sha256, Author: d.Author,
		})
	}
	for _, s := range nr.Signers {
		in.Signers = append(in.Signers, SpeculumIdentityInput{
			BuilderID: s.BuilderId, Role: s.Role, SignerID: s.SignerId,
			Ed25519SHA256: s.Ed25519Sha256, OperatorID: s.OperatorId,
			HostID: s.HostId, Revoked: s.Revoked,
		})
	}
	return in
}
