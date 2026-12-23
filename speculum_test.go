package vestigium_test

import (
	"archive/zip"
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/vestigium"
)

type testIdentity struct {
	SigningPriv ed25519.PrivateKey
	Pub         vestigium.NexPublic
}

func newTestIdentity(t *testing.T, seedByte byte) testIdentity {
	t.Helper()
	var edSeed [32]byte
	var xSeed [32]byte
	for i := range edSeed {
		edSeed[i] = seedByte + byte(i)
		xSeed[i] = seedByte + 0x40 + byte(i)
	}
	edPriv := ed25519.NewKeyFromSeed(edSeed[:])
	edPub := edPriv.Public().(ed25519.PublicKey)

	xPriv, err := ecdh.X25519().NewPrivateKey(xSeed[:])
	if err != nil {
		t.Fatalf("x25519 key: %v", err)
	}
	pub := vestigium.NexPublic{
		Signing:    append([]byte(nil), edPub...),
		Encryption: append([]byte(nil), xPriv.PublicKey().Bytes()...),
	}
	if err := pub.Validate(); err != nil {
		t.Fatalf("validate test public key: %v", err)
	}
	return testIdentity{SigningPriv: edPriv, Pub: pub}
}

func signTestFaris(t *testing.T, id testIdentity, contentKind string, payload []byte, detached bool, created, expires time.Time, retention *vestigium.FarisRetentionPolicy) []byte {
	t.Helper()
	hdr := vestigium.FarisSignedHeader{
		Schema:              "fari/file/signed/v1",
		SignerID:            id.Pub.ID(),
		SignerEd25519SHA256: vestigium.DigestBytes(id.Pub.Signing),
		SignerPublic:        id.Pub,
		ContentKind:         contentKind,
		ContentSHA256:       vestigium.DigestBytes(payload),
		ContentSize:         int64(len(payload)),
		CreatedAtUTC:        created.UTC().Format(time.RFC3339Nano),
		Retention:           retention,
	}
	if !expires.IsZero() {
		hdr.ExpiresAtUTC = expires.UTC().Format(time.RFC3339Nano)
	}
	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		t.Fatalf("marshal faris header: %v", err)
	}
	flags := uint16(0)
	if detached {
		flags = 1
	}
	contentHashRaw, _ := hex.DecodeString(hdr.ContentSHA256)
	sigInput := make([]byte, 0, len("fari/file/signed/v1\x00")+2+4+len(hdrBytes)+8+32)
	sigInput = append(sigInput, "fari/file/signed/v1\x00"...)
	sigInput = binary.BigEndian.AppendUint16(sigInput, flags)
	sigInput = binary.BigEndian.AppendUint32(sigInput, uint32(len(hdrBytes)))
	sigInput = append(sigInput, hdrBytes...)
	sigInput = binary.BigEndian.AppendUint64(sigInput, uint64(len(payload)))
	sigInput = append(sigInput, contentHashRaw...)
	sig := ed25519.Sign(id.SigningPriv, sigInput)

	var out bytes.Buffer
	out.WriteString("FARIS1\x00\x01")
	_ = binary.Write(&out, binary.BigEndian, flags)
	_ = binary.Write(&out, binary.BigEndian, uint16(0))
	_ = binary.Write(&out, binary.BigEndian, uint32(len(hdrBytes)))
	out.Write(hdrBytes)
	if detached {
		_ = binary.Write(&out, binary.BigEndian, uint64(0))
	} else {
		_ = binary.Write(&out, binary.BigEndian, uint64(len(payload)))
		out.Write(payload)
	}
	out.Write(sig)
	footer := sha256.Sum256(out.Bytes())
	out.Write(footer[:])
	return out.Bytes()
}

func signTestRevocation(t *testing.T, id testIdentity, kind, targetValue, reason string, effectiveAt, signedAt time.Time) vestigium.RevocationRecord {
	t.Helper()
	payload := vestigium.RevocationPayload{
		Schema:         "speculum/revocation-payload/v1",
		TargetKind:     kind,
		TargetValue:    targetValue,
		Reason:         reason,
		EffectiveAtUTC: effectiveAt.UTC().Format(time.RFC3339Nano),
		IssuerID:       id.Pub.ID(),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal revocation payload: %v", err)
	}
	payloadSHA := vestigium.DigestBytes(payloadBytes)
	streamID := "speculum/revocation/v1/" + payloadSHA[:16]

	genPayload, _ := json.Marshal(struct {
		StreamID string `json:"stream_id"`
		Kind     string `json:"kind"`
		AuthorID string `json:"author_id"`
	}{streamID, "audit", id.Pub.ID()})
	genHash := vestigium.DigestBytes(append([]byte("nexum/packet/genesis/v1\x00"), genPayload...))

	createdStr := signedAt.UTC().Format(time.RFC3339Nano)
	bodyBytes, _ := json.Marshal(struct {
		Version        int    `json:"version"`
		StreamID       string `json:"stream_id"`
		Kind           string `json:"kind"`
		Seq            uint64 `json:"seq"`
		TotalPackets   uint64 `json:"total_packets"`
		PrevPacketHash string `json:"prev_packet_hash"`
		PayloadSHA256  string `json:"payload_sha256"`
		PayloadLen     int    `json:"payload_len"`
		AuthorID       string `json:"author_id"`
		CreatedAtUTC   string `json:"created_at_utc"`
	}{1, streamID, "audit", 0, 1, genHash, payloadSHA, len(payloadBytes), id.Pub.ID(), createdStr})
	sig := ed25519.Sign(id.SigningPriv, append([]byte("nexum/packet/v1\x00"), bodyBytes...))

	return vestigium.RevocationRecord{
		Schema:       "speculum/revocation/v1",
		Payload:      payload,
		IssuerPublic: id.Pub,
		Proof: vestigium.NexSignedPacket{
			Version:        1,
			StreamID:       streamID,
			Kind:           "audit",
			Seq:            0,
			TotalPackets:   1,
			PrevPacketHash: genHash,
			PayloadSHA256:  payloadSHA,
			PayloadBytes:   payloadBytes,
			AuthorID:       id.Pub.ID(),
			CreatedAtUTC:   createdStr,
			Signature:      sig,
		},
	}
}

func buildTestCapsuleZIP(t *testing.T, sealer testIdentity, manifest vestigium.CapsuleManifest, files map[string][]byte, created, expires time.Time) []byte {
	t.Helper()
	var entries []vestigium.CapsuleEntry
	for _, e := range manifest.Entries {
		entries = append(entries, e)
	}
	slices.SortFunc(entries, func(a, b vestigium.CapsuleEntry) int {
		return strings.Compare(a.Path, b.Path)
	})
	manifest.Entries = entries

	lines := make([]string, 0, len(entries))
	for _, e := range entries {
		state := "present"
		if e.Redacted {
			state = "redacted"
		} else if e.Encrypted {
			state = "encrypted:" + e.EncryptedSHA256
		}
		lines = append(lines, fmt.Sprintf("%s:%s:%d:%s", e.Path, e.SHA256, e.Size, state))
	}
	manifest.TreeSHA256 = vestigium.DigestString("speculum/capsule-tree/v1\x00" + strings.Join(lines, "\n"))

	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	sealBytes := signTestFaris(t, sealer, "speculum-capsule", manifestBytes, true, created, expires, nil)

	allFiles := make(map[string][]byte, len(files)+2)
	for k, v := range files {
		allFiles[k] = v
	}
	allFiles["manifest.json"] = manifestBytes
	allFiles["seal.faris"] = sealBytes

	return zipFromFiles(t, allFiles)
}

func zipFromFiles(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	slices.Sort(names)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		hdr := &zip.FileHeader{
			Name:     name,
			Method:   zip.Store,
			Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC),
		}
		hdr.SetMode(0o644)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("create zip header %s: %v", name, err)
		}
		if _, err := w.Write(files[name]); err != nil {
			t.Fatalf("write zip entry %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func TestZeroExternalDepsInGoMod(t *testing.T) {
	raw, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "replace") {
		t.Fatalf("vestigium/go.mod must not contain replace directives:\n%s", text)
	}
	// Root package vestigium (including Speculum support) and internal packages
	// must stay 100% Go stdlib (subpackages such as vestigium/signed may depend on nexum/v3).
	checkPureStdlibDir := func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read dir %s: %v", dir, err)
		}
		fset := token.NewFileSet()
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			fpath := filepath.Join(dir, name)
			f, err := parser.ParseFile(fset, fpath, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", fpath, err)
			}
			for _, imp := range f.Imports {
				p := strings.Trim(imp.Path.Value, `"`)
				if strings.HasPrefix(p, "github.com/WillBeebe/vestigium/internal/") {
					continue
				}
				firstSeg, _, _ := strings.Cut(p, "/")
				if strings.Contains(firstSeg, ".") {
					t.Fatalf("%s must stay pure stdlib; found external import %q", fpath, p)
				}
			}
		}
	}
	checkPureStdlibDir(".")
	if internalEntries, err := os.ReadDir("internal"); err == nil {
		for _, entry := range internalEntries {
			if entry.IsDir() {
				checkPureStdlibDir(filepath.Join("internal", entry.Name()))
			}
		}
	}
}

func TestIngestSpeculumReceiptAllInputsAndSelectiveReproPlan(t *testing.T) {
	t0 := mustTime(t, "2026-12-20T01:00:00Z")
	t1 := t0.Add(15 * time.Minute)
	t2 := t0.Add(30 * time.Minute)
	t3 := t0.Add(45 * time.Minute)
	exp := t0.Add(24 * time.Hour)

	idA := newTestIdentity(t, 1)
	idB := newTestIdentity(t, 50)

	g := vestigium.New()
	resA, err := g.IngestSpeculumReceipt(vestigium.SpeculumReceiptInput{
		ClaimPrefix:        "svc-a",
		ArtifactName:       "svc-a.bin",
		ArtifactSHA256:     vestigium.DigestString("svc-a-bin-v1"),
		CapsuleSHA256:      vestigium.DigestString("capsule-a-v1"),
		SourceRevision:     "git:deadbeef01",
		SourceSHA256:       vestigium.DigestString("src-a-v1"),
		RecipeDigest:       vestigium.DigestString("recipe-a-v1"),
		ToolchainDigest:    vestigium.DigestString("go1.26-linux-amd64"),
		EnvironmentClaims:  map[string]string{"GOOS": "linux", "GOARCH": "amd64"},
		Dependencies:       []vestigium.SpeculumDependencyInput{{Name: "stdlib-pin", SHA256: vestigium.DigestString("dep-1")}},
		ModelDigest:        vestigium.DigestString("model-weights-v1"),
		ModelName:          "eval-llm-v1",
		TestSuiteDigest:    vestigium.DigestString("suite-v1"),
		TestSuiteName:      "conformance-suite",
		Verdict:            "reproduced",
		VerificationMethod: "behavioral",
		Signers: []vestigium.SpeculumIdentityInput{{
			BuilderID:     "builder-alpha",
			Role:          "owner",
			SignerID:      idA.Pub.ID(),
			Ed25519SHA256: vestigium.DigestBytes(idA.Pub.Signing),
		}},
		Expiry: exp,
	}, t0)
	if err != nil {
		t.Fatalf("IngestSpeculumReceipt svc-a: %v", err)
	}
	if resA.TargetClaimID != "svc-a/artifact" {
		t.Fatalf("target claim = %q, want svc-a/artifact", resA.TargetClaimID)
	}
	if len(resA.InputClaims) != 7 {
		t.Fatalf("expected 7 input claims (source,recipe,toolchain,dep,model,identity,test_suite), got %d: %v", len(resA.InputClaims), resA.InputClaims)
	}
	if resA.ReproPlan.AffectedCount != 0 {
		t.Fatalf("expected fresh repro plan on initial reproduced receipt, got %+v", resA.ReproPlan)
	}

	// Add downstream release claim depending on svc-a/artifact.
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "svc-a/deploy",
		EvidenceSHA256: vestigium.DigestString("deploy-svc-a"),
		Author:         "release-bot",
		Dependencies:   []string{"svc-a/artifact"},
		Confidence:     0.9,
		Expiry:         exp,
	}, t0); err != nil {
		t.Fatalf("add downstream deploy claim: %v", err)
	}

	// Add unrelated fresh build svc-b signed by idB.
	if _, err := g.IngestSpeculumReceipt(vestigium.SpeculumReceiptInput{
		ClaimPrefix:        "svc-b",
		ArtifactName:       "svc-b.bin",
		ArtifactSHA256:     vestigium.DigestString("svc-b-bin-v1"),
		SourceRevision:     "git:cafebabe01",
		RecipeDigest:       vestigium.DigestString("recipe-b-v1"),
		Verdict:            "reproduced",
		VerificationMethod: "byte",
		Signers: []vestigium.SpeculumIdentityInput{{
			BuilderID:     "builder-beta",
			Role:          "owner",
			SignerID:      idB.Pub.ID(),
			Ed25519SHA256: vestigium.DigestBytes(idB.Pub.Signing),
		}},
		Expiry: exp,
	}, t0); err != nil {
		t.Fatalf("IngestSpeculumReceipt svc-b: %v", err)
	}

	// Verify strict JSON lowercase persistence round-trip.
	graphPath := filepath.Join(t.TempDir(), "speculum-graph.json")
	if err := vestigium.Save(graphPath, g); err != nil {
		t.Fatalf("Save graph: %v", err)
	}
	g, err = vestigium.Load(graphPath)
	if err != nil {
		t.Fatalf("Load graph: %v", err)
	}

	// Idempotent re-ingestion must not bump revisions.
	reingest, err := g.IngestSpeculumReceipt(vestigium.SpeculumReceiptInput{
		ClaimPrefix:        "svc-b",
		ArtifactName:       "svc-b.bin",
		ArtifactSHA256:     vestigium.DigestString("svc-b-bin-v1"),
		SourceRevision:     "git:cafebabe01",
		RecipeDigest:       vestigium.DigestString("recipe-b-v1"),
		Verdict:            "reproduced",
		VerificationMethod: "byte",
		Signers: []vestigium.SpeculumIdentityInput{{
			BuilderID:     "builder-beta",
			Role:          "owner",
			SignerID:      idB.Pub.ID(),
			Ed25519SHA256: vestigium.DigestBytes(idB.Pub.Signing),
		}},
		Expiry: exp,
	}, t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("idempotent re-ingest: %v", err)
	}
	if len(reingest.AddedClaims) != 0 || len(reingest.RevisedClaims) != 0 {
		t.Fatalf("expected idempotent re-ingest, got added=%v revised=%v", reingest.AddedClaims, reingest.RevisedClaims)
	}

	// 1. Revise toolchain -> selective plan queues [svc-a/artifact, svc-a/deploy] only.
	newToolchain := vestigium.DigestString("go1.26.1-linux-amd64")
	if _, err := g.Revise(vestigium.ClaimRevision{
		ID:             "svc-a/toolchain",
		EvidenceSHA256: &newToolchain,
	}, t1); err != nil {
		t.Fatalf("revise toolchain: %v", err)
	}
	plan1, err := g.BuildReproPlan(t1, vestigium.ReproPlanOptions{})
	if err != nil {
		t.Fatalf("BuildReproPlan after toolchain change: %v", err)
	}
	if len(plan1.Queue) != 2 || plan1.Queue[0].ClaimID != "svc-a/artifact" || plan1.Queue[1].ClaimID != "svc-a/deploy" {
		t.Fatalf("unexpected selective plan after toolchain change: %+v", plan1.Queue)
	}
	if !slices.Contains(plan1.UnaffectedClaims, "svc-b/artifact") {
		t.Fatalf("expected svc-b/artifact to stay unaffected, got %v", plan1.UnaffectedClaims)
	}

	// 2. Revise model expiry to expire at t2 -> queues model, artifact, deploy in topological order.
	earlyExp := t2
	if _, err := g.Revise(vestigium.ClaimRevision{
		ID:     "svc-a/model",
		Expiry: &earlyExp,
	}, t1); err != nil {
		t.Fatalf("revise model expiry: %v", err)
	}
	plan2, err := g.BuildReproPlan(t2, vestigium.ReproPlanOptions{})
	if err != nil {
		t.Fatalf("BuildReproPlan at model expiry: %v", err)
	}
	if len(plan2.Queue) != 3 || plan2.Queue[0].ClaimID != "svc-a/model" || plan2.Queue[1].ClaimID != "svc-a/artifact" || plan2.Queue[2].ClaimID != "svc-a/deploy" {
		t.Fatalf("unexpected expiry repro plan: %+v", plan2.Queue)
	}
	if !plan2.Queue[0].Expired || plan2.Queue[0].Action != "revalidate" {
		t.Fatalf("expected model revalidate action, got %+v", plan2.Queue[0])
	}

	// 3. Revoke signing identity idA -> marks identity and artifact revoked/upstream_revoked, svc-b stays fresh!
	revRes, err := g.RevokeIdentity(idA.Pub.ID(), "builder-alpha key compromised", "rev-2026-001", t3)
	if err != nil {
		t.Fatalf("RevokeIdentity: %v", err)
	}
	if len(revRes.RevokedClaims) != 2 {
		t.Fatalf("expected 2 claims bound to idA (identity + artifact), got %v", revRes.RevokedClaims)
	}
	if !slices.Equal(revRes.InvalidatedDependents, []string{"svc-a/deploy"}) {
		t.Fatalf("invalidated dependents = %v, want [svc-a/deploy]", revRes.InvalidatedDependents)
	}

	plan3, err := g.BuildReproPlan(t3, vestigium.ReproPlanOptions{})
	if err != nil {
		t.Fatalf("BuildReproPlan after RevokeIdentity: %v", err)
	}
	if !slices.Contains(plan3.UnaffectedClaims, "svc-b/artifact") {
		t.Fatalf("expected svc-b/artifact unaffected by idA revocation, got %v", plan3.UnaffectedClaims)
	}
	var foundRevokedAction bool
	for _, item := range plan3.Queue {
		if item.ClaimID == "svc-a/artifact" {
			if !item.Revoked || item.Action != "replace_revoked" {
				t.Fatalf("expected svc-a/artifact revoked/replace_revoked, got %+v", item)
			}
			foundRevokedAction = true
		}
		if item.ClaimID == "svc-a/deploy" {
			hasUpstreamRevoked := slices.ContainsFunc(item.Reasons, func(r vestigium.StaleReason) bool {
				return r.Kind == vestigium.ReasonUpstreamRevoked
			})
			if !hasUpstreamRevoked {
				t.Fatalf("expected ReasonUpstreamRevoked on deploy, got %+v", item.Reasons)
			}
		}
	}
	if !foundRevokedAction {
		t.Fatalf("missing svc-a/artifact in plan3: %+v", plan3.Queue)
	}

	// Fail-closed: calling Revise without Revoked=&false keeps claim revoked.
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "svc-a/artifact"}, t3.Add(time.Minute)); err != nil {
		t.Fatalf("revise without unrevoke: %v", err)
	}
	stillRevoked, _ := g.Get("svc-a/artifact")
	if !stillRevoked.Revoked || !stillRevoked.Stale {
		t.Fatalf("expected revoked claim to remain revoked until explicitly cleared: %+v", stillRevoked)
	}

	// RevokeClaim on svc-b/recipe cascades ReasonUpstreamRevoked to svc-b/artifact.
	revClaimRes, err := g.RevokeClaim("svc-b/recipe", "recipe CVE", "advisory-42", t3.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("RevokeClaim svc-b/recipe: %v", err)
	}
	if !slices.Equal(revClaimRes.InvalidatedDependents, []string{"svc-b/artifact"}) {
		t.Fatalf("expected svc-b/artifact invalidated by RevokeClaim, got %v", revClaimRes.InvalidatedDependents)
	}
	bStatus, err := g.Provenance("svc-b/artifact", t3.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("Provenance svc-b/artifact: %v", err)
	}
	if !bStatus.Stale || bStatus.StaleReasons[0].Kind != vestigium.ReasonUpstreamRevoked {
		t.Fatalf("expected upstream_revoked on svc-b/artifact, got %+v", bStatus.StaleReasons)
	}
	// Explicitly clear revocation on svc-b/recipe and revalidate svc-b/artifact.
	unrevoke := false
	newRec := vestigium.DigestString("recipe-b-v2")
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "svc-b/recipe", EvidenceSHA256: &newRec, Revoked: &unrevoke}, t3.Add(3*time.Minute)); err != nil {
		t.Fatalf("unrevoke svc-b/recipe: %v", err)
	}
	reproVerdict := "reproduced"
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "svc-b/artifact", Verdict: &reproVerdict}, t3.Add(4*time.Minute)); err != nil {
		t.Fatalf("revalidate svc-b/artifact: %v", err)
	}
	bFresh, _ := g.Provenance("svc-b/artifact", t3.Add(4*time.Minute))
	if bFresh.Stale || bFresh.Revoked {
		t.Fatalf("expected svc-b/artifact fresh after recipe unrevoke + revalidate, got stale=%v revoked=%v", bFresh.Stale, bFresh.Revoked)
	}
}

func TestIngestExternalReceiptSchemasAndNegativeInputs(t *testing.T) {
	now := mustTime(t, "2026-12-20T02:00:00Z")
	idA := newTestIdentity(t, 11)
	idB := newTestIdentity(t, 22)
	srcSHA := vestigium.DigestString("src")
	recSHA := vestigium.DigestString("rec")
	artSHA := vestigium.DigestString("art")
	tcSHA := vestigium.DigestString("tc")

	g := vestigium.New()

	// 1. speculum/comparison-report/v1 with signed_mismatch.
	compJSON := fmt.Sprintf(`{
  "schema": "speculum/comparison-report/v1",
  "verdict": "signed_mismatch",
  "status": "attention",
  "source_revision": "rev-100",
  "recipe_digest": "%s",
  "attestation_a": {
    "verified": true,
    "signer_id": "%s",
    "signer_ed25519_sha256": "%s",
    "builder_label": "builder-1",
    "artifact_name": "comp.bin",
    "artifact_sha256": "%s",
    "method_evidence": {"toolchain_digest": "%s"}
  },
  "attestation_b": {
    "verified": true,
    "signer_id": "%s",
    "signer_ed25519_sha256": "%s",
    "builder_label": "builder-2",
    "artifact_name": "comp.bin",
    "artifact_sha256": "%s"
  }
}`, recSHA, idA.Pub.ID(), vestigium.DigestBytes(idA.Pub.Signing), artSHA, tcSHA, idB.Pub.ID(), vestigium.DigestBytes(idB.Pub.Signing), vestigium.DigestString("diff"))

	res1, err := g.IngestReceipt([]byte(compJSON), vestigium.IngestOptions{ClaimPrefix: "comp"}, now)
	if err != nil {
		t.Fatalf("IngestReceipt comparison-report: %v", err)
	}
	if res1.ReproPlan.AffectedCount == 0 {
		t.Fatalf("expected signed_mismatch to generate non-empty repro plan")
	}
	cComp, _ := g.Get("comp/artifact")
	if cComp.Verdict != "signed_mismatch" || !cComp.Stale || cComp.StaleReasons[0].Kind != vestigium.ReasonSpeculumMismatch {
		t.Fatalf("unexpected comparison claim state: %+v", cComp)
	}

	// 2. speculum/quorum-report/v1 with reproduced verdict.
	quorumJSON := fmt.Sprintf(`{
  "schema": "speculum/quorum-report/v1",
  "verdict": "reproduced",
  "status": "ok",
  "method": "numerical",
  "source_revision": "rev-200",
  "recipe_digest": "%s",
  "agreed_artifact_sha256": "%s",
  "builders": [
    {
      "builder_id": "b1",
      "role": "owner",
      "operator_id": "op1",
      "host_id": "h1",
      "verified": true,
      "attestation": {
        "artifact_name": "q.bin",
        "artifact_sha256": "%s",
        "signer_id": "%s",
        "signer_ed25519_sha256": "%s"
      }
    }
  ]
}`, recSHA, artSHA, artSHA, idA.Pub.ID(), vestigium.DigestBytes(idA.Pub.Signing))
	res2, err := g.IngestReceipt([]byte(quorumJSON), vestigium.IngestOptions{ClaimPrefix: "quorum"}, now)
	if err != nil {
		t.Fatalf("IngestReceipt quorum-report: %v", err)
	}
	cq, _ := g.Get(res2.TargetClaimID)
	if cq.Verdict != "reproduced" || cq.VerificationMethod != "numerical" || cq.Stale {
		t.Fatalf("unexpected quorum claim: %+v", cq)
	}

	// 3. legacy Nectere {policy, evidence, result} receipt.
	nectereJSON, _ := json.Marshal(map[string]any{
		"policy": map[string]any{
			"pair":       map[string]any{"owner": idA.Pub, "witness": idB.Pub},
			"inputs":     map[string]any{"source_sha256": srcSHA, "recipe_sha256": recSHA},
			"owner_id":   idA.Pub.ID(),
			"witness_id": idB.Pub.ID(),
		},
		"evidence": map[string]any{},
		"result": map[string]any{
			"verdict":        "reproduced",
			"owner_sha256":   artSHA,
			"witness_sha256": artSHA,
		},
	})
	res3, err := g.IngestReceipt(nectereJSON, vestigium.IngestOptions{ClaimPrefix: "nectere-legacy"}, now)
	if err != nil {
		t.Fatalf("IngestReceipt legacy nectere: %v", err)
	}
	cn, _ := g.Get(res3.TargetClaimID)
	if cn.Verdict != "reproduced" || cn.EvidenceSHA256 != artSHA {
		t.Fatalf("unexpected legacy nectere claim: %+v", cn)
	}

	// Negative tests + atomicity check.
	snapCount := g.Len()
	badReceipts := []struct {
		name string
		raw  string
		want error
	}{
		{"empty", "", vestigium.ErrInvalidInput},
		{"trailing", `{"schema":"speculum/comparison-report/v1","verdict":"reproduced"} {"extra":1}`, vestigium.ErrInvalidInput},
		{"invalid_utf8", "{\"schema\":\"speculum/comparison-report/v1\",\"verdict\":\"reproduced\xff\"}", vestigium.ErrInvalidInput},
		{"unsupported_schema", `{"schema":"unknown/v9","verdict":"reproduced"}`, vestigium.ErrUnsupportedSchema},
		{"missing_verdict", `{"schema":"speculum/comparison-report/v1"}`, vestigium.ErrInvalidInput},
	}
	for _, tc := range badReceipts {
		if _, err := g.IngestReceipt([]byte(tc.raw), vestigium.IngestOptions{}, now); !errors.Is(err, tc.want) {
			t.Fatalf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
	if _, err := g.IngestReceipt([]byte(quorumJSON), vestigium.IngestOptions{
		ClaimPrefix:       "rollback-check",
		ExtraDependencies: []string{"does-not-exist"},
	}, now); !errors.Is(err, vestigium.ErrMissingReference) {
		t.Fatalf("expected ErrMissingReference on missing extra dep, got %v", err)
	}
	if g.Len() != snapCount {
		t.Fatalf("failed ingestion mutated graph: len=%d want %d", g.Len(), snapCount)
	}
}

func TestVerifyFarisAndSignedRevocationRecord(t *testing.T) {
	created := mustTime(t, "2026-12-20T00:00:00Z")
	expires := mustTime(t, "2026-12-21T00:00:00Z")
	mid := mustTime(t, "2026-12-20T12:00:00Z")

	sealer := newTestIdentity(t, 1)
	other := newTestIdentity(t, 9)
	payload := []byte("fari 1\na <say> \"hello\"\n")

	ret := &vestigium.FarisRetentionPolicy{Mode: "standard", DeleteAfterExpiry: true}
	farisEmbedded := signTestFaris(t, sealer, "raw", payload, false, created, expires, ret)
	farisDetached := signTestFaris(t, sealer, "speculum-capsule", payload, true, created, expires, ret)

	if _, err := vestigium.VerifyFaris(farisEmbedded, payload, []vestigium.NexPublic{sealer.Pub}, mid); err != nil {
		t.Fatalf("VerifyFaris embedded: %v", err)
	}
	if _, err := vestigium.VerifyFaris(farisDetached, payload, []vestigium.NexPublic{sealer.Pub}, mid); err != nil {
		t.Fatalf("VerifyFaris detached: %v", err)
	}

	// Expiry boundary (!now.Before(expires)).
	if _, err := vestigium.VerifyFaris(farisEmbedded, payload, []vestigium.NexPublic{sealer.Pub}, expires); !errors.Is(err, vestigium.ErrExpired) {
		t.Fatalf("expected ErrExpired at exact boundary, got %v", err)
	}
	// Wrong pinned key.
	if _, err := vestigium.VerifyFaris(farisEmbedded, payload, []vestigium.NexPublic{other.Pub}, mid); !errors.Is(err, vestigium.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on wrong key, got %v", err)
	}
	// 1-bit flip in footer/signature.
	tampered := slices.Clone(farisEmbedded)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := vestigium.VerifyFaris(tampered, payload, []vestigium.NexPublic{sealer.Pub}, mid); !errors.Is(err, vestigium.ErrTamperedCapsule) {
		t.Fatalf("expected ErrTamperedCapsule on footer bit flip, got %v", err)
	}

	// Signed revocation record verification across target kinds & negative checks.
	g := vestigium.New()
	artSHA := vestigium.DigestString("revokable-art")
	_, _ = g.IngestSpeculumReceipt(vestigium.SpeculumReceiptInput{
		ClaimPrefix:    "rev-test",
		ArtifactName:   "rev.bin",
		ArtifactSHA256: artSHA,
		RecipeDigest:   vestigium.DigestString("rev-rec"),
		Verdict:        "reproduced",
		Signers: []vestigium.SpeculumIdentityInput{{
			BuilderID:     "b1",
			SignerID:      other.Pub.ID(),
			Ed25519SHA256: vestigium.DigestBytes(other.Pub.Signing),
		}},
		Expiry: expires,
	}, created)

	// Future effective_at should not revoke yet.
	futureRec := signTestRevocation(t, sealer, "signer_id", other.Pub.ID(), "scheduled rotation", expires, mid)
	futureRes, err := g.Revoke(futureRec, []vestigium.NexPublic{sealer.Pub}, mid)
	if err != nil {
		t.Fatalf("Revoke future record: %v", err)
	}
	if len(futureRes.RevokedClaims) != 0 {
		t.Fatalf("future revocation should not take effect before effective_at_utc, got %v", futureRes.RevokedClaims)
	}

	// Tampered payload rejected.
	badRec := futureRec
	badRec.Payload.Reason = "tampered reason"
	if _, err := g.Revoke(badRec, []vestigium.NexPublic{sealer.Pub}, expires); !errors.Is(err, vestigium.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on tampered revocation payload, got %v", err)
	}
	// Wrong pinned revoker key rejected.
	if _, err := g.Revoke(futureRec, []vestigium.NexPublic{other.Pub}, expires); !errors.Is(err, vestigium.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on unpinned revoker key, got %v", err)
	}
	// Effective at exact boundary.
	effRes, err := g.Revoke(futureRec, []vestigium.NexPublic{sealer.Pub}, expires)
	if err != nil {
		t.Fatalf("Revoke at effective boundary: %v", err)
	}
	if len(effRes.RevokedClaims) != 2 {
		t.Fatalf("expected 2 revoked claims, got %v", effRes.RevokedClaims)
	}
}

func TestIngestCapsuleAndRedactionsAndTamperRejection(t *testing.T) {
	created := mustTime(t, "2026-12-20T00:00:00Z")
	expires := mustTime(t, "2026-12-22T00:00:00Z")
	now := mustTime(t, "2026-12-20T06:00:00Z")

	sealer := newTestIdentity(t, 3)
	builder := newTestIdentity(t, 7)
	revoker := newTestIdentity(t, 13)

	artBytes := []byte("compiled-binary-payload-v1")
	artSHA := vestigium.DigestBytes(artBytes)
	srcSHA := vestigium.DigestString("source-commit-1")
	recSHA := vestigium.DigestString("recipe-1")
	tcSHA := vestigium.DigestString("toolchain-1")
	tsSHA := vestigium.DigestString("testsuite-1")
	depSHA := vestigium.DigestString("lib-dep-1")

	methodBytes, _ := json.Marshal(map[string]any{
		"schema": "speculum/method-policy/v1",
		"method": "behavioral",
		"behavioral": map[string]any{
			"input_vector_sha256": tsSHA,
		},
		"environment": map[string]any{
			"goos":             "linux",
			"goarch":           "amd64",
			"toolchain_digest": tcSHA,
		},
	})
	quorumBytes, _ := json.Marshal(map[string]any{
		"schema": "speculum/quorum-policy/v1",
		"k":      1,
		"n":      1,
		"builders": []map[string]any{{
			"builder_id":  "b-owner",
			"role":        "owner",
			"key":         builder.Pub,
			"operator_id": "op-1",
			"host_id":     "host-1",
		}},
	})
	compBytes, _ := json.Marshal(map[string]any{
		"schema":                 "speculum/quorum-report/v1",
		"verdict":                "reproduced",
		"method":                 "behavioral",
		"source_revision":        srcSHA,
		"recipe_digest":          recSHA,
		"agreed_artifact_sha256": artSHA,
		"builders": []map[string]any{{
			"builder_id": "b-owner",
			"role":       "owner",
			"verified":   true,
			"attestation": map[string]any{
				"artifact_name":         "app.bin",
				"artifact_sha256":       artSHA,
				"signer_id":             builder.Pub.ID(),
				"signer_ed25519_sha256": vestigium.DigestBytes(builder.Pub.Signing),
			},
		}},
	})
	cdxBytes, _ := json.Marshal(map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.6",
		"components": []map[string]any{
			{"name": "app.bin", "hashes": []map[string]string{{"alg": "SHA-256", "content": artSHA}}},
			{"name": "crypto-lib", "hashes": []map[string]string{{"alg": "SHA-256", "content": depSHA}}},
		},
	})

	// Test 1: Redacted + Encrypted disclosure capsule with embedded revocation.
	encBytes := append([]byte("FARIX1\x00\x01"), []byte("ciphertext-stub")...)
	encSHA := vestigium.DigestBytes(encBytes)
	secretLog := []byte("secret-build-log")
	secretLogSHA := vestigium.DigestBytes(secretLog)

	redactionsBytes, _ := json.Marshal(vestigium.RedactionsFile{
		Schema: "speculum/redactions/v1",
		Mode:   "encrypted_recipients",
		Entries: []vestigium.RedactionEntry{
			{
				Path:             "artifacts/app.bin",
				OriginalSize:     int64(len(artBytes)),
				CommitmentSHA256: artSHA,
				Mode:             "encrypted",
				EncryptedPath:    "artifacts/app.bin.farix",
				EncryptedSHA256:  encSHA,
				Reason:           "recipient-only binary",
			},
			{
				Path:             "artifacts/build.log",
				OriginalSize:     int64(len(secretLog)),
				CommitmentSHA256: secretLogSHA,
				Mode:             "redacted",
				Reason:           "internal paths stripped",
			},
		},
	})

	revRec := signTestRevocation(t, revoker, "signer_id", builder.Pub.ID(), "retired builder", created, created)
	revBytes, _ := json.Marshal(revRec)

	files := map[string][]byte{
		"policy/method.json":           methodBytes,
		"policy/quorum.json":           quorumBytes,
		"verdict/comparison.json":      compBytes,
		"interop/cyclonedx-1.6.json":   cdxBytes,
		"disclosure/redactions.json":   redactionsBytes,
		"artifacts/app.bin.farix":      encBytes,
		"revocations/rev-builder.json": revBytes,
	}
	entries := []vestigium.CapsuleEntry{
		{Path: "policy/method.json", SHA256: vestigium.DigestBytes(methodBytes), Size: int64(len(methodBytes)), MediaType: "application/json", Classification: "public"},
		{Path: "policy/quorum.json", SHA256: vestigium.DigestBytes(quorumBytes), Size: int64(len(quorumBytes)), MediaType: "application/json", Classification: "public"},
		{Path: "verdict/comparison.json", SHA256: vestigium.DigestBytes(compBytes), Size: int64(len(compBytes)), MediaType: "application/json", Classification: "public"},
		{Path: "interop/cyclonedx-1.6.json", SHA256: vestigium.DigestBytes(cdxBytes), Size: int64(len(cdxBytes)), MediaType: "application/json", Classification: "public"},
		{Path: "disclosure/redactions.json", SHA256: vestigium.DigestBytes(redactionsBytes), Size: int64(len(redactionsBytes)), MediaType: "application/json", Classification: "public"},
		{Path: "artifacts/app.bin", SHA256: artSHA, Size: int64(len(artBytes)), MediaType: "application/octet-stream", Classification: "restricted", Encrypted: true, EncryptedPath: "artifacts/app.bin.farix", EncryptedSHA256: encSHA},
		{Path: "artifacts/build.log", SHA256: secretLogSHA, Size: int64(len(secretLog)), MediaType: "text/plain", Classification: "redacted", Redacted: true},
		{Path: "revocations/rev-builder.json", SHA256: vestigium.DigestBytes(revBytes), Size: int64(len(revBytes)), MediaType: "application/json", Classification: "public"},
	}

	manifest := vestigium.CapsuleManifest{
		Schema:             "speculum/capsule/v1",
		CapsuleID:          "cap-app-v1",
		CreatedAtUTC:       created.UTC().Format(time.RFC3339Nano),
		ExpiresAtUTC:       expires.UTC().Format(time.RFC3339Nano),
		DisclosureMode:     "encrypted",
		SourceRevision:     srcSHA,
		RecipeDigest:       recSHA,
		Method:             "behavioral",
		MethodPolicySHA256: vestigium.DigestBytes(methodBytes),
		QuorumPolicySHA256: vestigium.DigestBytes(quorumBytes),
		Verdict:            "reproduced",
		ReportSchema:       "speculum/quorum-report/v1",
		Entries:            entries,
	}
	capBytes := buildTestCapsuleZIP(t, sealer, manifest, files, created, expires)

	// Without RevocationKeys, capsule containing revocations/* MUST fail closed.
	gFail := vestigium.New()
	if _, err := gFail.IngestCapsule(capBytes, vestigium.IngestOptions{PinnedKeys: []vestigium.NexPublic{sealer.Pub}}, now); !errors.Is(err, vestigium.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature without RevocationKeys, got %v", err)
	}
	if gFail.Len() != 0 {
		t.Fatalf("failed capsule ingest must not mutate graph")
	}

	// With both PinnedKeys and RevocationKeys, succeeds and cascades revocation!
	g := vestigium.New()
	res, err := g.IngestCapsule(capBytes, vestigium.IngestOptions{
		PinnedKeys:     []vestigium.NexPublic{sealer.Pub},
		RevocationKeys: []vestigium.NexPublic{revoker.Pub},
	}, now)
	if err != nil {
		t.Fatalf("IngestCapsule failed: %v", err)
	}
	if len(res.AppliedRevocations) != 1 || len(res.AppliedRevocations[0].RevokedClaims) != 2 {
		t.Fatalf("expected applied revocation over builder claims, got %+v", res.AppliedRevocations)
	}
	if res.ReproPlan.AffectedCount == 0 {
		t.Fatalf("expected non-empty ReproPlan after capsule revocation")
	}
	if _, ok := g.Get("cap-app-v1/dep/crypto-lib"); !ok {
		t.Fatalf("expected CycloneDX dependency claim cap-app-v1/dep/crypto-lib")
	}

	// Negative security tests on capsule tampering.
	// 1. Wrong seal key.
	if _, err := gFail.IngestCapsule(capBytes, vestigium.IngestOptions{PinnedKeys: []vestigium.NexPublic{builder.Pub}, RevocationKeys: []vestigium.NexPublic{revoker.Pub}}, now); !errors.Is(err, vestigium.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on wrong seal key, got %v", err)
	}
	// 2. Undeclared extra file in ZIP.
	extraFiles := make(map[string][]byte)
	for k, v := range files {
		extraFiles[k] = v
	}
	extraFiles["smuggled.txt"] = []byte("undeclared")
	badManifest := manifest
	slices.SortFunc(entries, func(a, b vestigium.CapsuleEntry) int { return strings.Compare(a.Path, b.Path) })
	lines := make([]string, 0, len(entries))
	for _, e := range entries {
		state := "present"
		if e.Redacted {
			state = "redacted"
		} else if e.Encrypted {
			state = "encrypted:" + e.EncryptedSHA256
		}
		lines = append(lines, fmt.Sprintf("%s:%s:%d:%s", e.Path, e.SHA256, e.Size, state))
	}
	badManifest.TreeSHA256 = vestigium.DigestString("speculum/capsule-tree/v1\x00" + strings.Join(lines, "\n"))
	badManifest.Entries = entries
	mBytes, _ := json.Marshal(badManifest)
	extraFiles["manifest.json"] = mBytes
	extraFiles["seal.faris"] = signTestFaris(t, sealer, "speculum-capsule", mBytes, true, created, expires, nil)
	undeclaredZIP := zipFromFiles(t, extraFiles)
	if _, err := gFail.IngestCapsule(undeclaredZIP, vestigium.IngestOptions{PinnedKeys: []vestigium.NexPublic{sealer.Pub}, RevocationKeys: []vestigium.NexPublic{revoker.Pub}}, now); !errors.Is(err, vestigium.ErrTamperedCapsule) {
		t.Fatalf("expected ErrTamperedCapsule for undeclared ZIP file, got %v", err)
	}
	// 3. Path traversal in ZIP.
	traversalZIP := zipFromFiles(t, map[string][]byte{
		"../evil.txt":   []byte("bad"),
		"manifest.json": mBytes,
		"seal.faris":    extraFiles["seal.faris"],
	})
	if _, err := gFail.IngestCapsule(traversalZIP, vestigium.IngestOptions{PinnedKeys: []vestigium.NexPublic{sealer.Pub}}, now); !errors.Is(err, vestigium.ErrTamperedCapsule) {
		t.Fatalf("expected ErrTamperedCapsule for path traversal, got %v", err)
	}
	// 4. Redacted entry whose raw bytes are still present in ZIP.
	leakFiles := make(map[string][]byte)
	for k, v := range files {
		leakFiles[k] = v
	}
	leakFiles["artifacts/build.log"] = secretLog
	leakFiles["manifest.json"] = mBytes
	leakFiles["seal.faris"] = extraFiles["seal.faris"]
	leakZIP := zipFromFiles(t, leakFiles)
	if _, err := gFail.IngestCapsule(leakZIP, vestigium.IngestOptions{PinnedKeys: []vestigium.NexPublic{sealer.Pub}, RevocationKeys: []vestigium.NexPublic{revoker.Pub}}, now); !errors.Is(err, vestigium.ErrTamperedCapsule) {
		t.Fatalf("expected ErrTamperedCapsule when redacted file is present in ZIP, got %v", err)
	}
}
