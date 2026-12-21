package main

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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/vestigium"
)

func cliTestKeypair(t *testing.T, seed byte) (ed25519.PrivateKey, vestigium.NexPublic) {
	t.Helper()
	var edSeed, xSeed [32]byte
	for i := range edSeed {
		edSeed[i] = seed + byte(i)
		xSeed[i] = seed + 0x40 + byte(i)
	}
	edPriv := ed25519.NewKeyFromSeed(edSeed[:])
	edPub := edPriv.Public().(ed25519.PublicKey)
	xPriv, err := ecdh.X25519().NewPrivateKey(xSeed[:])
	if err != nil {
		t.Fatalf("x25519: %v", err)
	}
	pub := vestigium.NexPublic{
		Signing:    append([]byte(nil), edPub...),
		Encryption: append([]byte(nil), xPriv.PublicKey().Bytes()...),
	}
	return edPriv, pub
}

func writePinnedPubKeyFile(t *testing.T, path string, pub vestigium.NexPublic) {
	t.Helper()
	data, err := json.MarshalIndent(map[string]any{
		"schema":         "speculum/public-key/v1",
		"public_id":      pub.ID(),
		"ed25519_sha256": vestigium.DigestBytes(pub.Signing),
		"created_at_utc": "2026-12-20T00:00:00Z",
		"public":         pub,
	}, "", "  ")
	if err != nil {
		t.Fatalf("marshal pubkey file: %v", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write pubkey file: %v", err)
	}
}

func buildCLICapsule(t *testing.T, sealerPriv ed25519.PrivateKey, sealerPub vestigium.NexPublic, artBytes []byte, srcSHA, recSHA string, created, expires time.Time) []byte {
	t.Helper()
	artSHA := vestigium.DigestBytes(artBytes)
	compBytes, _ := json.Marshal(map[string]any{
		"schema":                 "speculum/quorum-report/v1",
		"verdict":                "reproduced",
		"method":                 "byte",
		"source_revision":        srcSHA,
		"recipe_digest":          recSHA,
		"agreed_artifact_sha256": artSHA,
		"builders": []map[string]any{{
			"builder_id": "cli-builder",
			"role":       "owner",
			"verified":   true,
			"attestation": map[string]any{
				"artifact_name":         "cli-app.bin",
				"artifact_sha256":       artSHA,
				"signer_id":             sealerPub.ID(),
				"signer_ed25519_sha256": vestigium.DigestBytes(sealerPub.Signing),
			},
		}},
	})
	entries := []vestigium.CapsuleEntry{
		{Path: "artifacts/cli-app.bin", SHA256: artSHA, Size: int64(len(artBytes)), MediaType: "application/octet-stream", Classification: "public"},
		{Path: "verdict/comparison.json", SHA256: vestigium.DigestBytes(compBytes), Size: int64(len(compBytes)), MediaType: "application/json", Classification: "public"},
	}
	treeStr := "speculum/capsule-tree/v1\x00" +
		"artifacts/cli-app.bin:" + artSHA + ":" + string(rune('0'+len(artBytes)))
	_ = treeStr
	lines := []string{
		"artifacts/cli-app.bin:" + artSHA + ":" + json.Number(string(rune(0))).String(),
	}
	_ = lines
	treeLines := make([]string, 0, len(entries))
	for _, e := range entries {
		treeLines = append(treeLines, e.Path+":"+e.SHA256+":"+int64Str(e.Size)+":present")
	}
	manifest := vestigium.CapsuleManifest{
		Schema:         "speculum/capsule/v1",
		CapsuleID:      "cli-cap-1",
		CreatedAtUTC:   created.UTC().Format(time.RFC3339Nano),
		ExpiresAtUTC:   expires.UTC().Format(time.RFC3339Nano),
		DisclosureMode: "full",
		SourceRevision: srcSHA,
		RecipeDigest:   recSHA,
		Method:         "byte",
		Verdict:        "reproduced",
		ReportSchema:   "speculum/quorum-report/v1",
		TreeSHA256:     vestigium.DigestString("speculum/capsule-tree/v1\x00" + strings.Join(treeLines, "\n")),
		Entries:        entries,
	}
	manifestBytes, _ := json.Marshal(manifest)

	hdr := vestigium.FarisSignedHeader{
		Schema:              "fari/file/signed/v1",
		SignerID:            sealerPub.ID(),
		SignerEd25519SHA256: vestigium.DigestBytes(sealerPub.Signing),
		SignerPublic:        sealerPub,
		ContentKind:         "speculum-capsule",
		ContentSHA256:       vestigium.DigestBytes(manifestBytes),
		ContentSize:         int64(len(manifestBytes)),
		CreatedAtUTC:        created.UTC().Format(time.RFC3339Nano),
		ExpiresAtUTC:        expires.UTC().Format(time.RFC3339Nano),
	}
	hdrBytes, _ := json.Marshal(hdr)
	hashRaw, _ := hex.DecodeString(hdr.ContentSHA256)
	sigInput := append([]byte(nil), "fari/file/signed/v1\x00"...)
	sigInput = binary.BigEndian.AppendUint16(sigInput, 1)
	sigInput = binary.BigEndian.AppendUint32(sigInput, uint32(len(hdrBytes)))
	sigInput = append(sigInput, hdrBytes...)
	sigInput = binary.BigEndian.AppendUint64(sigInput, uint64(len(manifestBytes)))
	sigInput = append(sigInput, hashRaw...)
	sig := ed25519.Sign(sealerPriv, sigInput)

	var faris bytes.Buffer
	faris.WriteString("FARIS1\x00\x01")
	_ = binary.Write(&faris, binary.BigEndian, uint16(1))
	_ = binary.Write(&faris, binary.BigEndian, uint16(0))
	_ = binary.Write(&faris, binary.BigEndian, uint32(len(hdrBytes)))
	faris.Write(hdrBytes)
	_ = binary.Write(&faris, binary.BigEndian, uint64(0))
	faris.Write(sig)
	foot := sha256.Sum256(faris.Bytes())
	faris.Write(foot[:])

	all := map[string][]byte{
		"artifacts/cli-app.bin":   artBytes,
		"manifest.json":           manifestBytes,
		"seal.faris":              faris.Bytes(),
		"verdict/comparison.json": compBytes,
	}
	names := make([]string, 0, len(all))
	for k := range all {
		names = append(names, k)
	}
	slices.Sort(names)
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	for _, name := range names {
		h := &zip.FileHeader{Name: name, Method: zip.Store, Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)}
		h.SetMode(0o644)
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatalf("create zip %s: %v", name, err)
		}
		_, _ = w.Write(all[name])
	}
	_ = zw.Close()
	return zbuf.Bytes()
}

func int64Str(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestCLISpeculumIngestRevokeAndReproPlan(t *testing.T) {
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "graph.json")
	pubPath := filepath.Join(dir, "sealer.pub.json")
	otherPubPath := filepath.Join(dir, "other.pub.json")
	capPath := filepath.Join(dir, "app.speculum")
	receiptPath := filepath.Join(dir, "receipt.json")

	created := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	expires := created.Add(24 * time.Hour)
	sealerPriv, sealerPub := cliTestKeypair(t, 2)
	_, otherPub := cliTestKeypair(t, 33)
	writePinnedPubKeyFile(t, pubPath, sealerPub)
	writePinnedPubKeyFile(t, otherPubPath, otherPub)

	srcSHA := vestigium.DigestString("src-1")
	recSHA := vestigium.DigestString("rec-1")
	capBytes := buildCLICapsule(t, sealerPriv, sealerPub, []byte("hello-cli"), srcSHA, recSHA, created, expires)
	if err := os.WriteFile(capPath, capBytes, 0o644); err != nil {
		t.Fatalf("write capsule: %v", err)
	}

	// 1. Ingest capsule via ingest-speculum with wrong key -> exit 1, no graph created.
	var out, errBuf bytes.Buffer
	if code := run([]string{"ingest-speculum", "-file", graphPath, "-input", capPath, "-key", otherPubPath, "-at", "2026-12-20T01:00:00Z"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 with wrong pinned key, got %d (stderr=%q)", code, errBuf.String())
	}
	if _, err := os.Lstat(graphPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed ingest should not create graph file")
	}

	// 2. Ingest capsule with pinned key -> exit 0.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"ingest-speculum", "-file", graphPath, "-input", capPath, "-key", pubPath, "-at", "2026-12-20T01:00:00Z"}, &out, &errBuf); code != 0 {
		t.Fatalf("ingest-speculum failed (%d): %s", code, errBuf.String())
	}
	var ingRes vestigium.IngestResult
	if err := json.Unmarshal(out.Bytes(), &ingRes); err != nil {
		t.Fatalf("decode ingest result: %v", err)
	}
	if ingRes.TargetClaimID != "cli-cap-1/artifact" || ingRes.ReproPlan.AffectedCount != 0 {
		t.Fatalf("unexpected ingest result: %+v", ingRes)
	}

	// 3. Ingest separate JSON receipt with -deps linking to cli-cap-1/artifact.
	receiptJSON, _ := json.Marshal(vestigium.SpeculumReceiptInput{
		Schema:         "speculum/receipt/v1",
		ClaimPrefix:    "downstream",
		ArtifactName:   "bundle",
		ArtifactSHA256: vestigium.DigestString("bundle-1"),
		SourceRevision: "rev-bundle",
		RecipeDigest:   vestigium.DigestString("rec-bundle"),
		Verdict:        "reproduced",
	})
	if err := os.WriteFile(receiptPath, receiptJSON, 0o644); err != nil {
		t.Fatalf("write receipt: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"ingest-receipt", "-file", graphPath, "-receipt", receiptPath, "-deps", "cli-cap-1/artifact", "-at", "2026-12-20T01:05:00Z"}, &out, &errBuf); code != 0 {
		t.Fatalf("ingest-receipt failed (%d): %s", code, errBuf.String())
	}

	// 4. Add unrelated claim.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"add", "-file", graphPath, "-id", "unrelated", "-sha256", vestigium.DigestString("u"), "-author", "ops", "-confidence", "1", "-expiry", "2026-12-22T00:00:00Z", "-at", "2026-12-20T01:05:00Z"}, &out, &errBuf); code != 0 {
		t.Fatalf("add unrelated failed (%d): %s", code, errBuf.String())
	}

	// 5. Revoke sealer identity -> cascades to cli-cap-1/artifact and downstream/artifact!
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"revoke", "-file", graphPath, "-identity", sealerPub.ID(), "-reason", "key rotated", "-ref", "rev-cli-1", "-at", "2026-12-20T02:00:00Z"}, &out, &errBuf); code != 0 {
		t.Fatalf("revoke failed (%d): %s", code, errBuf.String())
	}
	var revRes vestigium.RevokeResult
	if err := json.Unmarshal(out.Bytes(), &revRes); err != nil {
		t.Fatalf("decode revoke result: %v", err)
	}
	if len(revRes.RevokedClaims) == 0 || !slices.Contains(revRes.InvalidatedDependents, "downstream/artifact") {
		t.Fatalf("unexpected revoke result: %+v", revRes)
	}

	// 6. Run repro-plan -> unaffected includes unrelated, queue includes revoked & downstream!
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"repro-plan", "-file", graphPath, "-at", "2026-12-20T02:00:00Z"}, &out, &errBuf); code != 0 {
		t.Fatalf("repro-plan failed (%d): %s", code, errBuf.String())
	}
	var plan vestigium.ReproPlan
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatalf("decode repro-plan: %v", err)
	}
	if !slices.Contains(plan.UnaffectedClaims, "unrelated") || plan.AffectedCount < 2 {
		t.Fatalf("unexpected repro-plan: %+v", plan)
	}

	// 7. Scoped repro-plan targeting only downstream/artifact with -kinds artifact.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"repro-plan", "-file", graphPath, "-targets", "downstream/artifact", "-kinds", "artifact", "-at", "2026-12-20T02:00:00Z"}, &out, &errBuf); code != 0 {
		t.Fatalf("filtered repro-plan failed (%d): %s", code, errBuf.String())
	}
	var scopedPlan vestigium.ReproPlan
	if err := json.Unmarshal(out.Bytes(), &scopedPlan); err != nil {
		t.Fatalf("decode scoped plan: %v", err)
	}
	if len(scopedPlan.Queue) != 2 || scopedPlan.Queue[0].ClaimID != "cli-cap-1/artifact" || scopedPlan.Queue[1].ClaimID != "downstream/artifact" {
		t.Fatalf("unexpected scoped plan queue: %+v", scopedPlan.Queue)
	}
}

func TestCLISpeculumNegativeFlagsAndSymlinkSafety(t *testing.T) {
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "g.json")
	missingGraph := filepath.Join(dir, "missing.json")
	targetFile := filepath.Join(dir, "real.txt")
	_ = os.WriteFile(targetFile, []byte("{}"), 0o600)
	symlinkInput := filepath.Join(dir, "link.json")
	_ = os.Symlink(targetFile, symlinkInput)

	cases := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{"ingest_missing_file", []string{"ingest-speculum", "-input", targetFile}, 2},
		{"ingest_both_sources", []string{"ingest-speculum", "-file", graphPath, "-input", targetFile, "-receipt", targetFile}, 2},
		{"ingest_capsule_with_receipt_flag", []string{"ingest-capsule", "-file", graphPath, "-receipt", targetFile}, 2},
		{"ingest_symlink_input", []string{"ingest-receipt", "-file", graphPath, "-receipt", symlinkInput}, 1},
		{"revoke_missing_target", []string{"revoke", "-file", graphPath}, 2},
		{"revoke_both_targets", []string{"revoke", "-file", graphPath, "-id", "a", "-identity", "b"}, 2},
		{"revoke_rec_without_key", []string{"revoke", "-file", graphPath, "-revocation-file", targetFile}, 2},
		{"revoke_missing_graph", []string{"revoke", "-file", missingGraph, "-id", "a"}, 1},
		{"repro_plan_missing_graph", []string{"repro-plan", "-file", missingGraph}, 1},
		{"repro_plan_bad_at", []string{"repro-plan", "-file", graphPath, "-at", "bad"}, 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			got := run(tc.args, &out, &errBuf)
			if got != tc.wantCode {
				t.Fatalf("run(%v) = %d, want %d (stderr=%q)", tc.args, got, tc.wantCode, errBuf.String())
			}
		})
	}
	if _, err := os.Lstat(missingGraph); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing graph should not be created by failed revoke")
	}
}
