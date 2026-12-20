package signed_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/attest"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/vestigium"
	"github.com/WillBeebe/vestigium/signed"
)

func testID(t *testing.T, label string) nex.Identity {
	t.Helper()
	sig := sha256.Sum256([]byte("VESTIGIUM SIGNED TEST: sign " + label))
	enc := sha256.Sum256([]byte("VESTIGIUM SIGNED TEST: enc " + label))
	enc[0] &= 248
	enc[31] &= 127
	enc[31] |= 64
	priv, err := ecdh.X25519().NewPrivateKey(enc[:])
	if err != nil {
		t.Fatal(err)
	}
	return nex.Identity{Signing: ed25519.NewKeyFromSeed(sig[:]), Encryption: priv.Bytes()}
}

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func assertCode(t *testing.T, err error, want string) {
	t.Helper()
	var fail *contract.Failure
	if !errors.As(err, &fail) || fail.Code != want {
		t.Fatalf("got err=%v want code %s", err, want)
	}
}

type phaseAuth struct {
	service attest.TimeService
	onBegin func()
	onEnd   func()
}

func (p phaseAuth) Begin(ctx context.Context, profile, intent string) (nex.SignedPacket, error) {
	p.onBegin()
	return p.service.Begin(ctx, profile, intent)
}

func (p phaseAuth) Finish(ctx context.Context, challenge nex.SignedPacket, packet []byte) (nex.SignedPacket, error) {
	p.onEnd()
	return p.service.Finish(ctx, challenge, packet)
}

func TestSignedClaimChainLifecycleIdempotencyConflictRevokeAndHistory(t *testing.T) {
	ctx := context.Background()
	const (
		domain   = "lab.example"
		graphID  = "graph:release-2026"
		claimID  = "claim:build-reproduced"
		author   = "claim-author-1"
		audience = "eventum.example"
	)

	keyLog, err := trust.NewFileKeyLog(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rootSigner, _ := contract.NewLocalSigner(testID(t, "root"))
	rootPub, _ := rootSigner.Public()
	author1ID := testID(t, "author1")
	author1Pub, _ := author1ID.Public()
	author2ID := testID(t, "author2")
	author2Pub, _ := author2ID.Public()

	t1 := time.Date(2026, 12, 20, 12, 1, 0, 0, time.UTC)
	tCreate := time.Date(2026, 12, 20, 12, 2, 15, 0, time.UTC)
	tReplace := time.Date(2026, 12, 20, 12, 3, 15, 0, time.UTC)
	tRotate := time.Date(2026, 12, 20, 12, 4, 0, 0, time.UTC)
	tRevoke := time.Date(2026, 12, 20, 12, 5, 0, 0, time.UTC)
	tClockExp := time.Date(2026, 12, 20, 12, 10, 0, 0, time.UTC)
	tAudit := time.Date(2026, 12, 20, 12, 40, 0, 0, time.UTC)
	tLogExp := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)

	e1, err := keyLog.Append(ctx, rootSigner, trust.Event{
		Schema: trust.EventSchema, Domain: domain, Sequence: "1", Previous: shaHex(nil), Op: "delegate",
		Next: &trust.Delegation{
			Principal: author, Role: "claim_author", Scope: graphID, Key: author1Pub,
			NotBefore: t1.Format(time.RFC3339Nano), NotAfter: tLogExp.Format(time.RFC3339Nano),
		},
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	h1Hash, _ := e1.TryPacketHash()
	h1 := trust.Head{Sequence: "1", Hash: h1Hash}
	cp1, err := keyLog.Seal(ctx, rootSigner, trust.Checkpoint{
		Schema: trust.CheckpointSchema, Domain: domain, Head: h1, Expires: tLogExp.Format(time.RFC3339Nano),
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	b1, err := trust.BuildBundle([]nex.SignedPacket{e1}, cp1)
	if err != nil {
		t.Fatal(err)
	}
	anchor1 := trust.Anchor{Root: rootPub, Domain: domain, Floor: h1, MaxAge: time.Hour}
	snap1, err := trust.ReplayPinned(b1, anchor1, tCreate)
	if err != nil {
		t.Fatal(err)
	}

	// Build a real Vestigium graph and add a claim.
	g := vestigium.New()
	c1, err := g.Add(vestigium.ClaimInput{
		ID:             claimID,
		Statement:      "Release binary reproduced by 2 independent builders",
		EvidenceSHA256: shaHex([]byte("evidence-v1")),
		Author:         author,
		Confidence:     0.99,
		Expiry:         tLogExp,
	}, tCreate)
	if err != nil {
		t.Fatal(err)
	}

	// Set up 2-of-3 independent time authorities for day-1 historical bracketing.
	clockNow := tCreate.Add(-5 * time.Second)
	tp := attest.TimePolicy{
		Schema: attest.TimePolicySchema, FariSHA256: attest.PolicySHA256, Quorum: "2", MaxSpanMS: "30000",
	}
	var auths []attest.TimeAuthority
	for i := 1; i <= 3; i++ {
		name := "clock-" + strconv.Itoa(i)
		s, _ := contract.NewLocalSigner(testID(t, name))
		pub, _ := s.Public()
		tp.Authorities = append(tp.Authorities, attest.Authority{
			Operator: name, Key: pub,
			From: t1.Format(time.RFC3339Nano), Until: tClockExp.Format(time.RFC3339Nano), ErrorMS: "250",
		})
		if i <= 2 {
			auths = append(auths, phaseAuth{
				service: attest.TimeService{Signer: s, Clock: func() (time.Time, error) { return clockNow, nil }},
				onBegin: func() { clockNow = tCreate.Add(-5 * time.Second) },
				onEnd:   func() { clockNow = tCreate.Add(5 * time.Second) },
			})
		}
	}
	slices.SortFunc(tp.Authorities, func(a, b attest.Authority) int { return strings.Compare(a.Key.ID(), b.Key.ID()) })

	// Producer tip store creates rev 1 with time bracket.
	producerStore, err := signed.NewFileTipStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env1, err := producerStore.Create(ctx, graphID, c1, signed.SignOptions{
		Identity:        author1ID,
		View:            snap1,
		Principal:       author,
		Audience:        audience,
		Lifetime:        5 * time.Minute,
		Now:             tCreate,
		TimePolicy:      &tp,
		TimeAuthorities: auths,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Consumer tip store verifies & commits rev 1, accepts idempotent retry, rejects conflict.
	consumerStore, err := signed.NewFileTipStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	vOpts := signed.VerifyOptions{View: snap1, Principal: author, Audience: audience, MaxAge: 10 * time.Minute, Now: tCreate.Add(10 * time.Second)}
	tip1, err := consumerStore.VerifyAndCommit(ctx, graphID, claimID, env1.Packet, env1.Change, env1.State, vOpts)
	if err != nil || tip1.Revision != 1 || tip1.PacketID != env1.PacketID {
		t.Fatalf("commit rev 1 failed: %+v err=%v", tip1, err)
	}
	// Identical retry is idempotent.
	tip1Retry, err := consumerStore.VerifyAndCommit(ctx, graphID, claimID, env1.Packet, env1.Change, env1.State, vOpts)
	if err != nil || tip1Retry.PacketID != tip1.PacketID {
		t.Fatalf("idempotent retry failed: %+v err=%v", tip1Retry, err)
	}
	// Conflicting rev 1 packet fails with conflict.
	altStore, _ := signed.NewFileTipStore(t.TempDir())
	c1Alt := c1
	c1Alt.Statement = "Different statement at revision 1"
	env1Alt, err := altStore.Create(ctx, graphID, c1Alt, signed.SignOptions{
		Identity: author1ID, View: snap1, Principal: author, Audience: audience, Lifetime: 5 * time.Minute, Now: tCreate.Add(time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = consumerStore.VerifyAndCommit(ctx, graphID, claimID, env1Alt.Packet, env1Alt.Change, env1Alt.State, vOpts)
	assertCode(t, err, contract.CodeConflict)

	// Out-of-band graph tampering is caught by VerifyGraphClaim.
	if _, err := consumerStore.VerifyGraphClaim(graphID, c1); err != nil {
		t.Fatal("VerifyGraphClaim on intact claim failed:", err)
	}
	tampered := c1
	tampered.Statement = "Tampered in mutable graph file"
	_, err = consumerStore.VerifyGraphClaim(graphID, tampered)
	assertCode(t, err, contract.CodeDigestMismatch)

	// Revise claim in Vestigium -> Replace (rev 2) chained to env1.PacketID.
	newEv := shaHex([]byte("evidence-v2"))
	revRes, err := g.Revise(vestigium.ClaimRevision{ID: claimID, EvidenceSHA256: &newEv}, tReplace)
	if err != nil {
		t.Fatal(err)
	}
	env2, err := producerStore.Replace(ctx, graphID, revRes.Claim, signed.SignOptions{
		Identity: author1ID, View: snap1, Principal: author, Audience: audience, Lifetime: 5 * time.Minute, Now: tReplace,
	})
	if err != nil {
		t.Fatal(err)
	}
	if env2.Previous != env1.PacketID || env2.Revision != 2 {
		t.Fatalf("unexpected rev 2 linkage: %+v", env2)
	}
	tip2, err := consumerStore.VerifyAndCommit(ctx, graphID, claimID, env2.Packet, env2.Change, env2.State, signed.VerifyOptions{
		View: snap1, Principal: author, Audience: audience, MaxAge: 10 * time.Minute, Now: tReplace.Add(10 * time.Second),
	})
	if err != nil || tip2.Revision != 2 {
		t.Fatalf("commit rev 2 failed: %+v err=%v", tip2, err)
	}

	// Rotate author1 -> author2 at head 2, then revoke claim under author2 (rev 3 tombstone).
	e2, err := keyLog.Append(ctx, rootSigner, trust.Event{
		Schema: trust.EventSchema, Domain: domain, Sequence: "2", Previous: h1Hash, Op: "rotate", Target: author1Pub.ID(),
		Next: &trust.Delegation{
			Principal: author, Role: "claim_author", Scope: graphID, Key: author2Pub,
			NotBefore: tRotate.Format(time.RFC3339Nano), NotAfter: tLogExp.Format(time.RFC3339Nano),
		},
	}, tRotate)
	if err != nil {
		t.Fatal(err)
	}
	h2Hash, _ := e2.TryPacketHash()
	h2 := trust.Head{Sequence: "2", Hash: h2Hash}
	cp2, err := keyLog.Seal(ctx, rootSigner, trust.Checkpoint{
		Schema: trust.CheckpointSchema, Domain: domain, Head: h2, Expires: tLogExp.Format(time.RFC3339Nano),
	}, tRotate)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := trust.BuildBundle([]nex.SignedPacket{e1, e2}, cp2)
	if err != nil {
		t.Fatal(err)
	}
	anchor2 := trust.Anchor{Root: rootPub, Domain: domain, Floor: h2, MaxAge: time.Hour}
	snap2, err := trust.ReplayPinned(b2, anchor2, tRevoke)
	if err != nil {
		t.Fatal(err)
	}

	env3, err := producerStore.Revoke(ctx, graphID, claimID, signed.SignOptions{
		Identity: author2ID, View: snap2, Principal: author, Audience: audience, Lifetime: 5 * time.Minute, Now: tRevoke, RevokeReason: "upstream artifact recalled",
	})
	if err != nil {
		t.Fatal(err)
	}
	tip3, err := consumerStore.VerifyAndCommit(ctx, graphID, claimID, env3.Packet, env3.Change, nil, signed.VerifyOptions{
		View: snap2, Principal: author, Audience: audience, MaxAge: 10 * time.Minute, Now: tRevoke.Add(10 * time.Second),
	})
	if err != nil || !tip3.Revoked || tip3.Revision != 3 {
		t.Fatalf("commit revoke rev 3 failed: %+v err=%v", tip3, err)
	}

	// Tombstoned claim appears in RevokedClaims and refuses further replacements.
	revokedMap, err := consumerStore.RevokedClaims(graphID)
	if err != nil || revokedMap[claimID] == "" {
		t.Fatalf("expected claim in RevokedClaims, got %+v err=%v", revokedMap, err)
	}
	_, err = producerStore.Replace(ctx, graphID, revRes.Claim, signed.SignOptions{
		Identity: author2ID, View: snap2, Principal: author, Audience: audience, Lifetime: 5 * time.Minute, Now: tRevoke.Add(time.Minute),
	})
	assertCode(t, err, contract.CodeRevoked)

	// Day-1 historical verification of rev 1 (signed by now-retired author1) succeeds at tAudit!
	hist, cc, err := signed.VerifyHistorical(
		env1, b2, anchor2,
		attest.TimePins{Policy: tp, RootOperator: "admin", SignerOperator: "claim-ops", AsOf: tAudit.Add(-time.Minute), MaxAge: 2 * time.Minute},
		graphID, claimID, author, audience, time.Minute, tAudit,
	)
	if err != nil || hist.Witnesses != 2 || cc.Op != "create" {
		t.Fatalf("historical verification of retired claim author failed: hist=%+v cc=%+v err=%v", hist, cc, err)
	}

	// Legacy unsigned import requires explicit operator review metadata.
	legacyStore, _ := signed.NewFileTipStore(t.TempDir())
	_, err = legacyStore.ImportLegacyGenesis(ctx, graphID, c1, signed.LegacyReview{}, signed.SignOptions{
		Identity: author2ID, View: snap2, Principal: author, Audience: audience, Lifetime: 5 * time.Minute, Now: tRevoke,
	})
	assertCode(t, err, contract.CodeUntrusted)
	if _, err := legacyStore.ImportLegacyGenesis(ctx, graphID, c1, signed.LegacyReview{
		ReviewedBy: "operator:alice", Reason: "verified legacy release graph genesis", ReviewedAt: tRevoke.Format(time.RFC3339Nano),
	}, signed.SignOptions{
		Identity: author2ID, View: snap2, Principal: author, Audience: audience, Lifetime: 5 * time.Minute, Now: tRevoke,
	}); err != nil {
		t.Fatalf("explicit reviewed legacy genesis failed: %v", err)
	}
}
