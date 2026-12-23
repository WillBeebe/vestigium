// Package signed implements Nexum v3 signed claim-change chains
// (nexum/claim-change/v1) for Vestigium graphs, protecting each claim's
// monotonic signed tip outside the mutable graph file.
package signed

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/attest"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/vestigium"
	"github.com/WillBeebe/vestigium/internal/farisigned"
)

func evalSignedFailure(res farisigned.SignedOutcome, callErr error) error {
	if callErr != nil {
		return &contract.Failure{Code: contract.CodeMalformed, Field: "policy", Detail: callErr.Error()}
	}
	if !res.Ok {
		return &contract.Failure{Code: res.Code, Field: res.Field, Detail: res.Detail}
	}
	return nil
}

const (
	tipRecordSchema = "vestigium/signed-tip/v1"
	maxStateBytes   = 16 << 20
	maxTipFileBytes = 8 << 20
)

// Envelope holds the signed packet, canonical nexum/claim-change/v1 body,
// complete post-state bytes (nil for revoke), and optional day-1 time proof.
type Envelope struct {
	Packet   []byte `json:"packet"`
	Change   []byte `json:"change"`
	State    []byte `json:"state,omitempty"`
	Proof    []byte `json:"proof,omitempty"`
	PacketID string `json:"packet_id"`
	SignerID string `json:"signer_id"`
	Revision uint64 `json:"revision"`
	Op       string `json:"op"`
	Previous string `json:"previous,omitempty"`
}

// LegacyReview explicitly records operator review when promoting a legacy
// unsigned Vestigium claim snapshot into a signed genesis (revision 1).
// Automatic trust on import is forbidden.
type LegacyReview struct {
	ReviewedBy   string `json:"reviewed_by"`
	Reason       string `json:"reason"`
	ReviewedAt   string `json:"reviewed_at_utc"`
	SourceDigest string `json:"source_digest,omitempty"`
}

// TipRecord is the durably persisted signed tip for one (graph, claim) pair,
// stored strictly outside the mutable Vestigium graph file.
type TipRecord struct {
	Schema       string        `json:"schema"`
	Graph        string        `json:"graph"`
	Claim        string        `json:"claim"`
	Revision     uint64        `json:"revision"`
	Op           string        `json:"op"`
	PacketID     string        `json:"packet_id"`
	SignerID     string        `json:"signer_id"`
	StateSHA256  string        `json:"state_sha256,omitempty"`
	Revoked      bool          `json:"revoked,omitempty"`
	RevokeReason string        `json:"revoke_reason,omitempty"`
	Legacy       *LegacyReview `json:"legacy_genesis,omitempty"`
	History      []Envelope    `json:"history"`
}

// SignOptions configures signing of one nexum/claim-change/v1 transition.
type SignOptions struct {
	Signer   contract.Signer
	Identity nex.Identity
	View     trust.Snapshot

	Domain    string // Defaults to View.Domain().
	Principal string // Required locally authorized claim_author principal.
	Audience  string // Required.

	Expires  time.Time
	Lifetime time.Duration
	Now      time.Time

	// Optional day-1 independent time bracketing.
	TimePolicy      *attest.TimePolicy
	TimeAuthorities []attest.TimeAuthority

	// Optional reason recorded locally on tombstones (never replaces signed proof).
	RevokeReason string
}

// VerifyOptions configures live verification of an incoming claim-change envelope.
type VerifyOptions struct {
	View      trust.Snapshot
	Domain    string // Defaults to View.Domain().
	Principal string
	Audience  string
	MaxAge    time.Duration
	Now       time.Time
}

// FileTipStore stores signed claim tips outside the mutable Vestigium graph
// directory using per-(graph, claim) advisory locks and atomic fsynced writes.
type FileTipStore struct {
	dir string
	mu  sync.Mutex
}

// NewFileTipStore opens or creates a directory dedicated to signed claim tips.
func NewFileTipStore(dir string) (*FileTipStore, error) {
	if res, err := farisigned.TryEvaluateTipDir(dir); err != nil || !res.Ok {
		return nil, evalSignedFailure(res, err)
	}
	clean := filepath.Clean(dir)
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return nil, err
	}
	return &FileTipStore{dir: clean}, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// CanonicalClaimState returns the exact canonical JSON bytes for a complete
// Vestigium Claim post-state (never a partial ClaimRevision patch).
func CanonicalClaimState(c vestigium.Claim) ([]byte, error) {
	if res, err := farisigned.TryValidateCanonicalClaimMeta(c.ID, c.Revision); err != nil || !res.Ok {
		return nil, evalSignedFailure(res, err)
	}
	// Normalize timestamps to UTC for deterministic cross-host canonical bytes.
	c.Expiry = c.Expiry.UTC()
	c.CreatedAt = c.CreatedAt.UTC()
	c.UpdatedAt = c.UpdatedAt.UTC()
	if c.Dependencies == nil {
		c.Dependencies = []string{}
	} else {
		deps := append([]string(nil), c.Dependencies...)
		sort.Strings(deps)
		c.Dependencies = deps
	}
	return json.Marshal(c)
}

func (s *FileTipStore) tipKey(graph, claim string) string {
	return sha256Hex([]byte(graph + "\x00" + claim))
}

func (s *FileTipStore) tipPath(graph, claim string) string {
	return filepath.Join(s.dir, "tip-"+s.tipKey(graph, claim)+".json")
}

func (s *FileTipStore) lockPath(graph, claim string) string {
	return filepath.Join(s.dir, "tip-"+s.tipKey(graph, claim)+".lock")
}

func (s *FileTipStore) withLock(graph, claim string, fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lf, err := os.OpenFile(s.lockPath(graph, claim), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := lockFile(lf); err != nil {
		return err
	}
	defer unlockFile(lf)
	return fn()
}

func (s *FileTipStore) readTipLocked(graph, claim string) (TipRecord, bool, error) {
	b, err := os.ReadFile(s.tipPath(graph, claim))
	if errors.Is(err, os.ErrNotExist) {
		return TipRecord{}, false, nil
	}
	if err != nil {
		return TipRecord{}, false, err
	}
	var rec TipRecord
	if len(b) <= maxTipFileBytes {
		if err := json.Unmarshal(b, &rec); err != nil {
			return TipRecord{}, false, &contract.Failure{Code: contract.CodeMalformed, Field: "tip", Detail: "corrupt tip file"}
		}
	}
	if res, err := farisigned.TryValidateTipRecord(rec.Schema, rec.Graph, rec.Claim, graph, claim, rec.Revision, rec.PacketID, int64(len(b)), maxTipFileBytes); err != nil || !res.Ok {
		return TipRecord{}, false, evalSignedFailure(res, err)
	}
	return rec, true, nil
}

func (s *FileTipStore) writeTipLocked(graph, claim string, rec TipRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if len(b) > maxTipFileBytes {
		return &contract.Failure{Code: contract.CodeLimit, Field: "tip", Detail: "tip record exceeds limit"}
	}
	tmp, err := os.CreateTemp(s.dir, ".tip-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.tipPath(graph, claim)); err != nil {
		return err
	}
	ok = true
	return syncDir(s.dir)
}

// Tip returns the persisted signed tip for (graph, claim), if any.
func (s *FileTipStore) Tip(graph, claim string) (TipRecord, bool, error) {
	var rec TipRecord
	var ok bool
	err := s.withLock(graph, claim, func() error {
		var rerr error
		rec, ok, rerr = s.readTipLocked(graph, claim)
		return rerr
	})
	return rec, ok, err
}

// RevokedClaims returns all cryptographically tombstoned claim IDs in graphID,
// mapped to their revocation reason or packet ID.
func (s *FileTipStore) RevokedClaims(graphID string) (map[string]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "tip-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.dir, name))
		if err != nil {
			return nil, err
		}
		var rec TipRecord
		if err := json.Unmarshal(b, &rec); err != nil {
			return nil, &contract.Failure{Code: contract.CodeMalformed, Field: "tip", Detail: "corrupt tip file"}
		}
		rt, err := farisigned.TryEvaluateRevokedTip(rec.Schema, rec.Graph, graphID, rec.Revoked, rec.RevokeReason, rec.PacketID)
		if err != nil {
			return nil, &contract.Failure{Code: contract.CodeMalformed, Field: "tip", Detail: err.Error()}
		}
		if !rt.F0 {
			continue
		}
		out[rec.Claim] = rt.F1
	}
	return out, nil
}

// Create signs revision 1 (op:"create") of claim over its complete canonical
// post-state and commits the new tip atomically.
func (s *FileTipStore) Create(ctx context.Context, graph string, claim vestigium.Claim, opts SignOptions) (Envelope, error) {
	if res, err := farisigned.TryEvaluateCreate(claim.Revision, false); err != nil || !res.Ok {
		return Envelope{}, evalSignedFailure(res, err)
	}
	stateBytes, err := CanonicalClaimState(claim)
	if err != nil {
		return Envelope{}, err
	}
	return s.signAndCommit(ctx, graph, claim.ID, 1, "create", "", stateBytes, nil, opts)
}

// ImportLegacyGenesis promotes a legacy unsigned Vestigium claim snapshot into
// a signed genesis only after explicit human/operator review metadata is provided.
// Automatic trust on import is refused.
func (s *FileTipStore) ImportLegacyGenesis(ctx context.Context, graph string, claim vestigium.Claim, review LegacyReview, opts SignOptions) (Envelope, error) {
	_, tsErr := time.Parse(time.RFC3339Nano, review.ReviewedAt)
	if res, err := farisigned.TryEvaluateImportLegacy(review.ReviewedBy, review.Reason, tsErr == nil, claim.Revision); err != nil || !res.Ok {
		return Envelope{}, evalSignedFailure(res, err)
	}
	genesisClaim := claim
	genesisClaim.Revision = 1
	stateBytes, err := CanonicalClaimState(genesisClaim)
	if err != nil {
		return Envelope{}, err
	}
	revCopy := review
	if revCopy.SourceDigest == "" {
		revCopy.SourceDigest = sha256Hex(stateBytes)
	}
	return s.signAndCommit(ctx, graph, claim.ID, 1, "create", "", stateBytes, &revCopy, opts)
}

// Replace signs revision tip.Revision+1 (op:"replace") binding the complete
// post-state and chaining previous to the durably retained tip packet ID.
func (s *FileTipStore) Replace(ctx context.Context, graph string, claim vestigium.Claim, opts SignOptions) (Envelope, error) {
	stateBytes, err := CanonicalClaimState(claim)
	if err != nil {
		return Envelope{}, err
	}
	var out Envelope
	err = s.withLock(graph, claim.ID, func() error {
		cur, exists, err := s.readTipLocked(graph, claim.ID)
		if err != nil {
			return err
		}
		rres, rerr := farisigned.TryEvaluateReplace(exists, cur.Revoked, cur.Revision, claim.Revision)
		if err := evalSignedFailure(rres, rerr); err != nil {
			return err
		}
		wantRev := rres.WantRevision
		env, err := signEnvelope(ctx, graph, claim.ID, wantRev, "replace", cur.PacketID, stateBytes, opts)
		if err != nil {
			return err
		}
		cur.Revision = wantRev
		cur.Op = "replace"
		cur.PacketID = env.PacketID
		cur.SignerID = env.SignerID
		cur.StateSHA256 = sha256Hex(stateBytes)
		cur.History = append(cur.History, env)
		if err := s.writeTipLocked(graph, claim.ID, cur); err != nil {
			return err
		}
		out = env
		return nil
	})
	return out, err
}

// Revoke signs a terminal tombstone (op:"revoke", State omitted) chaining to
// the current tip and permanently blocking further replacements.
func (s *FileTipStore) Revoke(ctx context.Context, graph, claimID string, opts SignOptions) (Envelope, error) {
	var out Envelope
	err := s.withLock(graph, claimID, func() error {
		cur, exists, err := s.readTipLocked(graph, claimID)
		if err != nil {
			return err
		}
		rres, rerr := farisigned.TryEvaluateRevoke(exists, cur.Revoked, cur.Revision)
		if err := evalSignedFailure(rres, rerr); err != nil {
			return err
		}
		wantRev := rres.WantRevision
		env, err := signEnvelope(ctx, graph, claimID, wantRev, "revoke", cur.PacketID, nil, opts)
		if err != nil {
			return err
		}
		cur.Revision = wantRev
		cur.Op = "revoke"
		cur.PacketID = env.PacketID
		cur.SignerID = env.SignerID
		cur.StateSHA256 = ""
		cur.Revoked = true
		cur.RevokeReason = opts.RevokeReason
		cur.History = append(cur.History, env)
		if err := s.writeTipLocked(graph, claimID, cur); err != nil {
			return err
		}
		out = env
		return nil
	})
	return out, err
}

func (s *FileTipStore) signAndCommit(ctx context.Context, graph, claimID string, rev uint64, op, prev string, stateBytes []byte, legacy *LegacyReview, opts SignOptions) (Envelope, error) {
	var out Envelope
	err := s.withLock(graph, claimID, func() error {
		if _, exists, err := s.readTipLocked(graph, claimID); err != nil {
			return err
		} else if cres, cerr := farisigned.TryEvaluateCreate(rev, exists); cerr != nil || !cres.Ok {
			return evalSignedFailure(cres, cerr)
		}
		env, err := signEnvelope(ctx, graph, claimID, rev, op, prev, stateBytes, opts)
		if err != nil {
			return err
		}
		rec := TipRecord{
			Schema:      tipRecordSchema,
			Graph:       graph,
			Claim:       claimID,
			Revision:    rev,
			Op:          op,
			PacketID:    env.PacketID,
			SignerID:    env.SignerID,
			StateSHA256: sha256Hex(stateBytes),
			Legacy:      legacy,
			History:     []Envelope{env},
		}
		if err := s.writeTipLocked(graph, claimID, rec); err != nil {
			return err
		}
		out = env
		return nil
	})
	return out, err
}

func signEnvelope(ctx context.Context, graph, claimID string, rev uint64, op, previous string, stateBytes []byte, opts SignOptions) (Envelope, error) {
	var zero Envelope
	var viewDomain string
	if opts.View != nil {
		viewDomain = opts.View.Domain()
	}
	sres, serr := farisigned.TryEvaluateSignOptions(
		opts.View != nil,
		opts.Now.IsZero(),
		opts.Principal,
		opts.Audience,
		opts.Domain,
		viewDomain,
		opts.Expires.IsZero(),
		int64(opts.Lifetime),
		opts.TimePolicy != nil,
		int64(len(opts.TimeAuthorities)),
		op,
		int64(len(stateBytes)),
		maxStateBytes,
	)
	if err := evalSignedFailure(sres, serr); err != nil {
		return zero, err
	}
	domain := sres.Domain
	expires := opts.Expires
	if expires.IsZero() {
		expires = opts.Now.UTC().Add(opts.Lifetime)
	}
	signer := opts.Signer
	if signer == nil {
		local, err := contract.NewLocalSigner(opts.Identity)
		if err != nil {
			return zero, err
		}
		signer = local
	}

	var stateRef *contract.Ref
	if op != "revoke" {
		r := contract.Ref{
			SHA256:    sha256Hex(stateBytes),
			Size:      strconv.Itoa(len(stateBytes)),
			MediaType: "application/json",
		}
		stateRef = &r
	}
	cc := attest.ClaimChange{
		Schema:   attest.ClaimSchema,
		Graph:    graph,
		Claim:    claimID,
		Revision: strconv.FormatUint(rev, 10),
		Op:       op,
		State:    stateRef,
	}
	changeBytes, err := json.Marshal(cc)
	if err != nil {
		return zero, err
	}
	body := attest.Attestation{
		Schema:    attest.Schema,
		Domain:    domain,
		Head:      opts.View.Head(),
		Principal: opts.Principal,
		Role:      "claim_author",
		Scope:     graph,
		Audience:  opts.Audience,
		Kind:      attest.ClaimSchema,
		Subject:   claimID,
		Payload: contract.Ref{
			SHA256:    sha256Hex(changeBytes),
			Size:      strconv.Itoa(len(changeBytes)),
			MediaType: "application/json",
		},
		Previous: previous,
		Expires:  expires.UTC().Format(time.RFC3339Nano),
	}

	codec := attest.NewCodec()
	var pkt attest.SignedReport
	var proofBytes []byte
	if opts.TimePolicy != nil && len(opts.TimeAuthorities) > 0 {
		var tp attest.TimeProof
		pkt, tp, err = attest.SignBracketed(ctx, codec, signer, opts.View, body, *opts.TimePolicy, opts.TimeAuthorities, opts.Now.UTC())
		if err != nil {
			return zero, err
		}
		proofBytes, err = json.Marshal(tp)
		if err != nil {
			return zero, err
		}
	} else {
		pkt, err = codec.Sign(ctx, signer, opts.View, body, opts.Now.UTC())
		if err != nil {
			return zero, err
		}
	}
	pktBytes, err := json.Marshal(pkt)
	if err != nil {
		return zero, err
	}
	pid, err := pkt.TryPacketHash()
	if err != nil {
		return zero, err
	}
	return Envelope{
		Packet:   pktBytes,
		Change:   changeBytes,
		State:    bytes.Clone(stateBytes),
		Proof:    proofBytes,
		PacketID: pid,
		SignerID: pkt.AuthorID,
		Revision: rev,
		Op:       op,
		Previous: previous,
	}, nil
}

// VerifyAndCommit verifies an externally received signed claim-change envelope
// against the durable tip store and commits it atomically.
//
// Identical packet retries are idempotent; a different packet targeting an
// already-committed revision fails with contract.CodeConflict; mutations after
// a tombstone fail with contract.CodeRevoked.
func (s *FileTipStore) VerifyAndCommit(ctx context.Context, graph, claimID string, packetBytes, changeBytes, stateBytes []byte, opts VerifyOptions) (TipRecord, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return TipRecord{}, err
		}
	}
	var viewDomain string
	if opts.View != nil {
		viewDomain = opts.View.Domain()
	}
	preTop, preTopErr := farisigned.TryEvaluateVerifyPrecheck(
		opts.View != nil, opts.Now.IsZero(), int64(opts.MaxAge),
		opts.Domain, viewDomain, false, false, 0, "", false, "",
	)
	if err := evalSignedFailure(preTop, preTopErr); err != nil {
		return TipRecord{}, err
	}
	domain := preTop.Domain

	var result TipRecord
	err := s.withLock(graph, claimID, func() error {
		cur, exists, err := s.readTipLocked(graph, claimID)
		if err != nil {
			return err
		}

		// Idempotent retry check before advancing: compute candidate packet ID cleanly.
		var pktProbe nex.SignedPacket
		if err := json.Unmarshal(packetBytes, &pktProbe); err != nil {
			return &contract.Failure{Code: contract.CodeMalformed, Field: "packet", Detail: "invalid packet JSON"}
		}
		candPID, err := pktProbe.TryPacketHash()
		if err != nil {
			return &contract.Failure{Code: contract.CodeBadPacket, Field: "packet_id", Detail: "invalid packet hash"}
		}

		historyHit := false
		var hitPrev string
		if exists {
			for _, h := range cur.History {
				if h.PacketID == candPID && bytes.Equal(h.Packet, packetBytes) && bytes.Equal(h.Change, changeBytes) && bytes.Equal(h.State, stateBytes) {
					historyHit = true
					hitPrev = h.Previous
					break
				}
			}
		}

		var ccProbe attest.ClaimChange
		if !historyHit && (!exists || !cur.Revoked) {
			if err := json.Unmarshal(changeBytes, &ccProbe); err != nil {
				return &contract.Failure{Code: contract.CodeMalformed, Field: "claim_change", Detail: "invalid claim-change JSON"}
			}
		}
		pre, preErr := farisigned.TryEvaluateVerifyPrecheck(
			true, false, int64(opts.MaxAge),
			opts.Domain, viewDomain, exists, cur.Revoked, cur.Revision, cur.PacketID, historyHit, ccProbe.Revision,
		)
		if err := evalSignedFailure(pre, preErr); err != nil {
			return err
		}
		if pre.IdempotentHit {
			// Still re-verify signature/context under current view so expired/revoked
			// retries do not silently pass under invalid trust.
			want := attest.Expect{
				Domain: domain, Principal: opts.Principal, Role: "claim_author",
				Scope: graph, Audience: opts.Audience, Kind: attest.ClaimSchema, Subject: claimID,
				Previous: hitPrev, MaxBytes: 65536, MaxAge: opts.MaxAge,
			}
			if _, err := attest.NewCodec().Verify(packetBytes, bytes.NewReader(changeBytes), nil, opts.View, want, opts.Now); err != nil {
				return err
			}
			result = cur
			return nil
		}

		wantRev := pre.WantRevision
		wantPrev := pre.WantPrevious

		want := attest.Expect{
			Domain:    domain,
			Principal: opts.Principal,
			Role:      "claim_author",
			Scope:     graph,
			Audience:  opts.Audience,
			Kind:      attest.ClaimSchema,
			Subject:   claimID,
			Previous:  wantPrev,
			MaxBytes:  65536,
			MaxAge:    opts.MaxAge,
		}
		verified, err := attest.NewCodec().Verify(packetBytes, bytes.NewReader(changeBytes), nil, opts.View, want, opts.Now)
		if err != nil {
			return err
		}

		var stateReader io.Reader
		if len(stateBytes) > 0 {
			stateReader = bytes.NewReader(stateBytes)
		}
		cc, err := attest.VerifyClaimChange(changeBytes, stateReader, graph, claimID, wantRev, maxStateBytes)
		if err != nil {
			return err
		}

		var stateHash string
		if cc.Op != "revoke" {
			var decoded vestigium.Claim
			decErr := json.Unmarshal(stateBytes, &decoded)
			postRes, postErr := farisigned.TryEvaluateVerifyPostcheck(cc.Op, decErr == nil, decoded.ID, decoded.Revision, claimID, wantRev)
			if err := evalSignedFailure(postRes, postErr); err != nil {
				return err
			}
			stateHash = sha256Hex(stateBytes)
		}

		env := Envelope{
			Packet:   bytes.Clone(packetBytes),
			Change:   bytes.Clone(changeBytes),
			State:    bytes.Clone(stateBytes),
			PacketID: verified.PacketID,
			SignerID: verified.SignerID,
			Revision: wantRev,
			Op:       cc.Op,
			Previous: wantPrev,
		}
		if !exists {
			cur = TipRecord{
				Schema: tipRecordSchema,
				Graph:  graph,
				Claim:  claimID,
			}
		}
		cur.Revision = wantRev
		cur.Op = cc.Op
		cur.PacketID = verified.PacketID
		cur.SignerID = verified.SignerID
		cur.StateSHA256 = stateHash
		cur.Revoked = cc.Op == "revoke"
		cur.History = append(cur.History, env)
		if err := s.writeTipLocked(graph, claimID, cur); err != nil {
			return err
		}
		result = cur
		return nil
	})
	return result, err
}

// VerifyGraphClaim cross-checks a claim in a mutable Vestigium graph against
// its protected external TipRecord, detecting out-of-band graph tampering,
// unsigned claims, revision rollbacks, and tombstoned claims.
func (s *FileTipStore) VerifyGraphClaim(graphID string, c vestigium.Claim) (TipRecord, error) {
	tip, exists, err := s.Tip(graphID, c.ID)
	if err != nil {
		return TipRecord{}, err
	}
	var actualSHA string
	if exists && !tip.Revoked && c.Revision == tip.Revision {
		stateBytes, err := CanonicalClaimState(c)
		if err != nil {
			return tip, err
		}
		actualSHA = sha256Hex(stateBytes)
	}
	gres, gerr := farisigned.TryEvaluateVerifyGraphClaim(exists, tip.Revoked, tip.Revision, tip.StateSHA256, c.Revision, actualSHA)
	if err := evalSignedFailure(gres, gerr); err != nil {
		if !exists {
			return TipRecord{}, err
		}
		return tip, err
	}
	return tip, nil
}

// VerifyHistorical authenticates a time-bracketed historical claim-change
// envelope (after routine author rotation or expiry) without conferring live
// write authority.
func VerifyHistorical(env Envelope, logBytes []byte, anchor trust.Anchor, pins attest.TimePins, graph, claimID, principal, audience string, maxAge time.Duration, now time.Time) (attest.Historical, attest.ClaimChange, error) {
	want := attest.Expect{
		Domain:    anchor.Domain,
		Principal: principal,
		Role:      "claim_author",
		Scope:     graph,
		Audience:  audience,
		Kind:      attest.ClaimSchema,
		Subject:   claimID,
		Previous:  env.Previous,
		MaxBytes:  65536,
		MaxAge:    maxAge,
	}
	hist, err := attest.VerifyHistorical(
		attest.Archive{
			Packet:  env.Packet,
			Payload: env.Change,
			Proof:   env.Proof,
			Log:     logBytes,
		},
		anchor,
		pins,
		want,
		now,
	)
	if err != nil {
		return attest.Historical{}, attest.ClaimChange{}, err
	}
	var stateReader io.Reader
	if len(env.State) > 0 {
		stateReader = bytes.NewReader(env.State)
	}
	cc, err := attest.VerifyClaimChange(env.Change, stateReader, graph, claimID, env.Revision, maxStateBytes)
	if err != nil {
		return attest.Historical{}, attest.ClaimChange{}, err
	}
	return hist, cc, nil
}
