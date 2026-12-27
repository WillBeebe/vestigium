package vestigium

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/WillBeebe/vestigium/internal/fariclaims"
)

// SchemaVersion is the persisted JSON graph format version.
const SchemaVersion = "vestigium/v1"

// Sentinel errors returned by vestigium operations.
var (
	ErrInvalidInput       = errors.New("vestigium: invalid input")
	ErrInvalidTime        = errors.New("vestigium: explicit non-zero timestamp required")
	ErrDuplicateClaim     = errors.New("vestigium: claim already exists")
	ErrClaimNotFound      = errors.New("vestigium: claim not found")
	ErrMissingReference   = errors.New("vestigium: missing dependency reference")
	ErrCycle              = errors.New("vestigium: dependency cycle detected")
	ErrUnsupportedSchema  = errors.New("vestigium: unsupported graph schema")
	ErrCorruptGraph       = errors.New("vestigium: corrupt graph file")
	ErrInvalidSignature   = errors.New("vestigium: invalid signature")
	ErrExpired            = errors.New("vestigium: artifact or credential expired")
	ErrTamperedCapsule    = errors.New("vestigium: tampered or invalid speculum capsule")
	ErrGraphHeadChanged   = errors.New("vestigium: graph head changed between pages")
	ErrPaginationMismatch = errors.New("vestigium: pagination binding mismatch")
	ErrBoundExceeded      = errors.New("vestigium: payload or walk bound exceeded")
)

// StaleReasonKind categorizes why a claim is stale.
type StaleReasonKind string

const (
	ReasonExpired          StaleReasonKind = "expired"
	ReasonUpstreamRevised  StaleReasonKind = "upstream_revised"
	ReasonUpstreamExpired  StaleReasonKind = "upstream_expired"
	ReasonUpstreamStale    StaleReasonKind = "upstream_stale"
	ReasonRevoked          StaleReasonKind = "revoked"
	ReasonUpstreamRevoked  StaleReasonKind = "upstream_revoked"
	ReasonSpeculumMismatch StaleReasonKind = "speculum_mismatch"
	ReasonSpeculumStale    StaleReasonKind = "speculum_stale"
)

// StaleReason explains a single root or transitive cause of staleness.
type StaleReason struct {
	Kind     StaleReasonKind `json:"kind"`
	SourceID string          `json:"source_id"`
	ViaID    string          `json:"via_id,omitempty"`
	Detail   string          `json:"detail"`
}

// DependencySnapshot records the upstream state observed when a claim was
// created or last revised.
type DependencySnapshot struct {
	Revision       uint64 `json:"revision"`
	EvidenceSHA256 string `json:"evidence_sha256"`
}

// Claim represents a single evidence-backed memory node in the directed graph.
type Claim struct {
	ID                  string                        `json:"id"`
	Statement           string                        `json:"statement,omitempty"`
	EvidenceSHA256      string                        `json:"evidence_sha256"`
	Author              string                        `json:"author"`
	Dependencies        []string                      `json:"dependencies"`
	DependencySnapshots map[string]DependencySnapshot `json:"dependency_snapshots,omitempty"`
	Confidence          float64                       `json:"confidence"`
	Expiry              time.Time                     `json:"expiry"`
	Revision            uint64                        `json:"revision"`
	CreatedAt           time.Time                     `json:"created_at"`
	UpdatedAt           time.Time                     `json:"updated_at"`
	Stale               bool                          `json:"stale"`
	StaleReasons        []StaleReason                 `json:"stale_reasons,omitempty"`
	CapsuleSHA256       string                        `json:"capsule_sha256,omitempty"`
	Verdict             string                        `json:"verdict,omitempty"`
	VerificationMethod  string                        `json:"verification_method,omitempty"`
	Revoked             bool                          `json:"revoked,omitempty"`
	RevocationRef       string                        `json:"revocation_ref,omitempty"`
	RevocationReason    string                        `json:"revocation_reason,omitempty"`
	RevokedAt           time.Time                     `json:"revoked_at,omitzero"`
	ComponentKind       string                        `json:"component_kind,omitempty"`
	SignerID            string                        `json:"signer_id,omitempty"`
	SignerEd25519SHA256 string                        `json:"signer_ed25519_sha256,omitempty"`
	SourceRevision      string                        `json:"source_revision,omitempty"`
	RecipeDigest        string                        `json:"recipe_digest,omitempty"`
}

// ClaimInput supplies the fields required to add a new claim.
type ClaimInput struct {
	ID                  string
	Statement           string
	EvidenceSHA256      string
	Author              string
	Dependencies        []string
	Confidence          float64
	Expiry              time.Time
	CapsuleSHA256       string
	Verdict             string
	VerificationMethod  string
	Revoked             bool
	RevocationRef       string
	RevocationReason    string
	RevokedAt           time.Time
	ComponentKind       string
	SignerID            string
	SignerEd25519SHA256 string
	SourceRevision      string
	RecipeDigest        string
}

// ClaimRevision describes a revision or revalidation of an existing claim.
// Pointer fields allow partial updates; nil fields retain their current values.
type ClaimRevision struct {
	ID                  string
	Statement           *string
	EvidenceSHA256      *string
	Author              *string
	Dependencies        *[]string
	Confidence          *float64
	Expiry              *time.Time
	CapsuleSHA256       *string
	Verdict             *string
	VerificationMethod  *string
	Revoked             *bool
	RevocationRef       *string
	RevocationReason    *string
	RevokedAt           *time.Time
	ComponentKind       *string
	SignerID            *string
	SignerEd25519SHA256 *string
	SourceRevision      *string
	RecipeDigest        *string
}

// ReviseResult reports the revised claim and any dependents marked stale.
type ReviseResult struct {
	Claim                 Claim    `json:"claim"`
	PreviousRevision      uint64   `json:"previous_revision"`
	PreviousEvidence      string   `json:"previous_evidence_sha256"`
	InvalidatedDependents []string `json:"invalidated_dependents"`
}

// RevokeResult reports the claims revoked and dependents transitively marked stale.
type RevokeResult struct {
	TargetKind            string    `json:"target_kind"`
	TargetValue           string    `json:"target_value"`
	RevokedClaims         []string  `json:"revoked_claims"`
	InvalidatedDependents []string  `json:"invalidated_dependents"`
	RevocationRef         string    `json:"revocation_ref,omitempty"`
	Reason                string    `json:"reason"`
	EffectiveAt           time.Time `json:"effective_at"`
}

// RevalidationItem represents one stale claim ordered in the revalidation queue.
type RevalidationItem struct {
	Priority             int           `json:"priority"`
	ClaimID              string        `json:"claim_id"`
	Depth                int           `json:"depth"`
	Revision             uint64        `json:"revision"`
	Author               string        `json:"author"`
	Confidence           float64       `json:"confidence"`
	Expiry               time.Time     `json:"expiry"`
	Expired              bool          `json:"expired"`
	Revoked              bool          `json:"revoked,omitempty"`
	Verdict              string        `json:"verdict,omitempty"`
	VerificationMethod   string        `json:"verification_method,omitempty"`
	ComponentKind        string        `json:"component_kind,omitempty"`
	CapsuleSHA256        string        `json:"capsule_sha256,omitempty"`
	RevocationRef        string        `json:"revocation_ref,omitempty"`
	Reasons              []StaleReason `json:"reasons"`
	BlockingDependencies []string      `json:"blocking_dependencies"`
}

// Edge represents a directed dependency edge From -> To (To depends on From).
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// ProvenanceNode summarizes a claim within a provenance inspection report.
type ProvenanceNode struct {
	ID                     string        `json:"id"`
	Statement              string        `json:"statement,omitempty"`
	Revision               uint64        `json:"revision"`
	EvidenceSHA256         string        `json:"evidence_sha256"`
	Author                 string        `json:"author"`
	Confidence             float64       `json:"confidence"`
	Expiry                 time.Time     `json:"expiry"`
	Depth                  int           `json:"depth"`
	Stale                  bool          `json:"stale"`
	Expired                bool          `json:"expired"`
	Revoked                bool          `json:"revoked,omitempty"`
	Verdict                string        `json:"verdict,omitempty"`
	VerificationMethod     string        `json:"verification_method,omitempty"`
	ComponentKind          string        `json:"component_kind,omitempty"`
	CapsuleSHA256          string        `json:"capsule_sha256,omitempty"`
	RevocationRef          string        `json:"revocation_ref,omitempty"`
	StaleReasons           []StaleReason `json:"stale_reasons,omitempty"`
	Dependencies           []string      `json:"dependencies"`
	SnapshotRevision       uint64        `json:"snapshot_revision,omitempty"`
	SnapshotEvidenceSHA256 string        `json:"snapshot_evidence_sha256,omitempty"`
}

// ProvenanceReport captures the full upstream provenance and downstream reach
// of a claim evaluated at an explicit timestamp.
type ProvenanceReport struct {
	Claim              Claim            `json:"claim"`
	EvaluatedAt        time.Time        `json:"evaluated_at"`
	Depth              int              `json:"depth"`
	Stale              bool             `json:"stale"`
	Expired            bool             `json:"expired"`
	Revoked            bool             `json:"revoked,omitempty"`
	StaleReasons       []StaleReason    `json:"stale_reasons,omitempty"`
	DirectDependencies []string         `json:"direct_dependencies"`
	DirectDependents   []string         `json:"direct_dependents"`
	Ancestors          []ProvenanceNode `json:"ancestors"`
	Dependents         []string         `json:"dependents"`
	Edges              []Edge           `json:"edges"`
}

// ClaimStatus summarizes a claim evaluated at an explicit timestamp.
type ClaimStatus struct {
	Claim        Claim         `json:"claim"`
	Depth        int           `json:"depth"`
	Stale        bool          `json:"stale"`
	Expired      bool          `json:"expired"`
	Revoked      bool          `json:"revoked,omitempty"`
	StaleReasons []StaleReason `json:"stale_reasons,omitempty"`
}

// EvidenceDiffSchema is the versioned schema identifier for EvidenceDiffResult.
const EvidenceDiffSchema = "vestigium/evidence-diff/v1"

// Explicit payload, pagination, and walk bounds for evidence diff exports.
const (
	DefaultDiffPageSize        = 4096
	MaxDiffPageSize            = 4096
	DefaultDiffMaxPayloadBytes = 4 << 20
	MaxDiffPayloadBytesCeiling = 16 << 20
	DefaultDiffMaxWalkDepth    = 4096
	MaxDiffWalkDepthCeiling    = 4096
	DefaultDiffMaxWalkSteps    = 1 << 20
	MaxDiffWalkStepsCeiling    = 4 << 20
)

// EvidenceChangeKind classifies a changed or impacted claim in an EvidenceDiffResult.
type EvidenceChangeKind string

const (
	ChangeUpdatedCurrent  EvidenceChangeKind = "updated_current"
	ChangeExpiredRoot     EvidenceChangeKind = "expired_root"
	ChangeRevokedRoot     EvidenceChangeKind = "revoked_root"
	ChangeMismatchRoot    EvidenceChangeKind = "mismatch_root"
	ChangeStaleRoot       EvidenceChangeKind = "stale_root"
	ChangeStaleDescendant EvidenceChangeKind = "stale_descendant"
)

// EvidenceDiffOptions configures a read-only dependency-ordered evidence diff
// query over verified before and after Graph snapshots.
type EvidenceDiffOptions struct {
	BeforeEvaluatedAt  time.Time
	PageSize           int
	Cursor             string
	ExpectedBeforeHead string
	ExpectedAfterHead  string
	RootClaimIDs       []string
	MaxWalkDepth       int
	MaxWalkSteps       int
	MaxPayloadBytes    int
}

// EvidenceDiffBounds reports the explicit walk and payload bounds enforced on
// an EvidenceDiffResult page.
type EvidenceDiffBounds struct {
	PageSize        int `json:"page_size"`
	MaxWalkDepth    int `json:"max_walk_depth"`
	MaxWalkSteps    int `json:"max_walk_steps"`
	MaxPayloadBytes int `json:"max_payload_bytes"`
	WalkStepsUsed   int `json:"walk_steps_used"`
	PayloadBytes    int `json:"payload_bytes"`
}

// EvidenceDiffPage captures pagination state bound to the graph heads and
// evaluation timestamps.
type EvidenceDiffPage struct {
	Offset     int    `json:"offset"`
	Limit      int    `json:"limit"`
	Returned   int    `json:"returned"`
	HasMore    bool   `json:"has_more"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// CausePin preserves one independent root or upstream cause along with its
// pinned prior/current revision, evidence digest, and dependency path.
type CausePin struct {
	RootClaimID           string          `json:"root_claim_id"`
	ImmediateCauseID      string          `json:"immediate_cause_id,omitempty"`
	ReasonKind            StaleReasonKind `json:"reason_kind,omitempty"`
	ReasonDetail          string          `json:"reason_detail,omitempty"`
	PinnedPriorRevision   uint64          `json:"pinned_prior_revision,omitempty"`
	PinnedCurrentRevision uint64          `json:"pinned_current_revision,omitempty"`
	PriorEvidenceSHA256   string          `json:"prior_evidence_sha256,omitempty"`
	CurrentEvidenceSHA256 string          `json:"current_evidence_sha256,omitempty"`
	DependencyPath        []string        `json:"dependency_path"`
}

// EvidenceChange represents one affected or updated-current claim exported once
// in canonical dependency order.
type EvidenceChange struct {
	ClaimID                     string             `json:"claim_id"`
	RootClaimID                 string             `json:"root_claim_id"`
	RootClaimIDs                []string           `json:"root_claim_ids"`
	Kind                        EvidenceChangeKind `json:"kind"`
	Depth                       int                `json:"depth"`
	Current                     bool               `json:"current"`
	Stale                       bool               `json:"stale"`
	Expired                     bool               `json:"expired"`
	Revoked                     bool               `json:"revoked,omitempty"`
	RequiresRevalidation        bool               `json:"requires_revalidation"`
	Expiry                      time.Time          `json:"expiry"`
	PriorRevision               uint64             `json:"prior_revision"`
	CurrentRevision             uint64             `json:"current_revision"`
	PriorEvidenceSHA256         string             `json:"prior_evidence_sha256,omitempty"`
	CurrentEvidenceSHA256       string             `json:"current_evidence_sha256"`
	PinnedPriorRevision         uint64             `json:"pinned_prior_revision,omitempty"`
	PinnedCurrentRevision       uint64             `json:"pinned_current_revision,omitempty"`
	PinnedPriorEvidenceSHA256   string             `json:"pinned_prior_evidence_sha256,omitempty"`
	PinnedCurrentEvidenceSHA256 string             `json:"pinned_current_evidence_sha256,omitempty"`
	StaleReasons                []StaleReason      `json:"stale_reasons,omitempty"`
	ImmediateCause              string             `json:"immediate_cause,omitempty"`
	ImmediateCauses             []string           `json:"immediate_causes,omitempty"`
	DependencyPath              []string           `json:"dependency_path,omitempty"`
	DependencyPaths             [][]string         `json:"dependency_paths,omitempty"`
	BlockingDependencies        []string           `json:"blocking_dependencies,omitempty"`
	Causes                      []CausePin         `json:"causes,omitempty"`
}

// EvidenceDiffResult is the read-only dependency-ordered change export bound to
// verified before/after graph heads and explicit evaluation timestamps.
type EvidenceDiffResult struct {
	Schema               string             `json:"schema"`
	BeforeHead           string             `json:"before_head"`
	AfterHead            string             `json:"after_head"`
	BeforeEvaluatedAt    time.Time          `json:"before_evaluated_at"`
	EvaluatedAt          time.Time          `json:"evaluated_at"`
	TotalChanges         int                `json:"total_changes"`
	UpdatedCurrentCount  int                `json:"updated_current_count"`
	StaleRootCount       int                `json:"stale_root_count"`
	StaleDescendantCount int                `json:"stale_descendant_count"`
	Bounds               EvidenceDiffBounds `json:"bounds"`
	Page                 EvidenceDiffPage   `json:"page"`
	Changes              []EvidenceChange   `json:"changes"`
}

// DigestBytes returns the canonical lowercase hex SHA-256 digest of data.
func DigestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// DigestString returns the canonical lowercase hex SHA-256 digest of s.
func DigestString(s string) string {
	return DigestBytes([]byte(s))
}

// DigestFile streams a local file and returns its lowercase hex SHA-256 digest.
func DigestFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func mapFariReasonErr(reason, msg string) error {
	switch reason {
	case "invalid_time":
		return ErrInvalidTime
	case "duplicate_claim":
		return fmt.Errorf("%w: %s", ErrDuplicateClaim, msg)
	case "claim_not_found":
		return fmt.Errorf("%w: %s", ErrClaimNotFound, msg)
	case "missing_reference":
		return fmt.Errorf("%w: %s", ErrMissingReference, msg)
	case "cycle":
		return fmt.Errorf("%w: %s", ErrCycle, msg)
	case "unsupported_schema":
		return fmt.Errorf("%w: %s", ErrUnsupportedSchema, msg)
	case "corrupt_graph":
		return fmt.Errorf("%w: %s", ErrCorruptGraph, msg)
	case "invalid_signature":
		return fmt.Errorf("%w: %s", ErrInvalidSignature, msg)
	case "expired":
		return fmt.Errorf("%w: %s", ErrExpired, msg)
	case "tampered":
		return fmt.Errorf("%w: %s", ErrTamperedCapsule, msg)
	default:
		return fmt.Errorf("%w: %s", ErrInvalidInput, msg)
	}
}

func evalClaimField(res fariclaims.ClaimFieldOutcome, callErr error) (string, error) {
	if callErr != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, callErr)
	}
	if !res.Ok {
		return "", mapFariReasonErr(res.Reason, res.Message)
	}
	return res.Normalized, nil
}

// NormalizeSHA256 validates a 64-character hex SHA-256 digest and returns its
// canonical lowercase representation.
func NormalizeSHA256(raw string) (string, error) {
	res, err := fariclaims.TryNormalizeSha256("evidence_sha256", raw, false)
	return evalClaimField(res, err)
}

func validateClaimID(id string) error {
	res, err := fariclaims.TryValidateClaimId(id)
	_, outErr := evalClaimField(res, err)
	return outErr
}

func validateAuthor(author string) (string, error) {
	res, err := fariclaims.TryValidateAuthor(author)
	return evalClaimField(res, err)
}

func validateStatement(stmt string) (string, error) {
	res, err := fariclaims.TryValidateStatement(stmt)
	return evalClaimField(res, err)
}

func validateConfidence(c float64) error {
	res, err := fariclaims.TryValidateConfidence(c)
	_, outErr := evalClaimField(res, err)
	return outErr
}

func validateExpiry(expiry time.Time) (time.Time, error) {
	res, err := fariclaims.TryValidateTimeFlags(false, expiry.IsZero())
	if _, outErr := evalClaimField(res, err); outErr != nil {
		return time.Time{}, outErr
	}
	return expiry.UTC(), nil
}

func validateNow(now time.Time) (time.Time, error) {
	res, err := fariclaims.TryValidateTimeFlags(now.IsZero(), false)
	if _, outErr := evalClaimField(res, err); outErr != nil {
		return time.Time{}, outErr
	}
	return now.UTC(), nil
}

func validateOptionalSHA256(field, raw string) (string, error) {
	res, err := fariclaims.TryNormalizeSha256(field, raw, true)
	return evalClaimField(res, err)
}

func validateOptionalSafeText(field, raw string, maxLen int) (string, error) {
	res, err := fariclaims.TryValidateOptionalSafeText(field, raw, int64(maxLen))
	return evalClaimField(res, err)
}

func normalizeDigestOrSafeText(field, raw string, maxLen int) (string, error) {
	res, err := fariclaims.TryNormalizeDigestOrSafeText(field, raw, int64(maxLen))
	return evalClaimField(res, err)
}

func validateVerdict(raw string) (string, error) {
	res, err := fariclaims.TryValidateVerdict(raw)
	return evalClaimField(res, err)
}
