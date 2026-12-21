package vestigium

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"
)

// SchemaVersion is the persisted JSON graph format version.
const SchemaVersion = "vestigium/v1"

// Sentinel errors returned by vestigium operations.
var (
	ErrInvalidInput      = errors.New("vestigium: invalid input")
	ErrInvalidTime       = errors.New("vestigium: explicit non-zero timestamp required")
	ErrDuplicateClaim    = errors.New("vestigium: claim already exists")
	ErrClaimNotFound     = errors.New("vestigium: claim not found")
	ErrMissingReference  = errors.New("vestigium: missing dependency reference")
	ErrCycle             = errors.New("vestigium: dependency cycle detected")
	ErrUnsupportedSchema = errors.New("vestigium: unsupported graph schema")
	ErrCorruptGraph      = errors.New("vestigium: corrupt graph file")
	ErrInvalidSignature  = errors.New("vestigium: invalid signature")
	ErrExpired           = errors.New("vestigium: artifact or credential expired")
	ErrTamperedCapsule   = errors.New("vestigium: tampered or invalid speculum capsule")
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

// NormalizeSHA256 validates a 64-character hex SHA-256 digest and returns its
// canonical lowercase representation.
func NormalizeSHA256(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != 64 {
		return "", fmt.Errorf("%w: evidence_sha256 must be 64 hex characters, got %d", ErrInvalidInput, len(trimmed))
	}
	decoded, err := hex.DecodeString(trimmed)
	if err != nil || len(decoded) != sha256.Size {
		return "", fmt.Errorf("%w: evidence_sha256 must be valid hexadecimal", ErrInvalidInput)
	}
	return hex.EncodeToString(decoded), nil
}

func validateClaimID(id string) error {
	if id == "" {
		return fmt.Errorf("%w: claim id must not be empty", ErrInvalidInput)
	}
	if len(id) > 128 {
		return fmt.Errorf("%w: claim id exceeds 128 characters", ErrInvalidInput)
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		isPunct := ch == '.' || ch == '_' || ch == '-' || ch == ':' || ch == '/'
		if i == 0 && !isAlphaNum {
			return fmt.Errorf("%w: claim id %q must start with an ASCII letter or digit", ErrInvalidInput, id)
		}
		if !isAlphaNum && !isPunct {
			return fmt.Errorf("%w: claim id %q contains invalid character %q", ErrInvalidInput, id, ch)
		}
	}
	return nil
}

func validateAuthor(author string) (string, error) {
	trimmed := strings.TrimSpace(author)
	if trimmed == "" {
		return "", fmt.Errorf("%w: author must not be empty", ErrInvalidInput)
	}
	if len(trimmed) > 256 {
		return "", fmt.Errorf("%w: author exceeds 256 characters", ErrInvalidInput)
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: author contains control character", ErrInvalidInput)
		}
	}
	return trimmed, nil
}

func validateStatement(stmt string) (string, error) {
	trimmed := strings.TrimSpace(stmt)
	if len(trimmed) > 4096 {
		return "", fmt.Errorf("%w: statement exceeds 4096 characters", ErrInvalidInput)
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", fmt.Errorf("%w: statement contains NUL byte", ErrInvalidInput)
	}
	return trimmed, nil
}

func validateConfidence(c float64) error {
	if math.IsNaN(c) || math.IsInf(c, 0) || c < 0.0 || c > 1.0 {
		return fmt.Errorf("%w: confidence must be a finite number in [0, 1], got %v", ErrInvalidInput, c)
	}
	return nil
}

func validateExpiry(expiry time.Time) (time.Time, error) {
	if expiry.IsZero() {
		return time.Time{}, fmt.Errorf("%w: expiry must be a non-zero timestamp", ErrInvalidInput)
	}
	return expiry.UTC(), nil
}

func validateNow(now time.Time) (time.Time, error) {
	if now.IsZero() {
		return time.Time{}, ErrInvalidTime
	}
	return now.UTC(), nil
}

func validateOptionalSHA256(field, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) != 64 {
		return "", fmt.Errorf("%w: %s must be 64 hex characters, got %d", ErrInvalidInput, field, len(trimmed))
	}
	decoded, err := hex.DecodeString(trimmed)
	if err != nil || len(decoded) != sha256.Size {
		return "", fmt.Errorf("%w: %s must be valid hexadecimal", ErrInvalidInput, field)
	}
	return hex.EncodeToString(decoded), nil
}

func validateOptionalSafeText(field, raw string, maxLen int) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > maxLen {
		return "", fmt.Errorf("%w: %s exceeds %d characters", ErrInvalidInput, field, maxLen)
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: %s contains control character", ErrInvalidInput, field)
		}
	}
	return trimmed, nil
}

func normalizeDigestOrSafeText(field, raw string, maxLen int) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if sha, err := NormalizeSHA256(trimmed); err == nil {
		return sha, nil
	}
	return validateOptionalSafeText(field, trimmed, maxLen)
}

func validateVerdict(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	switch trimmed {
	case "reproduced", "signed_mismatch", "unverifiable", "unavailable", "inconclusive", "stale", "expired", "revoked":
		return trimmed, nil
	default:
		return "", fmt.Errorf("%w: unknown speculum verdict %q", ErrInvalidInput, raw)
	}
}
