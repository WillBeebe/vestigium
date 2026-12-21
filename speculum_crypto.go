package vestigium

import (
	"archive/zip"
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	magicFaris = "FARIS1\x00\x01"
	magicFarix = "FARIX1\x00\x01"

	farisSchema       = "fari/file/signed/v1"
	farisSigningDom   = "fari/file/signed/v1\x00"
	farisFlagEmbedded = uint16(0x0000)
	farisFlagDetached = uint16(0x0001)

	maxFarisFileBytes   = 64 << 20
	maxFarisHeaderBytes = 65536
	maxFarisLabels      = 32

	nexPacketVersion1      = 1
	nexPacketSigDomain     = "nexum/packet/v1\x00"
	nexPacketGenesisDomain = "nexum/packet/genesis/v1\x00"
	nexPacketHashDomain    = "nexum/packet/hash/v1\x00"
	nexMaxPayloadBytes     = 65536
	nexMaxStreamPackets    = 1 << 20

	speculumCapsuleSchema       = "speculum/capsule/v1"
	speculumRedactionsSchema    = "speculum/redactions/v1"
	speculumCapsuleTreeDomain   = "speculum/capsule-tree/v1\x00"
	speculumRevocationSchema    = "speculum/revocation/v1"
	speculumRevocationPaySchema = "speculum/revocation-payload/v1"
	speculumPublicKeySchema     = "speculum/public-key/v1"

	maxCapsuleEntries    = 1024
	maxCapsuleEntryBytes = 64 << 20
	maxCapsuleTotalBytes = 128 << 20
	maxJSONConfigBytes   = 1 << 20
)

var x25519LowOrderProbe = func() *ecdh.PrivateKey {
	var probe [32]byte
	probe[0] = 1
	k, err := ecdh.X25519().NewPrivateKey(probe[:])
	if err != nil {
		panic(err)
	}
	return k
}()

// NexPublic mirrors github.com/WillBeebe/nexum/v3/nex.Public in pure stdlib.
type NexPublic struct {
	Signing    []byte `json:"signing_key"`
	Encryption []byte `json:"encryption_key"`
}

// Validate checks that Signing (Ed25519) and Encryption (non-low-order X25519)
// are valid 32-byte public keys.
func (p NexPublic) Validate() error {
	if len(p.Signing) != ed25519.PublicKeySize || allZeroBytes(p.Signing) {
		return fmt.Errorf("%w: invalid Ed25519 signing_key", ErrInvalidSignature)
	}
	if len(p.Encryption) != 32 || allZeroBytes(p.Encryption) {
		return fmt.Errorf("%w: invalid X25519 encryption_key", ErrInvalidSignature)
	}
	peer, err := ecdh.X25519().NewPublicKey(p.Encryption)
	if err != nil {
		return fmt.Errorf("%w: invalid X25519 encryption_key: %v", ErrInvalidSignature, err)
	}
	if _, err := x25519LowOrderProbe.ECDH(peer); err != nil {
		return fmt.Errorf("%w: low-order X25519 encryption_key: %v", ErrInvalidSignature, err)
	}
	return nil
}

// ID returns the canonical 64-hex Nexum v3 identity fingerprint matching nex.Public.ID().
func (p NexPublic) ID() string {
	const prefix = "nex/message/v1/identity\x00{\"signing_key\":"
	const middle = ",\"encryption_key\":"

	sigLen := 4
	if p.Signing != nil {
		sigLen = 2 + base64.StdEncoding.EncodedLen(len(p.Signing))
	}
	encLen := 4
	if p.Encryption != nil {
		encLen = 2 + base64.StdEncoding.EncodedLen(len(p.Encryption))
	}
	buf := make([]byte, len(prefix)+sigLen+len(middle)+encLen+1)
	pos := copy(buf, prefix)
	if p.Signing == nil {
		pos += copy(buf[pos:], "null")
	} else {
		buf[pos] = '"'
		pos++
		base64.StdEncoding.Encode(buf[pos:], p.Signing)
		pos += base64.StdEncoding.EncodedLen(len(p.Signing))
		buf[pos] = '"'
		pos++
	}
	pos += copy(buf[pos:], middle)
	if p.Encryption == nil {
		pos += copy(buf[pos:], "null")
	} else {
		buf[pos] = '"'
		pos++
		base64.StdEncoding.Encode(buf[pos:], p.Encryption)
		pos += base64.StdEncoding.EncodedLen(len(p.Encryption))
		buf[pos] = '"'
		pos++
	}
	buf[pos] = '}'
	return DigestBytes(buf)
}

func (p NexPublic) equalKeys(other NexPublic) bool {
	return len(p.Signing) == ed25519.PublicKeySize &&
		len(other.Signing) == ed25519.PublicKeySize &&
		len(p.Encryption) == 32 &&
		len(other.Encryption) == 32 &&
		subtle.ConstantTimeCompare(p.Signing, other.Signing) == 1 &&
		subtle.ConstantTimeCompare(p.Encryption, other.Encryption) == 1
}

// ParsePinnedPublicKeyJSON decodes either a speculum/public-key/v1 envelope or
// a raw Nexum Public JSON object and validates the key.
func ParsePinnedPublicKeyJSON(data []byte) (NexPublic, error) {
	if len(data) > maxJSONConfigBytes {
		return NexPublic{}, fmt.Errorf("%w: public key file exceeds %d bytes", ErrInvalidInput, maxJSONConfigBytes)
	}
	if err := validateCaseInsensitiveUniqueJSON(data); err != nil {
		return NexPublic{}, err
	}
	var probe struct {
		Schema        string    `json:"schema"`
		PublicID      string    `json:"public_id"`
		Ed25519SHA256 string    `json:"ed25519_sha256"`
		Public        NexPublic `json:"public"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return NexPublic{}, fmt.Errorf("%w: decode public key: %v", ErrInvalidInput, err)
	}
	if probe.Schema != "" {
		if probe.Schema != speculumPublicKeySchema {
			return NexPublic{}, fmt.Errorf("%w: unsupported public key schema %q", ErrInvalidInput, probe.Schema)
		}
		if err := probe.Public.Validate(); err != nil {
			return NexPublic{}, err
		}
		if probe.PublicID != "" && probe.PublicID != probe.Public.ID() {
			return NexPublic{}, fmt.Errorf("%w: public_id mismatch in public key file", ErrInvalidSignature)
		}
		if probe.Ed25519SHA256 != "" && probe.Ed25519SHA256 != DigestBytes(probe.Public.Signing) {
			return NexPublic{}, fmt.Errorf("%w: ed25519_sha256 mismatch in public key file", ErrInvalidSignature)
		}
		return probe.Public, nil
	}

	var raw NexPublic
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return NexPublic{}, fmt.Errorf("%w: decode raw public key: %v", ErrInvalidInput, err)
	}
	if err := raw.Validate(); err != nil {
		return NexPublic{}, err
	}
	return raw, nil
}

// LoadPinnedPublicKey reads and validates a pinned public key JSON file.
func LoadPinnedPublicKey(path string) (NexPublic, error) {
	data, err := readBoundedRegularFile(path, maxJSONConfigBytes)
	if err != nil {
		return NexPublic{}, err
	}
	return ParsePinnedPublicKeyJSON(data)
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: path must not be empty", ErrInvalidInput)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: refusing symlink %q", ErrInvalidInput, path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrInvalidInput, path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: file %q exceeds %d bytes", ErrInvalidInput, path, maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: file %q exceeds %d bytes", ErrInvalidInput, path, maxBytes)
	}
	return data, nil
}

// NexSignedPacket mirrors nex.SignedPacket in pure stdlib.
type NexSignedPacket struct {
	Version        int    `json:"version"`
	StreamID       string `json:"stream_id"`
	Kind           string `json:"kind"`
	Seq            uint64 `json:"seq"`
	TotalPackets   uint64 `json:"total_packets"`
	PrevPacketHash string `json:"prev_packet_hash,omitempty"`
	PayloadSHA256  string `json:"payload_sha256"`
	PayloadBytes   []byte `json:"payload_bytes"`
	AuthorID       string `json:"author_id"`
	CreatedAtUTC   string `json:"created_at_utc"`
	Signature      []byte `json:"signature"`
}

type nexPacketCanonicalBody struct {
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
}

func verifyNexSignedPacket(pinned NexPublic, pkt NexSignedPacket) (string, error) {
	if err := pinned.Validate(); err != nil {
		return "", err
	}
	if pkt.Version != nexPacketVersion1 {
		return "", fmt.Errorf("%w: unsupported packet version %d", ErrInvalidSignature, pkt.Version)
	}
	if !isValidNexID(pkt.StreamID) || !isValidNexID(pkt.AuthorID) {
		return "", fmt.Errorf("%w: invalid stream_id or author_id", ErrInvalidSignature)
	}
	if pkt.AuthorID != pinned.ID() {
		return "", fmt.Errorf("%w: packet author_id does not match pinned key", ErrInvalidSignature)
	}
	if !isValidNexPacketKind(pkt.Kind) {
		return "", fmt.Errorf("%w: invalid packet kind %q", ErrInvalidSignature, pkt.Kind)
	}
	if pkt.TotalPackets > nexMaxStreamPackets || (pkt.TotalPackets > 0 && pkt.Seq >= pkt.TotalPackets) || (pkt.TotalPackets == 0 && pkt.Seq >= nexMaxStreamPackets) {
		return "", fmt.Errorf("%w: invalid packet seq/total_packets", ErrInvalidSignature)
	}
	if len(pkt.PayloadBytes) > nexMaxPayloadBytes {
		return "", fmt.Errorf("%w: packet payload exceeds %d bytes", ErrInvalidSignature, nexMaxPayloadBytes)
	}
	wantPayloadSHA := DigestBytes(pkt.PayloadBytes)
	if subtle.ConstantTimeCompare([]byte(wantPayloadSHA), []byte(pkt.PayloadSHA256)) != 1 {
		return "", fmt.Errorf("%w: packet payload_sha256 mismatch", ErrInvalidSignature)
	}
	if _, err := parseCanonicalUTC(pkt.CreatedAtUTC); err != nil {
		return "", fmt.Errorf("%w: invalid packet created_at_utc: %v", ErrInvalidSignature, err)
	}
	if len(pkt.Signature) != ed25519.SignatureSize {
		return "", fmt.Errorf("%w: invalid packet signature length", ErrInvalidSignature)
	}
	body, err := json.Marshal(nexPacketCanonicalBody{
		Version:        pkt.Version,
		StreamID:       pkt.StreamID,
		Kind:           pkt.Kind,
		Seq:            pkt.Seq,
		TotalPackets:   pkt.TotalPackets,
		PrevPacketHash: pkt.PrevPacketHash,
		PayloadSHA256:  pkt.PayloadSHA256,
		PayloadLen:     len(pkt.PayloadBytes),
		AuthorID:       pkt.AuthorID,
		CreatedAtUTC:   pkt.CreatedAtUTC,
	})
	if err != nil {
		return "", fmt.Errorf("%w: marshal packet body: %v", ErrInvalidSignature, err)
	}
	msg := make([]byte, 0, len(nexPacketSigDomain)+len(body))
	msg = append(msg, nexPacketSigDomain...)
	msg = append(msg, body...)
	if !ed25519.Verify(pinned.Signing, msg, pkt.Signature) {
		return "", fmt.Errorf("%w: packet Ed25519 signature verification failed", ErrInvalidSignature)
	}

	h := sha256.New()
	_, _ = h.Write([]byte(nexPacketHashDomain))
	_, _ = h.Write(body)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(pkt.Signature)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func nexPacketGenesisHash(streamID, kind, authorID string) (string, error) {
	encoded, err := json.Marshal(struct {
		StreamID string `json:"stream_id"`
		Kind     string `json:"kind"`
		AuthorID string `json:"author_id"`
	}{
		StreamID: streamID,
		Kind:     kind,
		AuthorID: authorID,
	})
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(nexPacketGenesisDomain))
	_, _ = h.Write(encoded)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// RevocationPayload matches speculum/revocation-payload/v1.
type RevocationPayload struct {
	Schema         string `json:"schema"`
	TargetKind     string `json:"target_kind"`
	TargetValue    string `json:"target_value"`
	Reason         string `json:"reason"`
	EffectiveAtUTC string `json:"effective_at_utc"`
	IssuerID       string `json:"issuer_id"`
}

// RevocationRecord matches speculum/revocation/v1.
type RevocationRecord struct {
	Schema       string            `json:"schema"`
	Payload      RevocationPayload `json:"payload"`
	IssuerPublic NexPublic         `json:"issuer_public"`
	Proof        NexSignedPacket   `json:"proof"`
}

// VerifiedRevocation holds the validated revocation payload, effective timestamp,
// and signed packet hash reference.
type VerifiedRevocation struct {
	Payload     RevocationPayload
	EffectiveAt time.Time
	PacketHash  string
}

// VerifyRevocationRecord strictly verifies a speculum/revocation/v1 record
// against caller-pinned revoker keys using pure stdlib cryptography.
func VerifyRevocationRecord(rec RevocationRecord, pinnedKeys []NexPublic) (VerifiedRevocation, error) {
	if rec.Schema != speculumRevocationSchema {
		return VerifiedRevocation{}, fmt.Errorf("%w: unsupported revocation schema %q", ErrInvalidInput, rec.Schema)
	}
	if rec.Payload.Schema != speculumRevocationPaySchema {
		return VerifiedRevocation{}, fmt.Errorf("%w: unsupported revocation payload schema %q", ErrInvalidInput, rec.Payload.Schema)
	}
	switch rec.Payload.TargetKind {
	case "signer_id", "ed25519_sha256", "artifact_sha256", "recipe_digest", "capsule_sha256":
	default:
		return VerifiedRevocation{}, fmt.Errorf("%w: invalid revocation target_kind %q", ErrInvalidInput, rec.Payload.TargetKind)
	}
	normVal, err := NormalizeSHA256(rec.Payload.TargetValue)
	if err != nil || normVal != rec.Payload.TargetValue {
		return VerifiedRevocation{}, fmt.Errorf("%w: revocation target_value must be 64 lowercase hex", ErrInvalidInput)
	}
	if _, err := validateAuthor(rec.Payload.Reason); err != nil {
		return VerifiedRevocation{}, fmt.Errorf("%w: revocation reason: %v", ErrInvalidInput, err)
	}
	effectiveAt, err := parseCanonicalUTC(rec.Payload.EffectiveAtUTC)
	if err != nil {
		return VerifiedRevocation{}, fmt.Errorf("%w: revocation effective_at_utc: %v", ErrInvalidInput, err)
	}
	if len(pinnedKeys) == 0 {
		return VerifiedRevocation{}, fmt.Errorf("%w: at least one pinned revoker key is required", ErrInvalidSignature)
	}

	var matched NexPublic
	found := false
	for _, k := range pinnedKeys {
		if err := k.Validate(); err != nil {
			continue
		}
		if k.ID() == rec.IssuerPublic.ID() && k.equalKeys(rec.IssuerPublic) {
			matched = k
			found = true
			break
		}
	}
	if !found {
		return VerifiedRevocation{}, fmt.Errorf("%w: revocation issuer key not in pinned revoker keys", ErrInvalidSignature)
	}
	if rec.Payload.IssuerID != matched.ID() {
		return VerifiedRevocation{}, fmt.Errorf("%w: revocation payload issuer_id mismatch", ErrInvalidSignature)
	}
	if rec.Proof.Kind != "audit" || rec.Proof.Seq != 0 || rec.Proof.TotalPackets != 1 {
		return VerifiedRevocation{}, fmt.Errorf("%w: invalid revocation proof packet framing", ErrInvalidSignature)
	}
	pktHash, err := verifyNexSignedPacket(matched, rec.Proof)
	if err != nil {
		return VerifiedRevocation{}, err
	}
	wantStreamID := "speculum/revocation/v1/" + rec.Proof.PayloadSHA256[:16]
	if rec.Proof.StreamID != wantStreamID {
		return VerifiedRevocation{}, fmt.Errorf("%w: revocation proof stream_id mismatch", ErrInvalidSignature)
	}
	wantGenesis, err := nexPacketGenesisHash(wantStreamID, "audit", matched.ID())
	if err != nil {
		return VerifiedRevocation{}, fmt.Errorf("%w: revocation genesis hash: %v", ErrInvalidSignature, err)
	}
	if subtle.ConstantTimeCompare([]byte(rec.Proof.PrevPacketHash), []byte(wantGenesis)) != 1 {
		return VerifiedRevocation{}, fmt.Errorf("%w: revocation prev_packet_hash mismatch", ErrInvalidSignature)
	}
	if err := validateCaseInsensitiveUniqueJSON(rec.Proof.PayloadBytes); err != nil {
		return VerifiedRevocation{}, fmt.Errorf("%w: invalid revocation proof payload JSON: %v", ErrInvalidSignature, err)
	}
	var verifiedPayload RevocationPayload
	dec := json.NewDecoder(bytes.NewReader(rec.Proof.PayloadBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&verifiedPayload); err != nil {
		return VerifiedRevocation{}, fmt.Errorf("%w: decode revocation proof payload: %v", ErrInvalidSignature, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return VerifiedRevocation{}, fmt.Errorf("%w: trailing bytes in revocation proof payload", ErrInvalidSignature)
	}
	if verifiedPayload != rec.Payload {
		return VerifiedRevocation{}, fmt.Errorf("%w: revocation payload does not match signed proof", ErrInvalidSignature)
	}
	return VerifiedRevocation{
		Payload:     verifiedPayload,
		EffectiveAt: effectiveAt,
		PacketHash:  pktHash,
	}, nil
}

// FarisRetentionPolicy mirrors fari/file/v1 RetentionPolicy.
type FarisRetentionPolicy struct {
	Mode              string `json:"mode"`
	MinRetainUntilUTC string `json:"min_retain_until_utc,omitempty"`
	MaxRetainUntilUTC string `json:"max_retain_until_utc,omitempty"`
	DeleteAfterExpiry bool   `json:"delete_after_expiry,omitempty"`
}

// FarisSignedHeader mirrors fari/file/signed/v1 SignedHeader.
type FarisSignedHeader struct {
	Schema              string                `json:"schema"`
	SignerID            string                `json:"signer_id"`
	SignerEd25519SHA256 string                `json:"signer_ed25519_sha256"`
	SignerPublic        NexPublic             `json:"signer_public"`
	ContentKind         string                `json:"content_kind"`
	ContentSHA256       string                `json:"content_sha256"`
	ContentSize         int64                 `json:"content_size"`
	CreatedAtUTC        string                `json:"created_at_utc"`
	ExpiresAtUTC        string                `json:"expires_at_utc,omitempty"`
	Retention           *FarisRetentionPolicy `json:"retention,omitempty"`
	Labels              map[string]string     `json:"labels,omitempty"`
}

// VerifyFaris verifies an embedded or detached .faris signature file against
// caller-pinned public keys and expected payload bytes at explicit timestamp now.
func VerifyFaris(farisBytes, expectedPayload []byte, pinnedKeys []NexPublic, now time.Time) (FarisSignedHeader, error) {
	nowUTC, err := validateNow(now)
	if err != nil {
		return FarisSignedHeader{}, err
	}
	if len(pinnedKeys) == 0 {
		return FarisSignedHeader{}, fmt.Errorf("%w: pinned public key required to verify .faris seal", ErrInvalidSignature)
	}
	const minFarisLen = 8 + 2 + 2 + 4 + 8 + 64 + 32
	if len(farisBytes) < minFarisLen || len(farisBytes) > maxFarisFileBytes {
		return FarisSignedHeader{}, fmt.Errorf("%w: invalid .faris size %d", ErrTamperedCapsule, len(farisBytes))
	}
	if string(farisBytes[:8]) != magicFaris {
		return FarisSignedHeader{}, fmt.Errorf("%w: invalid .faris magic", ErrTamperedCapsule)
	}
	flags := binary.BigEndian.Uint16(farisBytes[8:10])
	reserved := binary.BigEndian.Uint16(farisBytes[10:12])
	if reserved != 0 || (flags != farisFlagEmbedded && flags != farisFlagDetached) {
		return FarisSignedHeader{}, fmt.Errorf("%w: invalid .faris flags/reserved bits", ErrTamperedCapsule)
	}
	headerLen := binary.BigEndian.Uint32(farisBytes[12:16])
	if headerLen == 0 || headerLen > maxFarisHeaderBytes || int(headerLen)+minFarisLen > len(farisBytes) {
		return FarisSignedHeader{}, fmt.Errorf("%w: invalid .faris header length %d", ErrTamperedCapsule, headerLen)
	}
	headerBytes := farisBytes[16 : 16+int(headerLen)]
	pos := 16 + int(headerLen)
	payloadLen := binary.BigEndian.Uint64(farisBytes[pos : pos+8])
	pos += 8
	if flags == farisFlagDetached && payloadLen != 0 {
		return FarisSignedHeader{}, fmt.Errorf("%w: detached .faris must have payload_len == 0", ErrTamperedCapsule)
	}
	expectedTotal := uint64(pos) + payloadLen + 64 + 32
	if payloadLen > maxFarisFileBytes || expectedTotal != uint64(len(farisBytes)) {
		return FarisSignedHeader{}, fmt.Errorf("%w: .faris payload length mismatch", ErrTamperedCapsule)
	}
	embeddedPayload := farisBytes[pos : pos+int(payloadLen)]
	pos += int(payloadLen)
	sig := farisBytes[pos : pos+64]
	pos += 64
	footer := farisBytes[pos : pos+32]

	sum := sha256.Sum256(farisBytes[:len(farisBytes)-32])
	if subtle.ConstantTimeCompare(sum[:], footer) != 1 {
		return FarisSignedHeader{}, fmt.Errorf("%w: .faris footer SHA-256 mismatch", ErrTamperedCapsule)
	}

	if err := validateCaseInsensitiveUniqueJSON(headerBytes); err != nil {
		return FarisSignedHeader{}, fmt.Errorf("%w: invalid .faris header JSON: %v", ErrTamperedCapsule, err)
	}
	var hdr FarisSignedHeader
	dec := json.NewDecoder(bytes.NewReader(headerBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&hdr); err != nil {
		return FarisSignedHeader{}, fmt.Errorf("%w: decode .faris header: %v", ErrTamperedCapsule, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return FarisSignedHeader{}, fmt.Errorf("%w: trailing tokens in .faris header", ErrTamperedCapsule)
	}
	canonEscaped, err := json.Marshal(hdr)
	if err != nil {
		return FarisSignedHeader{}, fmt.Errorf("%w: re-marshal .faris header: %v", ErrTamperedCapsule, err)
	}
	var unescapedBuf bytes.Buffer
	enc := json.NewEncoder(&unescapedBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(hdr); err != nil {
		return FarisSignedHeader{}, fmt.Errorf("%w: re-encode .faris header: %v", ErrTamperedCapsule, err)
	}
	canonUnescaped := bytes.TrimSuffix(unescapedBuf.Bytes(), []byte{'\n'})
	if !bytes.Equal(headerBytes, canonEscaped) && !bytes.Equal(headerBytes, canonUnescaped) {
		return FarisSignedHeader{}, fmt.Errorf("%w: non-canonical .faris header bytes", ErrTamperedCapsule)
	}
	if hdr.Schema != farisSchema {
		return FarisSignedHeader{}, fmt.Errorf("%w: unexpected .faris schema %q", ErrTamperedCapsule, hdr.Schema)
	}
	if len(hdr.Labels) > maxFarisLabels {
		return FarisSignedHeader{}, fmt.Errorf("%w: .faris labels exceed %d", ErrTamperedCapsule, maxFarisLabels)
	}
	switch hdr.ContentKind {
	case "fari", "farib", "raw", "speculum-capsule", "attestation":
	default:
		return FarisSignedHeader{}, fmt.Errorf("%w: invalid .faris content_kind %q", ErrTamperedCapsule, hdr.ContentKind)
	}
	createdAt, err := parseCanonicalUTC(hdr.CreatedAtUTC)
	if err != nil {
		return FarisSignedHeader{}, fmt.Errorf("%w: .faris created_at_utc: %v", ErrTamperedCapsule, err)
	}
	if hdr.Retention != nil {
		if err := validateRetentionPolicy(hdr.Retention, createdAt); err != nil {
			return FarisSignedHeader{}, err
		}
	}

	var matched NexPublic
	found := false
	for _, k := range pinnedKeys {
		if err := k.Validate(); err != nil {
			continue
		}
		if k.ID() == hdr.SignerID &&
			DigestBytes(k.Signing) == hdr.SignerEd25519SHA256 &&
			k.equalKeys(hdr.SignerPublic) {
			matched = k
			found = true
			break
		}
	}
	if !found {
		return FarisSignedHeader{}, fmt.Errorf("%w: .faris signer does not match any pinned key", ErrInvalidSignature)
	}

	contentHashRaw, err := hex.DecodeString(hdr.ContentSHA256)
	if err != nil || len(contentHashRaw) != sha256.Size || hdr.ContentSHA256 != hex.EncodeToString(contentHashRaw) {
		return FarisSignedHeader{}, fmt.Errorf("%w: invalid .faris content_sha256", ErrTamperedCapsule)
	}
	if hdr.ContentSize < 0 {
		return FarisSignedHeader{}, fmt.Errorf("%w: negative .faris content_size", ErrTamperedCapsule)
	}

	sigInput := make([]byte, 0, len(farisSigningDom)+2+4+len(headerBytes)+8+32)
	sigInput = append(sigInput, farisSigningDom...)
	sigInput = binary.BigEndian.AppendUint16(sigInput, flags)
	sigInput = binary.BigEndian.AppendUint32(sigInput, headerLen)
	sigInput = append(sigInput, headerBytes...)
	sigInput = binary.BigEndian.AppendUint64(sigInput, uint64(hdr.ContentSize))
	sigInput = append(sigInput, contentHashRaw...)
	if !ed25519.Verify(matched.Signing, sigInput, sig) {
		return FarisSignedHeader{}, fmt.Errorf("%w: .faris Ed25519 signature invalid", ErrInvalidSignature)
	}

	if flags == farisFlagEmbedded {
		if expectedPayload != nil && !bytes.Equal(embeddedPayload, expectedPayload) {
			return FarisSignedHeader{}, fmt.Errorf("%w: embedded .faris payload does not match target bytes", ErrTamperedCapsule)
		}
		expectedPayload = embeddedPayload
	}
	if int64(len(expectedPayload)) != hdr.ContentSize || DigestBytes(expectedPayload) != hdr.ContentSHA256 {
		return FarisSignedHeader{}, fmt.Errorf("%w: .faris payload digest or size mismatch", ErrTamperedCapsule)
	}

	if hdr.ExpiresAtUTC != "" {
		expiresAt, err := parseCanonicalUTC(hdr.ExpiresAtUTC)
		if err != nil {
			return FarisSignedHeader{}, fmt.Errorf("%w: .faris expires_at_utc: %v", ErrTamperedCapsule, err)
		}
		if !expiresAt.After(createdAt) {
			return FarisSignedHeader{}, fmt.Errorf("%w: .faris expires_at_utc must be after created_at_utc", ErrTamperedCapsule)
		}
		if !nowUTC.Before(expiresAt) {
			return FarisSignedHeader{}, fmt.Errorf("%w: .faris seal expired at %s", ErrExpired, expiresAt.Format(time.RFC3339Nano))
		}
	}
	return hdr, nil
}

func validateRetentionPolicy(r *FarisRetentionPolicy, createdAt time.Time) error {
	switch r.Mode {
	case "ephemeral", "standard", "archival", "pinned":
	default:
		return fmt.Errorf("%w: invalid retention mode %q", ErrTamperedCapsule, r.Mode)
	}
	var minT, maxT time.Time
	if r.MinRetainUntilUTC != "" {
		var err error
		minT, err = parseCanonicalUTC(r.MinRetainUntilUTC)
		if err != nil {
			return fmt.Errorf("%w: invalid min_retain_until_utc: %v", ErrTamperedCapsule, err)
		}
	}
	if r.MaxRetainUntilUTC != "" {
		var err error
		maxT, err = parseCanonicalUTC(r.MaxRetainUntilUTC)
		if err != nil {
			return fmt.Errorf("%w: invalid max_retain_until_utc: %v", ErrTamperedCapsule, err)
		}
		if maxT.Before(createdAt) {
			return fmt.Errorf("%w: max_retain_until_utc precedes created_at_utc", ErrTamperedCapsule)
		}
	}
	if !minT.IsZero() && !maxT.IsZero() && maxT.Before(minT) {
		return fmt.Errorf("%w: max_retain_until_utc precedes min_retain_until_utc", ErrTamperedCapsule)
	}
	return nil
}

// CapsuleEntry mirrors speculum/capsule CapsuleEntry.
type CapsuleEntry struct {
	Path            string `json:"path"`
	SHA256          string `json:"sha256"`
	Size            int64  `json:"size"`
	MediaType       string `json:"media_type"`
	Classification  string `json:"classification"`
	Encrypted       bool   `json:"encrypted,omitempty"`
	EncryptedPath   string `json:"encrypted_path,omitempty"`
	EncryptedSHA256 string `json:"encrypted_sha256,omitempty"`
	Redacted        bool   `json:"redacted,omitempty"`
}

// CapsuleManifest mirrors speculum/capsule/v1 manifest.json.
type CapsuleManifest struct {
	Schema              string                `json:"schema"`
	CapsuleID           string                `json:"capsule_id"`
	ParentCapsuleSHA256 string                `json:"parent_capsule_sha256,omitempty"`
	CreatedAtUTC        string                `json:"created_at_utc"`
	ExpiresAtUTC        string                `json:"expires_at_utc,omitempty"`
	Retention           *FarisRetentionPolicy `json:"retention,omitempty"`
	DisclosureMode      string                `json:"disclosure_mode"`
	SourceRevision      string                `json:"source_revision"`
	RecipeDigest        string                `json:"recipe_digest"`
	Method              string                `json:"method"`
	MethodPolicySHA256  string                `json:"method_policy_sha256"`
	QuorumPolicySHA256  string                `json:"quorum_policy_sha256"`
	Verdict             string                `json:"verdict"`
	ReportSchema        string                `json:"report_schema"`
	TreeSHA256          string                `json:"tree_sha256"`
	Entries             []CapsuleEntry        `json:"entries"`
}

// RedactionEntry mirrors disclosure/redactions.json entry.
type RedactionEntry struct {
	Path             string `json:"path"`
	OriginalSize     int64  `json:"original_size"`
	CommitmentSHA256 string `json:"commitment_sha256"`
	Salted           bool   `json:"salted,omitempty"`
	SaltHex          string `json:"salt_hex,omitempty"`
	Mode             string `json:"mode"`
	EncryptedPath    string `json:"encrypted_path,omitempty"`
	EncryptedSHA256  string `json:"encrypted_sha256,omitempty"`
	Reason           string `json:"reason"`
}

// RedactionsFile mirrors speculum/redactions/v1.
type RedactionsFile struct {
	Schema  string           `json:"schema"`
	Mode    string           `json:"mode"`
	Entries []RedactionEntry `json:"entries"`
}

type parsedCapsule struct {
	CapsuleSHA256 string
	Manifest      CapsuleManifest
	SealHeader    FarisSignedHeader
	Files         map[string][]byte
	Redactions    *RedactionsFile
	Revocations   []VerifiedRevocation
}

func verifyAndParseCapsule(capsuleBytes []byte, pinnedSealKeys, revokerKeys []NexPublic, now time.Time) (parsedCapsule, error) {
	nowUTC, err := validateNow(now)
	if err != nil {
		return parsedCapsule{}, err
	}
	if len(capsuleBytes) == 0 || len(capsuleBytes) > maxCapsuleTotalBytes {
		return parsedCapsule{}, fmt.Errorf("%w: invalid capsule byte size %d", ErrTamperedCapsule, len(capsuleBytes))
	}
	zr, err := zip.NewReader(bytes.NewReader(capsuleBytes), int64(len(capsuleBytes)))
	if err != nil {
		return parsedCapsule{}, fmt.Errorf("%w: open capsule zip: %v", ErrTamperedCapsule, err)
	}
	if len(zr.File) == 0 || len(zr.File) > maxCapsuleEntries {
		return parsedCapsule{}, fmt.Errorf("%w: capsule entry count %d out of bounds [1..%d]", ErrTamperedCapsule, len(zr.File), maxCapsuleEntries)
	}

	files := make(map[string][]byte, len(zr.File))
	var totalBytes int64
	for _, f := range zr.File {
		if err := validateCapsuleRelPath(f.Name); err != nil {
			return parsedCapsule{}, err
		}
		if f.FileInfo().IsDir() || f.Mode()&os.ModeSymlink != 0 {
			return parsedCapsule{}, fmt.Errorf("%w: capsule entry %q must be a regular file", ErrTamperedCapsule, f.Name)
		}
		if _, dup := files[f.Name]; dup {
			return parsedCapsule{}, fmt.Errorf("%w: duplicate capsule entry %q", ErrTamperedCapsule, f.Name)
		}
		if f.UncompressedSize64 > maxCapsuleEntryBytes {
			return parsedCapsule{}, fmt.Errorf("%w: capsule entry %q exceeds max entry size", ErrTamperedCapsule, f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return parsedCapsule{}, fmt.Errorf("%w: open capsule entry %q: %v", ErrTamperedCapsule, f.Name, err)
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, maxCapsuleEntryBytes+1))
		closeErr := rc.Close()
		if readErr != nil {
			return parsedCapsule{}, fmt.Errorf("%w: read capsule entry %q: %v", ErrTamperedCapsule, f.Name, readErr)
		}
		if closeErr != nil {
			return parsedCapsule{}, fmt.Errorf("%w: close capsule entry %q: %v", ErrTamperedCapsule, f.Name, closeErr)
		}
		if len(data) > maxCapsuleEntryBytes || uint64(len(data)) != f.UncompressedSize64 {
			return parsedCapsule{}, fmt.Errorf("%w: capsule entry %q size mismatch", ErrTamperedCapsule, f.Name)
		}
		totalBytes += int64(len(data))
		if totalBytes > maxCapsuleTotalBytes {
			return parsedCapsule{}, fmt.Errorf("%w: capsule uncompressed size exceeds %d", ErrTamperedCapsule, maxCapsuleTotalBytes)
		}
		files[f.Name] = data
	}

	manifestBytes, ok := files["manifest.json"]
	if !ok {
		return parsedCapsule{}, fmt.Errorf("%w: missing manifest.json", ErrTamperedCapsule)
	}
	sealBytes, ok := files["seal.faris"]
	if !ok {
		return parsedCapsule{}, fmt.Errorf("%w: missing seal.faris", ErrTamperedCapsule)
	}

	sealHdr, err := VerifyFaris(sealBytes, manifestBytes, pinnedSealKeys, nowUTC)
	if err != nil {
		return parsedCapsule{}, err
	}

	if err := validateCaseInsensitiveUniqueJSON(manifestBytes); err != nil {
		return parsedCapsule{}, fmt.Errorf("%w: invalid manifest.json: %v", ErrTamperedCapsule, err)
	}
	var manifest CapsuleManifest
	dec := json.NewDecoder(bytes.NewReader(manifestBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return parsedCapsule{}, fmt.Errorf("%w: decode manifest.json: %v", ErrTamperedCapsule, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return parsedCapsule{}, fmt.Errorf("%w: trailing tokens in manifest.json", ErrTamperedCapsule)
	}
	if manifest.Schema != speculumCapsuleSchema {
		return parsedCapsule{}, fmt.Errorf("%w: unsupported capsule manifest schema %q", ErrTamperedCapsule, manifest.Schema)
	}
	if _, err := validateVerdict(manifest.Verdict); err != nil || manifest.Verdict == "" {
		return parsedCapsule{}, fmt.Errorf("%w: invalid capsule verdict %q", ErrTamperedCapsule, manifest.Verdict)
	}

	var redactions *RedactionsFile
	if redBytes, hasRed := files["disclosure/redactions.json"]; hasRed {
		if err := validateCaseInsensitiveUniqueJSON(redBytes); err != nil {
			return parsedCapsule{}, fmt.Errorf("%w: invalid disclosure/redactions.json: %v", ErrTamperedCapsule, err)
		}
		var rf RedactionsFile
		rdec := json.NewDecoder(bytes.NewReader(redBytes))
		rdec.DisallowUnknownFields()
		if err := rdec.Decode(&rf); err != nil {
			return parsedCapsule{}, fmt.Errorf("%w: decode disclosure/redactions.json: %v", ErrTamperedCapsule, err)
		}
		var extra any
		if err := rdec.Decode(&extra); err != io.EOF {
			return parsedCapsule{}, fmt.Errorf("%w: trailing tokens in disclosure/redactions.json", ErrTamperedCapsule)
		}
		if rf.Schema != speculumRedactionsSchema {
			return parsedCapsule{}, fmt.Errorf("%w: unsupported redactions schema %q", ErrTamperedCapsule, rf.Schema)
		}
		redactions = &rf
	}

	if err := verifyCapsuleTreeAndFiles(manifest, files, redactions); err != nil {
		return parsedCapsule{}, err
	}

	revocations, err := verifyCapsuleRevocations(files, revokerKeys)
	if err != nil {
		return parsedCapsule{}, err
	}

	return parsedCapsule{
		CapsuleSHA256: DigestBytes(capsuleBytes),
		Manifest:      manifest,
		SealHeader:    sealHdr,
		Files:         files,
		Redactions:    redactions,
		Revocations:   revocations,
	}, nil
}

func verifyCapsuleTreeAndFiles(manifest CapsuleManifest, files map[string][]byte, redactions *RedactionsFile) error {
	seenManifest := make(map[string]struct{}, len(manifest.Entries))
	declaredZIP := map[string]struct{}{
		"manifest.json": {},
		"seal.faris":    {},
	}
	redMap := make(map[string]RedactionEntry)
	if redactions != nil {
		for _, re := range redactions.Entries {
			if _, dup := redMap[re.Path]; dup {
				return fmt.Errorf("%w: duplicate redaction entry for %q", ErrTamperedCapsule, re.Path)
			}
			redMap[re.Path] = re
		}
	}

	sortedEntries := slices.Clone(manifest.Entries)
	slices.SortFunc(sortedEntries, func(a, b CapsuleEntry) int {
		return strings.Compare(a.Path, b.Path)
	})

	treeLines := make([]string, 0, len(sortedEntries))
	matchedRedactions := 0

	for _, e := range sortedEntries {
		if err := validateCapsuleRelPath(e.Path); err != nil {
			return err
		}
		if e.Path == "manifest.json" || e.Path == "seal.faris" {
			return fmt.Errorf("%w: manifest.entries must not contain %q", ErrTamperedCapsule, e.Path)
		}
		if _, dup := seenManifest[e.Path]; dup {
			return fmt.Errorf("%w: duplicate manifest entry %q", ErrTamperedCapsule, e.Path)
		}
		seenManifest[e.Path] = struct{}{}

		shaNorm, err := NormalizeSHA256(e.SHA256)
		if err != nil || shaNorm != e.SHA256 || e.Size < 0 {
			return fmt.Errorf("%w: invalid digest/size on manifest entry %q", ErrTamperedCapsule, e.Path)
		}
		if e.Redacted && e.Encrypted {
			return fmt.Errorf("%w: entry %q cannot be both redacted and encrypted", ErrTamperedCapsule, e.Path)
		}

		var stateToken string
		switch {
		case e.Redacted:
			stateToken = "redacted"
			if _, exists := files[e.Path]; exists {
				return fmt.Errorf("%w: redacted entry %q must not have raw bytes in capsule", ErrTamperedCapsule, e.Path)
			}
			re, ok := redMap[e.Path]
			if !ok || re.Mode != "redacted" || re.CommitmentSHA256 != e.SHA256 || re.OriginalSize != e.Size {
				return fmt.Errorf("%w: redacted entry %q missing matching disclosure/redactions.json record", ErrTamperedCapsule, e.Path)
			}
			matchedRedactions++
		case e.Encrypted:
			encSHA, err := NormalizeSHA256(e.EncryptedSHA256)
			if err != nil || encSHA != e.EncryptedSHA256 {
				return fmt.Errorf("%w: encrypted entry %q has invalid encrypted_sha256", ErrTamperedCapsule, e.Path)
			}
			if e.EncryptedPath != e.Path+".farix" {
				return fmt.Errorf("%w: encrypted entry %q must use encrypted_path %q", ErrTamperedCapsule, e.Path, e.Path+".farix")
			}
			stateToken = "encrypted:" + e.EncryptedSHA256
			if _, exists := files[e.Path]; exists {
				return fmt.Errorf("%w: encrypted entry %q must not expose plaintext in capsule", ErrTamperedCapsule, e.Path)
			}
			encBytes, exists := files[e.EncryptedPath]
			if !exists {
				return fmt.Errorf("%w: missing encrypted entry %q", ErrTamperedCapsule, e.EncryptedPath)
			}
			if len(encBytes) < len(magicFarix) || string(encBytes[:len(magicFarix)]) != magicFarix {
				return fmt.Errorf("%w: encrypted entry %q lacks .farix magic", ErrTamperedCapsule, e.EncryptedPath)
			}
			if DigestBytes(encBytes) != e.EncryptedSHA256 {
				return fmt.Errorf("%w: encrypted entry %q SHA-256 mismatch", ErrTamperedCapsule, e.EncryptedPath)
			}
			re, ok := redMap[e.Path]
			if !ok || re.Mode != "encrypted" || re.CommitmentSHA256 != e.SHA256 ||
				re.EncryptedPath != e.EncryptedPath || re.EncryptedSHA256 != e.EncryptedSHA256 || re.OriginalSize != e.Size {
				return fmt.Errorf("%w: encrypted entry %q missing matching disclosure/redactions.json record", ErrTamperedCapsule, e.Path)
			}
			declaredZIP[e.EncryptedPath] = struct{}{}
			matchedRedactions++
		default:
			stateToken = "present"
			raw, exists := files[e.Path]
			if !exists {
				return fmt.Errorf("%w: missing capsule file %q", ErrTamperedCapsule, e.Path)
			}
			if int64(len(raw)) != e.Size || DigestBytes(raw) != e.SHA256 {
				return fmt.Errorf("%w: capsule file %q SHA-256 or size mismatch", ErrTamperedCapsule, e.Path)
			}
			declaredZIP[e.Path] = struct{}{}
		}
		treeLines = append(treeLines, fmt.Sprintf("%s:%s:%d:%s", e.Path, e.SHA256, e.Size, stateToken))
	}

	if redactions != nil && matchedRedactions != len(redactions.Entries) {
		return fmt.Errorf("%w: disclosure/redactions.json contains unmatched entries", ErrTamperedCapsule)
	}
	for zipPath := range files {
		if _, ok := declaredZIP[zipPath]; !ok {
			return fmt.Errorf("%w: undeclared file %q in capsule archive", ErrTamperedCapsule, zipPath)
		}
	}

	wantTree := DigestString(speculumCapsuleTreeDomain + strings.Join(treeLines, "\n"))
	if subtle.ConstantTimeCompare([]byte(wantTree), []byte(manifest.TreeSHA256)) != 1 {
		return fmt.Errorf("%w: capsule tree_sha256 mismatch", ErrTamperedCapsule)
	}
	return nil
}

func verifyCapsuleRevocations(files map[string][]byte, revokerKeys []NexPublic) ([]VerifiedRevocation, error) {
	paths := make([]string, 0)
	for p := range files {
		if strings.HasPrefix(p, "revocations/") && strings.HasSuffix(p, ".json") {
			paths = append(paths, p)
		}
	}
	slices.Sort(paths)
	if len(paths) == 0 {
		return nil, nil
	}
	out := make([]VerifiedRevocation, 0, len(paths))
	for _, p := range paths {
		raw := files[p]
		if err := validateCaseInsensitiveUniqueJSON(raw); err != nil {
			return nil, fmt.Errorf("%w: invalid revocation JSON %s: %v", ErrTamperedCapsule, p, err)
		}
		var rec RevocationRecord
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil {
			return nil, fmt.Errorf("%w: decode revocation %s: %v", ErrTamperedCapsule, p, err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, fmt.Errorf("%w: trailing bytes in revocation %s", ErrTamperedCapsule, p)
		}
		vr, err := VerifyRevocationRecord(rec, revokerKeys)
		if err != nil {
			return nil, fmt.Errorf("%w (%s)", err, p)
		}
		out = append(out, vr)
	}
	return out, nil
}

func validateCapsuleRelPath(p string) error {
	if p == "" || strings.ContainsRune(p, 0) || strings.Contains(p, "\\") || strings.HasPrefix(p, "/") {
		return fmt.Errorf("%w: unsafe capsule path %q", ErrTamperedCapsule, p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: invalid capsule path segment in %q", ErrTamperedCapsule, p)
		}
	}
	return nil
}

func validateCaseInsensitiveUniqueJSON(data []byte) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("%w: invalid UTF-8 in JSON payload", ErrInvalidInput)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return fmt.Errorf("%w: expected JSON object", ErrInvalidInput)
	}
	if err := checkUniqueObjectKeys(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: unexpected trailing JSON data", ErrInvalidInput)
	}
	return nil
}

func checkUniqueObjectKeys(dec *json.Decoder) error {
	seen := make(map[string]struct{})
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("%w: expected object key", ErrInvalidInput)
		}
		lower := strings.ToLower(key)
		if _, dup := seen[lower]; dup {
			return fmt.Errorf("%w: duplicate or case-variant JSON key %q", ErrInvalidInput, key)
		}
		seen[lower] = struct{}{}
		if err := checkUniqueValue(dec); err != nil {
			return err
		}
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return fmt.Errorf("%w: expected closing '}'", ErrInvalidInput)
	}
	return nil
}

func checkUniqueValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		return checkUniqueObjectKeys(dec)
	case '[':
		for dec.More() {
			if err := checkUniqueValue(dec); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
			return fmt.Errorf("%w: expected closing ']'", ErrInvalidInput)
		}
		return nil
	default:
		return fmt.Errorf("%w: unexpected JSON delimiter %q", ErrInvalidInput, delim)
	}
}

func parseCanonicalUTC(ts string) (time.Time, error) {
	if !strings.HasSuffix(ts, "Z") {
		return time.Time{}, errors.New("timestamp must end with 'Z'")
	}
	parsed, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return time.Time{}, err
	}
	if parsed.UTC().Format(time.RFC3339Nano) != ts {
		return time.Time{}, errors.New("timestamp must use canonical UTC RFC3339Nano")
	}
	return parsed.UTC(), nil
}

func allZeroBytes(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

func isValidNexID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func isValidNexPacketKind(k string) bool {
	switch k {
	case "work", "review", "audit", "artifact", "bundle", "repl_log", "transcript", "release", "audio":
		return true
	default:
		return false
	}
}
