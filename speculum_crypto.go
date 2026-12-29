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

	"github.com/WillBeebe/vestigium/internal/fariseal"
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

func evalSealStatus(res fariseal.SealStatusOutcome, err error) error {
	if err != nil {
		return fmt.Errorf("%w: %v", ErrTamperedCapsule, err)
	}
	if !res.Ok {
		return mapFariReasonErr(res.Reason, res.Message)
	}
	return nil
}

func nexPacketSignatureMsg(pkt NexSignedPacket) ([]byte, []byte, bool) {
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
		return nil, nil, false
	}
	msg := make([]byte, 0, len(nexPacketSigDomain)+len(body))
	msg = append(msg, nexPacketSigDomain...)
	msg = append(msg, body...)
	return body, msg, true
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
	var matched NexPublic
	var matchedID string
	found := false
	for _, k := range pinnedKeys {
		if err := k.Validate(); err != nil {
			continue
		}
		if k.ID() == rec.IssuerPublic.ID() && k.equalKeys(rec.IssuerPublic) {
			matched = k
			matchedID = k.ID()
			found = true
			break
		}
	}
	pktPayloadSHA := DigestBytes(rec.Proof.PayloadBytes)
	body, msg, msgOK := nexPacketSignatureMsg(rec.Proof)
	sigOK := found && msgOK && len(rec.Proof.Signature) == ed25519.SignatureSize && ed25519.Verify(matched.Signing, msg, rec.Proof.Signature)
	var wantGenesis string
	if found && len(rec.Proof.PayloadSHA256) >= 16 {
		wantStreamID := "speculum/revocation/v1/" + rec.Proof.PayloadSHA256[:16]
		wantGenesis, _ = nexPacketGenesisHash(wantStreamID, "audit", matchedID)
	}
	var verifiedPayload RevocationPayload
	payloadMatches := false
	if validateCaseInsensitiveUniqueJSON(rec.Proof.PayloadBytes) == nil {
		dec := json.NewDecoder(bytes.NewReader(rec.Proof.PayloadBytes))
		dec.DisallowUnknownFields()
		if dec.Decode(&verifiedPayload) == nil {
			var trailing any
			if dec.Decode(&trailing) == io.EOF && verifiedPayload == rec.Payload {
				payloadMatches = true
			}
		}
	}
	res, err := fariseal.TryValidateRevocationRecord(fariseal.RevocationCheckInput{
		Schema:                 rec.Schema,
		PayloadSchema:          rec.Payload.Schema,
		TargetKind:             rec.Payload.TargetKind,
		TargetValue:            rec.Payload.TargetValue,
		Reason:                 rec.Payload.Reason,
		EffectiveAtUtc:         rec.Payload.EffectiveAtUTC,
		IssuerId:               rec.Payload.IssuerID,
		MatchedIssuerId:        matchedID,
		PinnedKeysCount:        int64(len(pinnedKeys)),
		IssuerMatched:          found,
		PktVersion:             int64(rec.Proof.Version),
		PktStreamId:            rec.Proof.StreamID,
		PktKind:                rec.Proof.Kind,
		PktSeq:                 rec.Proof.Seq,
		PktTotalPackets:        rec.Proof.TotalPackets,
		PktPrevHash:            rec.Proof.PrevPacketHash,
		PktPayloadSha256:       rec.Proof.PayloadSHA256,
		PktPayloadSha256Actual: pktPayloadSHA,
		PktPayloadLen:          int64(len(rec.Proof.PayloadBytes)),
		PktAuthorId:            rec.Proof.AuthorID,
		PktCreatedAtUtc:        rec.Proof.CreatedAtUTC,
		PktSigLen:              int64(len(rec.Proof.Signature)),
		PktSigOk:               sigOK,
		WantGenesisHash:        wantGenesis,
		PayloadMatchesVerified: payloadMatches,
	})
	if err := evalSealStatus(res, err); err != nil {
		return VerifiedRevocation{}, err
	}
	effectiveAt, err := parseCanonicalUTC(rec.Payload.EffectiveAtUTC)
	if err != nil {
		return VerifiedRevocation{}, fmt.Errorf("%w: revocation effective_at_utc: %v", ErrInvalidInput, err)
	}
	if _, err := parseCanonicalUTC(rec.Proof.CreatedAtUTC); err != nil {
		return VerifiedRevocation{}, fmt.Errorf("%w: invalid packet created_at_utc: %v", ErrInvalidSignature, err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte(nexPacketHashDomain))
	_, _ = h.Write(body)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(rec.Proof.Signature)
	return VerifiedRevocation{
		Payload:     verifiedPayload,
		EffectiveAt: effectiveAt,
		PacketHash:  hex.EncodeToString(h.Sum(nil)),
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
	const minFarisLen = 8 + 2 + 2 + 4 + 8 + 64 + 32
	if len(pinnedKeys) == 0 || len(farisBytes) < minFarisLen || len(farisBytes) > maxFarisFileBytes {
		res, err := fariseal.TryValidateFarisFraming(int64(len(farisBytes)), false, 0, 0, 0, 0, false, false, int64(len(pinnedKeys)))
		return FarisSignedHeader{}, evalSealStatus(res, err)
	}
	magicOK := string(farisBytes[:8]) == magicFaris
	flags := binary.BigEndian.Uint16(farisBytes[8:10])
	reserved := binary.BigEndian.Uint16(farisBytes[10:12])
	headerLen := binary.BigEndian.Uint32(farisBytes[12:16])
	if !magicOK || reserved != 0 || (flags != farisFlagEmbedded && flags != farisFlagDetached) ||
		headerLen == 0 || headerLen > maxFarisHeaderBytes || int(headerLen)+minFarisLen > len(farisBytes) {
		res, err := fariseal.TryValidateFarisFraming(int64(len(farisBytes)), magicOK, uint64(flags), uint64(reserved), uint64(headerLen), 0, false, false, int64(len(pinnedKeys)))
		return FarisSignedHeader{}, evalSealStatus(res, err)
	}
	headerBytes := farisBytes[16 : 16+int(headerLen)]
	pos := 16 + int(headerLen)
	payloadLen := binary.BigEndian.Uint64(farisBytes[pos : pos+8])
	pos += 8
	expectedTotal := uint64(pos) + payloadLen + 64 + 32
	if (flags == farisFlagDetached && payloadLen != 0) || payloadLen > maxFarisFileBytes || expectedTotal != uint64(len(farisBytes)) {
		res, err := fariseal.TryValidateFarisFraming(int64(len(farisBytes)), magicOK, uint64(flags), uint64(reserved), uint64(headerLen), payloadLen, false, false, int64(len(pinnedKeys)))
		return FarisSignedHeader{}, evalSealStatus(res, err)
	}
	embeddedPayload := farisBytes[pos : pos+int(payloadLen)]
	pos += int(payloadLen)
	sig := farisBytes[pos : pos+64]
	pos += 64
	footer := farisBytes[pos : pos+32]

	sum := sha256.Sum256(farisBytes[:len(farisBytes)-32])
	footerMatch := subtle.ConstantTimeCompare(sum[:], footer) == 1
	if !footerMatch {
		res, err := fariseal.TryValidateFarisFraming(int64(len(farisBytes)), magicOK, uint64(flags), uint64(reserved), uint64(headerLen), payloadLen, false, false, int64(len(pinnedKeys)))
		return FarisSignedHeader{}, evalSealStatus(res, err)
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
	canonHdrMatch := bytes.Equal(headerBytes, canonEscaped) || bytes.Equal(headerBytes, canonUnescaped)
	if fres, err := fariseal.TryValidateFarisFraming(int64(len(farisBytes)), magicOK, uint64(flags), uint64(reserved), uint64(headerLen), payloadLen, footerMatch, canonHdrMatch, int64(len(pinnedKeys))); err != nil || !fres.Ok {
		return FarisSignedHeader{}, evalSealStatus(fres, err)
	}

	createdAt, createdErr := parseCanonicalUTC(hdr.CreatedAtUTC)
	var retInput fariseal.RetentionPolicyInput
	if hdr.Retention != nil {
		retInput.Present = true
		retInput.Mode = hdr.Retention.Mode
		retInput.MinRetainUntilUtc = hdr.Retention.MinRetainUntilUTC
		retInput.MaxRetainUntilUtc = hdr.Retention.MaxRetainUntilUTC
		retInput.DeleteAfterExpiry = hdr.Retention.DeleteAfterExpiry
		if hdr.Retention.MinRetainUntilUTC != "" {
			if mt, err := parseCanonicalUTC(hdr.Retention.MinRetainUntilUTC); err == nil {
				retInput.MinSec, retInput.MinNsec, retInput.MinZero = mt.Unix(), int64(mt.Nanosecond()), mt.IsZero()
			} else {
				retInput.MinZero = true
			}
		} else {
			retInput.MinZero = true
		}
		if hdr.Retention.MaxRetainUntilUTC != "" {
			if mt, err := parseCanonicalUTC(hdr.Retention.MaxRetainUntilUTC); err == nil {
				retInput.MaxSec, retInput.MaxNsec, retInput.MaxZero = mt.Unix(), int64(mt.Nanosecond()), mt.IsZero()
			} else {
				retInput.MaxZero = true
			}
		} else {
			retInput.MaxZero = true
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

	sigVerified := false
	if found && hdr.ContentSize >= 0 {
		if contentHashRaw, err := hex.DecodeString(hdr.ContentSHA256); err == nil && len(contentHashRaw) == sha256.Size && hdr.ContentSHA256 == hex.EncodeToString(contentHashRaw) {
			sigInput := make([]byte, 0, len(farisSigningDom)+2+4+len(headerBytes)+8+32)
			sigInput = append(sigInput, farisSigningDom...)
			sigInput = binary.BigEndian.AppendUint16(sigInput, flags)
			sigInput = binary.BigEndian.AppendUint32(sigInput, headerLen)
			sigInput = append(sigInput, headerBytes...)
			sigInput = binary.BigEndian.AppendUint64(sigInput, uint64(hdr.ContentSize))
			sigInput = append(sigInput, contentHashRaw...)
			sigVerified = ed25519.Verify(matched.Signing, sigInput, sig)
		}
	}

	mismatchEmbedded := false
	targetPayload := expectedPayload
	if flags == farisFlagEmbedded {
		if expectedPayload != nil && !bytes.Equal(embeddedPayload, expectedPayload) {
			mismatchEmbedded = true
		}
		targetPayload = embeddedPayload
	}

	var expiresAt time.Time
	var expErr error
	if hdr.ExpiresAtUTC != "" {
		expiresAt, expErr = parseCanonicalUTC(hdr.ExpiresAtUTC)
	}

	hres, herr := fariseal.TryValidateFarisHeader(fariseal.FarisHeaderInput{
		Schema:              hdr.Schema,
		SignerId:            hdr.SignerID,
		SignerEd25519Sha256: hdr.SignerEd25519SHA256,
		ContentKind:         hdr.ContentKind,
		ContentSha256:       hdr.ContentSHA256,
		ContentSize:         hdr.ContentSize,
		CreatedAtUtc:        hdr.CreatedAtUTC,
		ExpiresAtUtc:        hdr.ExpiresAtUTC,
		LabelsCount:         int64(len(hdr.Labels)),
		Retention:           retInput,
		CreatedSec:          createdAt.Unix(),
		CreatedNsec:         int64(createdAt.Nanosecond()),
		CreatedZero:         createdErr != nil || createdAt.IsZero(),
		ExpiresSec:          expiresAt.Unix(),
		ExpiresNsec:         int64(expiresAt.Nanosecond()),
		ExpiresZero:         expErr != nil || expiresAt.IsZero(),
		NowSec:              nowUTC.Unix(),
		NowNsec:             int64(nowUTC.Nanosecond()),
		NowZero:             nowUTC.IsZero(),
		PinnedMatch:         found,
		PayloadSha256Actual: DigestBytes(targetPayload),
		PayloadLenActual:    int64(len(targetPayload)),
		SigVerified:         sigVerified,
	})
	if herr != nil {
		return FarisSignedHeader{}, fmt.Errorf("%w: %v", ErrTamperedCapsule, herr)
	}
	if mismatchEmbedded && (hres.Ok || hres.Reason == "expired") {
		return FarisSignedHeader{}, fmt.Errorf("%w: embedded .faris payload does not match target bytes", ErrTamperedCapsule)
	}
	if err := evalSealStatus(hres, nil); err != nil {
		return FarisSignedHeader{}, err
	}
	return hdr, nil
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
	entries := make([]fariseal.CapsuleEntryInput, 0, len(manifest.Entries))
	for _, e := range manifest.Entries {
		ce := fariseal.CapsuleEntryInput{
			Path:            e.Path,
			Sha256:          e.SHA256,
			Size:            e.Size,
			MediaType:       e.MediaType,
			Classification:  e.Classification,
			Encrypted:       e.Encrypted,
			EncryptedPath:   e.EncryptedPath,
			EncryptedSha256: e.EncryptedSHA256,
			Redacted:        e.Redacted,
		}
		if raw, ok := files[e.Path]; ok {
			ce.RawExists = true
			ce.RawSize = int64(len(raw))
			ce.RawSha256 = DigestBytes(raw)
		}
		if e.EncryptedPath != "" {
			if enc, ok := files[e.EncryptedPath]; ok {
				ce.EncExists = true
				ce.EncHasFarixMagic = len(enc) >= len(magicFarix) && string(enc[:len(magicFarix)]) == magicFarix
				ce.EncSha256Actual = DigestBytes(enc)
			}
		}
		entries = append(entries, ce)
	}
	var reds []fariseal.RedactionRecordInput
	var redSchema string
	if redactions != nil {
		redSchema = redactions.Schema
		for _, re := range redactions.Entries {
			reds = append(reds, fariseal.RedactionRecordInput{
				Path:             re.Path,
				OriginalSize:     re.OriginalSize,
				CommitmentSha256: re.CommitmentSHA256,
				Salted:           re.Salted,
				SaltHex:          re.SaltHex,
				Mode:             re.Mode,
				EncryptedPath:    re.EncryptedPath,
				EncryptedSha256:  re.EncryptedSHA256,
				Reason:           re.Reason,
			})
		}
	}
	zipPaths := make([]string, 0, len(files))
	for zp := range files {
		zipPaths = append(zipPaths, zp)
	}
	slices.Sort(zipPaths)
	res, err := fariseal.TryVerifyCapsuleManifestAndTree(fariseal.CapsuleVerifyInput{
		ManifestSchema:    manifest.Schema,
		Verdict:           manifest.Verdict,
		RedactionsPresent: redactions != nil,
		RedactionsSchema:  redSchema,
		Entries:           entries,
		Redactions:        reds,
		ZipPaths:          zipPaths,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrTamperedCapsule, err)
	}
	if !res.Ok {
		return mapFariReasonErr(res.Reason, res.Message)
	}
	wantTree := DigestString(speculumCapsuleTreeDomain + res.TreePreimage)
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
	res, err := fariseal.TryValidateCapsuleRelPath(p)
	return evalSealStatus(res, err)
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
	ok, err := fariseal.TryIsCanonicalUtc(ts)
	if err != nil {
		return time.Time{}, err
	}
	if !ok {
		return time.Time{}, errors.New("timestamp must use canonical UTC RFC3339Nano")
	}
	parsed, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return time.Time{}, err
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
