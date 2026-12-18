package config

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"time"
)

// CosignerList is the cosigner list published at
// https://www.gstatic.com/mtcs/cosigners/v1/cosigners.json, following the
// schema at https://www.gstatic.com/mtcs/cosigners/v1/cosigners_schema.json.
type CosignerList struct {
	// Timestamp is from cosigners_schema.json:
	// Freshness timestamp
	//
	// Last time this list was checked for freshness, regardless of whether it
	// needed updates at that time.
	Timestamp time.Time `json:"timestamp"`
	// Version is from cosigners_schema.json:
	// Signer set version
	//
	// Contents version. This will be incremented whenever the contents change.
	Version string `json:"version"`
	// Operators is from cosigners_schema.json:
	// Cosigner operators
	//
	// List of all known operators.
	Operators []Operator `json:"operators"`
	// Issuers is from cosigners_schema.json:
	// Issuer cosigners
	//
	// List of all issuer logs for MTC CAs recognized by Chrome.
	Issuers []Issuer `json:"issuers"`
	// Mirrors is from cosigners_schema.json:
	// Mirroring cosigners
	//
	// List of all mirrors accepted (or under evaluation) by Chrome.
	Mirrors []Mirror `json:"mirrors"`
}

type Operator struct {
	// Name is from cosigners_schema.json:
	// Cosigner operator's organization name
	//
	// Name of this cosigner operator.
	Name string `json:"name"`
	// Email is from cosigners_schema.json:
	// Cosigner operator email addresses
	//
	// Email addresses the operator can be contacted at.
	Email []string `json:"email"`
}

// State is a cosigner's inclusion state from Chrome's perspective.
type State string

const (
	StateCandidate State = "CANDIDATE"
	StateQualified State = "QUALIFIED"
	StateUsable    State = "USABLE"
	StateFrozen    State = "FROZEN"
	StateRemoved   State = "REMOVED"
)

// CosignerType is whether a cosigner is a mirror or an issuer log.
type CosignerType string

const (
	CosignerTypeIssuer CosignerType = "ISSUER"
	CosignerTypeMirror CosignerType = "MIRROR"
)

// Realm is a log's authentication realm.
type Realm string

const (
	RealmUntrustedValidationOnly Realm = "UNTRUSTED_VALIDATION_ONLY"
	RealmPubliclyTrusted         Realm = "PUBLICLY_TRUSTED"
)

// SpecVersion is a version of the draft-ietf-plants-merkle-tree-certs
// specification.
type SpecVersion string

const (
	SpecVersionDraft05 SpecVersion = "DRAFT05"
	SpecVersionDraft07 SpecVersion = "DRAFT07"
)

type StateChange struct {
	// State is from cosigners_schema.json:
	// Cosigner inclusion state
	//
	// The state of the cosigner from Chrome's perspective
	State State `json:"state"`
	// StateStart is from cosigners_schema.json:
	// State start timestamp
	//
	// The time at which the cosigner entered this state.
	StateStart time.Time `json:"state_start"`
	// FinalSerial is from cosigners_schema.json:
	// Final serial number (inclusive)
	//
	// For issuers entering the FROZEN state, the inclusive upper bound on valid
	// MTC serial numbers at the time the issuer was frozen (the serial number of
	// the final valid log entry, encoded as (log_number << 48) | tree_index).
	// Log entries with a serial number less than or equal to this value were
	// issued before the freeze.
	FinalSerial uint64 `json:"final_serial"`
}

type OperatorChange struct {
	// Name is from cosigners_schema.json:
	// Name of the cosigner operator
	//
	// Name of the operator running the cosigner during the time period beginning
	// at operator_start.
	Name string `json:"name"`
	// OperatorStart is from cosigners_schema.json:
	// Operator start timestamp
	//
	// The time at which the operator started operating this cosigner.
	OperatorStart time.Time `json:"operator_start"`
}

// Signer holds the fields common to issuers and mirrors.
type Signer struct {
	// FriendlyName is from cosigners_schema.json:
	// Human-readable friendly name of the cosigner
	//
	// A human-readable name for the cosigner, including the operator's name
	// (e.g. "Example Test CA 1").
	FriendlyName string `json:"friendly_name"`
	// BaseID is from cosigners_schema.json:
	// Cosigner ID
	//
	// Cosigner ID, as a relative OID in ASCII format (e.g. 1.2.3.4). The
	// cosigner's name, which labels its signatures on checkpoints, is
	// oid/1.3.6.1.4.1.<base_id>. For issuers, this is also the CA ID, and
	// issuance log N has the origin oid/1.3.6.1.4.1.<base_id>.0.<N>.
	BaseID string `json:"base_id"`
	// StateHistory is from cosigners_schema.json:
	// State history
	//
	// History of state changes for this cosigner, in reverse chronological order
	// (with current state first).
	StateHistory []StateChange `json:"state_history"`
	// OperatorHistory is from cosigners_schema.json:
	// Operator history
	//
	// Operators that have operated this cosigner, in reverse chronological order
	// (with current operator first).
	OperatorHistory []OperatorChange `json:"operator_history"`
	// BaseURL is from cosigners_schema.json:
	// Monitoring URL prefix
	//
	// Read-API URL prefix. Issuers serve log N at <base_url>/<N>
	// (c2sp.org/mtc-tlog); mirrors serve mirrored logs at <base_url>/<hex
	// SHA-256 of origin> (c2sp.org/tlog-mirror).
	BaseURL string `json:"base_url"`
	// Type is from cosigners_schema.json:
	// Cosigner type
	//
	// Whether the cosigner is a mirror or an issuer log.
	Type CosignerType `json:"type"`
	// Realm is from cosigners_schema.json:
	// Authentication realm
	//
	// Log's authentication realm. Only PUBLICLY_TRUSTED logs are trusted by
	// default in Chrome.
	Realm Realm `json:"realm"`
	// KeySHA256 is from cosigners_schema.json:
	// SHA256 hash of the cosigner's key
	//
	// SHA-256 hash of the cosigner's DER-encoded SubjectPublicKeyInfo (SPKI), as
	// a 64-character lower-case hex string.
	KeySHA256 string `json:"key_sha256"`
	// SpecVersion is from cosigners_schema.json:
	// MTC specification version
	//
	// Version of the draft-ietf-plants-merkle-tree-certs specification
	// implemented by this cosigner.
	SpecVersion SpecVersion `json:"spec_version"`
}

// Issuer is an issuance log for an MTC CA.
type Issuer struct {
	Signer
	// MaxCertLifetimeSeconds is from cosigners_schema.json:
	// Maximum certificate lifetime in seconds
	//
	// Maximum lifetime of certificates issued by this CA. Only applicable to
	// issuers.
	MaxCertLifetimeSeconds uint64 `json:"max_cert_lifetime_seconds"`
	// MinLogNumber is from cosigners_schema.json:
	// Minimum log number
	//
	// For issuers, the minimum log number Chrome recognizes as still valid.
	MinLogNumber uint64 `json:"min_log_number"`
	// SafeToPruneBefore is from cosigners_schema.json:
	// Safe-to-prune-before serial number
	//
	// For issuers, log entries with a serial number strictly less than this
	// value may be pruned, subject to policy retention minimums.
	SafeToPruneBefore uint64 `json:"safe_to_prune_before"`
}

// Mirror is a mirroring cosigner.
type Mirror struct {
	Signer
	// SubmissionPrefix is from cosigners_schema.json:
	// Submission URL prefix
	//
	// Mirrors only. Submission URL prefix per c2sp.org/tlog-mirror; append
	// endpoint paths such as /add-checkpoint. May match base_url.
	SubmissionPrefix string `json:"submission_prefix"`
}

// ParseCosignerList parses a cosigners.json document.
func ParseCosignerList(data []byte) (*CosignerList, error) {
	var list CosignerList
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	return &list, nil
}

// ParseCosignerKeys parses a PEM file of cosigner public keys, like in
// https://www.gstatic.com/mtcs/cosigners/v1/cosigners.pem.
// The map keys will match the cosigner list's Signer.KeySHA256
func ParseCosignerKeys(data []byte) (map[string]crypto.PublicKey, error) {
	keys := make(map[string]crypto.PublicKey)
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("unexpected PEM block type %q", block.Type)
		}
		sum := sha256.Sum256(block.Bytes)
		id := hex.EncodeToString(sum[:])
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing key %s: %w", id, err)
		}
		if _, ok := keys[id]; ok {
			return nil, fmt.Errorf("duplicate key %s", id)
		}
		keys[id] = key
	}
	return keys, nil
}
