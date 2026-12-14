package ownerproof

import (
	"crypto/mldsa"
	"encoding/base64"
	"regexp"
)

var fingerprint = regexp.MustCompile("^[0-9a-f]{64}$")

func validDigest(value string) bool { return fingerprint.MatchString(value) }
func canonicalKey(s string) ([]byte, bool) {
	v, err := base64.StdEncoding.DecodeString(s)
	return v, err == nil && base64.StdEncoding.EncodeToString(v) == s
}

// Verify checks an ML-DSA-65 signature with the protocol's canonical encoding.
func Verify(signKey string, message []byte, sig string) bool {
	if len(signKey) != 2604 || len(sig) != 4412 {
		return false
	}
	b, ok := canonicalKey(signKey)
	if !ok {
		return false
	}
	k, e := mldsa.NewPublicKey(mldsa.MLDSA65(), b)
	if e != nil {
		return false
	}
	s, ok := canonicalKey(sig)
	return ok && len(s) == mldsa.MLDSA65().SignatureSize() && mldsa.Verify(k, message, s, nil) == nil
}

// KeyID returns a fingerprint or the empty string for an invalid key.
func KeyID(key string) string {
	if len(key) != 2604 {
		return ""
	}
	raw, ok := canonicalKey(key)
	if !ok || len(raw) != 1952 {
		return ""
	}
	return ownerHash(raw)
}
