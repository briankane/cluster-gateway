package v1alpha1

import "crypto/sha256"

// CredentialSHA256 is what CredentialRequest.refused_sha256 holds for a credential: the hash of its token, or of
// its certificate when it has no token.
func CredentialSHA256(token string, certPEM []byte) []byte {
	b := certPEM
	if token != "" {
		b = []byte(token)
	}
	h := sha256.Sum256(b)
	return h[:]
}
