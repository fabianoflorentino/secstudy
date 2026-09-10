// VULNERABILITY #10 - Insecure Design / Timing Attack (CWE-208):
// Using standard equality comparison (==) for security-sensitive
// comparisons (like document ownership) leaks timing information.
package timing

import "crypto/subtle"

// CompareDocumentOwner checks if a user owns a document.
//
// VULNERABILITY #10: Uses standard == comparison which is NOT
// constant-time. The comparison short-circuits on the first
// differing byte, leaking timing information.
func CompareDocumentOwner(docOwnerID, userID int) bool {
	return docOwnerID == userID
}

// CompareDocumentOwnerSafe is the SECURE version using constant-time comparison.
func CompareDocumentOwnerSafe(docOwnerID, userID int) bool {
	return subtle.ConstantTimeEq(int32(docOwnerID), int32(userID)) == 1
}

// CompareToken compares two tokens in a timing-safe manner.
func CompareToken(token1, token2 string) bool {
	return subtle.ConstantTimeCompare([]byte(token1), []byte(token2)) == 1
}
