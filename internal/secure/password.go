package secure

import (
	"errors"
	"regexp"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// Cost alone accepts truncated digests, unknown minor versions and trailing data.
var adminBcrypt = regexp.MustCompile(`^\$2[aby]?\$[0-9]{2}\$[./A-Za-z0-9]{53}$`)

func validAdminHash(value string) bool {
	if !adminBcrypt.MatchString(value) {
		return false
	}
	cost, err := bcrypt.Cost([]byte(value))
	return err == nil && cost >= bcrypt.DefaultCost && cost <= 16
}

// AdminHash accepts a bcrypt hash or migrates a validated legacy plaintext.
// A malformed hash is never reinterpreted as a plaintext password.
func AdminHash(value string) ([]byte, error) {
	return AdminHashWithExisting(value, "")
}

// AdminHashWithExisting reuses an acceptable hash only for the same password.
func AdminHashWithExisting(value, existing string) ([]byte, error) {
	if strings.HasPrefix(value, "$2") {
		if !validAdminHash(value) {
			return nil, errors.New("invalid admin bcrypt hash")
		}
		return []byte(value), nil
	}
	if len(value) < 16 || len(value) > 72 || value != strings.TrimSpace(value) || strings.ContainsAny(value, "\r\n\x00") {
		return nil, errors.New("admin password must be 16–72 UTF-8 bytes without surrounding whitespace")
	}
	if validAdminHash(existing) && bcrypt.CompareHashAndPassword([]byte(existing), []byte(value)) == nil {
		return []byte(existing), nil
	}
	return bcrypt.GenerateFromPassword([]byte(value), bcrypt.DefaultCost)
}
