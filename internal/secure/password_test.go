package secure

import (
	"bytes"
	"golang.org/x/crypto/bcrypt"
	"strings"
	"testing"
)

func TestAdminHashMigration(t *testing.T) {
	password := "synthetic admin password"
	hash, err := AdminHash(password)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(hash, []byte(password)) || bcrypt.CompareHashAndPassword(hash, []byte(password)) != nil {
		t.Fatal("password not hashed")
	}
	same, err := AdminHash(string(hash))
	if err != nil || !bytes.Equal(hash, same) {
		t.Fatal("hash changed on redeploy", err)
	}
	for _, bad := range []string{"short", strings.Repeat("я", 40), " " + password, "$2b$broken"} {
		if _, err := AdminHash(bad); err == nil {
			t.Fatal("invalid admin credential accepted")
		}
	}
}

func TestAdminHashRejectsMalformedBcrypt(t *testing.T) {
	hash, err := AdminHash(Token())
	if err != nil {
		t.Fatal(err)
	}
	s := string(hash)
	for _, bad := range []string{
		s[:59], s + "x", s[:2] + "z" + s[3:], s[:6] + "!" + s[7:],
		s[:7] + "!" + s[8:], s[:59] + "!", s[:4] + "09" + s[6:], s[:4] + "31" + s[6:],
	} {
		if _, err := AdminHash(bad); err == nil {
			t.Fatal("invalid bcrypt hash accepted")
		}
	}
}

func TestAdminHashReusePolicy(t *testing.T) {
	password := Token()
	for _, cost := range []int{bcrypt.MinCost, bcrypt.DefaultCost + 1} {
		stored, err := bcrypt.GenerateFromPassword([]byte(password), cost)
		if err != nil {
			t.Fatal(err)
		}
		got, err := AdminHashWithExisting(password, string(stored))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(got, stored) != (cost >= bcrypt.DefaultCost) {
			t.Fatal("wrong reuse decision for cost", cost)
		}
		if bcrypt.CompareHashAndPassword(got, []byte(password)) != nil {
			t.Fatal("reconciled hash does not authenticate")
		}
	}
}
