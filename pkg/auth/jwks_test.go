package auth

import (
	"strings"
	"testing"
	"time"

	"hanzo.ai/authz"
)

func TestVerifyHappy(t *testing.T) {
	priv := newKey(t)
	srv := akpServer(t, authz.PublicJWK("k1", priv.PublicKey()))
	v := newVerifier(t, srv.URL)
	tok := signMLDSA(t, priv, "k1", map[string]any{
		"sub":   "u1",
		"email": "z@hanzo.ai",
		"iss":   testIssuer,
		"aud":   testAudience,
		"exp":   time.Now().Add(time.Hour).Unix(),
	})
	c, err := v.Verify(tok)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "u1" || c.Email != "z@hanzo.ai" {
		t.Fatalf("claims=%+v", c)
	}
}

func TestVerifyExpired(t *testing.T) {
	priv := newKey(t)
	srv := akpServer(t, authz.PublicJWK("k1", priv.PublicKey()))
	v := newVerifier(t, srv.URL)
	tok := signMLDSA(t, priv, "k1", map[string]any{
		"sub": "u1",
		"iss": testIssuer,
		"aud": testAudience,
		"exp": time.Now().Add(-time.Minute).Unix(),
	})
	_, err := v.Verify(tok)
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expired, got %v", err)
	}
}

func TestVerifyTamperedSig(t *testing.T) {
	priv := newKey(t)
	srv := akpServer(t, authz.PublicJWK("k1", priv.PublicKey()))
	v := newVerifier(t, srv.URL)
	tok := signMLDSA(t, priv, "k1", map[string]any{"sub": "u1", "iss": testIssuer, "aud": testAudience, "exp": time.Now().Add(time.Hour).Unix()})
	// flip a byte in the signature segment
	parts := strings.Split(tok, ".")
	sigBytes, _ := b64.DecodeString(parts[2])
	sigBytes[0] ^= 0xFF
	parts[2] = b64.EncodeToString(sigBytes)
	tampered := strings.Join(parts, ".")
	_, err := v.Verify(tampered)
	if err == nil {
		t.Fatal("expected sig error")
	}
}

func TestVerifyUnknownKid(t *testing.T) {
	priv := newKey(t)
	srv := akpServer(t, authz.PublicJWK("k1", priv.PublicKey()))
	v := newVerifier(t, srv.URL)
	tok := signMLDSA(t, priv, "k2", map[string]any{"sub": "u1", "iss": testIssuer, "aud": testAudience, "exp": time.Now().Add(time.Hour).Unix()})
	_, err := v.Verify(tok)
	if err == nil {
		t.Fatal("expected unknown key")
	}
}

func TestVerifyRejectsHS256(t *testing.T) {
	v := newVerifier(t, "http://127.0.0.1:0")
	// minimal HS256 token shell — should be rejected on alg before fetch.
	header := b64.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := b64.EncodeToString([]byte(`{"sub":"x"}`))
	sig := b64.EncodeToString([]byte("sig"))
	_, err := v.Verify(header + "." + payload + "." + sig)
	if err == nil {
		t.Fatal("expected alg rejection")
	}
}
