package auth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hanzo.ai/authz"
)

var b64 = base64.RawURLEncoding

const (
	testIssuer   = "https://hanzo.id"
	testAudience = "extract-test"
)

func newVerifier(t *testing.T, jwksURL string) *Verifier {
	t.Helper()
	v, err := New(jwksURL, testIssuer, testAudience)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func akpServer(t *testing.T, keys ...authz.JWK) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	sk, err := authz.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func jws(t *testing.T, header, payload map[string]any, sig func(signing string) []byte) string {
	t.Helper()
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(payload)
	signing := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	return signing + "." + b64.EncodeToString(sig(signing))
}

// signMLDSA signs claims under kid the way IAM does.
func signMLDSA(t *testing.T, sk *mldsa.PrivateKey, kid string, c map[string]any) string {
	t.Helper()
	return jws(t, hdr(authz.AlgMLDSA65, kid), c, mldsaSig(t, sk))
}

func mldsaSig(t *testing.T, sk *mldsa.PrivateKey) func(string) []byte {
	return func(signing string) []byte {
		sig, err := sk.Sign(nil, []byte(signing), nil)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
}

func hdr(alg, kid string) map[string]any {
	h := map[string]any{"alg": alg, "typ": "JWT"}
	if kid != "" {
		h["kid"] = kid
	}
	return h
}

func claims() map[string]any {
	return map[string]any{"sub": "u1", "email": "z@hanzo.ai", "owner": "hanzo", "iss": testIssuer, "aud": testAudience, "exp": time.Now().Add(time.Hour).Unix()}
}

func TestMLDSA65AcceptedThroughPublishedAKPKey(t *testing.T) {
	sk := newKey(t)
	v := newVerifier(t, akpServer(t, authz.PublicJWK("k1", sk.PublicKey())).URL)
	c, err := v.Verify(jws(t, hdr("ML-DSA-65", "k1"), claims(), mldsaSig(t, sk)))
	if err != nil {
		t.Fatalf("ML-DSA-65 token refused: %v", err)
	}
	if c.Subject != "u1" || c.Owner != "hanzo" {
		t.Fatalf("claims=%+v", c)
	}
}

func TestMLDSA65Refusals(t *testing.T) {
	sk, other := newKey(t), newKey(t)
	v := newVerifier(t, akpServer(t, authz.PublicJWK("k1", sk.PublicKey())).URL)
	good := jws(t, hdr("ML-DSA-65", "k1"), claims(), mldsaSig(t, sk))
	parts := strings.Split(good, ".")
	sig, _ := b64.DecodeString(parts[2])
	forged := b64.EncodeToString([]byte(`{"sub":"u1","owner":"admin","exp":4102444800}`))

	fixed := func(b []byte) func(string) []byte { return func(string) []byte { return b } }
	cases := map[string]string{
		"wrong key":        jws(t, hdr("ML-DSA-65", "k1"), claims(), mldsaSig(t, other)),
		"tampered payload": parts[0] + "." + forged + "." + parts[2],
		"short signature":  jws(t, hdr("ML-DSA-65", "k1"), claims(), fixed(sig[:len(sig)-1])),
		"long signature":   jws(t, hdr("ML-DSA-65", "k1"), claims(), fixed(append(append([]byte{}, sig...), 0))),
		"empty signature":  jws(t, hdr("ML-DSA-65", "k1"), claims(), fixed(nil)),
		"retired alg name": jws(t, hdr("MLDSA65", "k1"), claims(), fixed(sig)),
		"lowercase alg":    jws(t, hdr("ml-dsa-65", "k1"), claims(), fixed(sig)),
		"alg none":         jws(t, hdr("none", "k1"), claims(), fixed(nil)),
		"HS256 with pub": jws(t, hdr("HS256", "k1"), claims(), func(s string) []byte {
			m := hmac.New(sha256.New, sk.PublicKey().Bytes())
			m.Write([]byte(s))
			return m.Sum(nil)
		}),
		"ES256 header": jws(t, hdr("ES256", "k1"), claims(), fixed(sig[:64])),
		"no kid":       jws(t, hdr("ML-DSA-65", ""), claims(), mldsaSig(t, sk)),
		"unknown kid":  jws(t, hdr("ML-DSA-65", "k2"), claims(), mldsaSig(t, sk)),
		"signature over other body": jws(t, hdr("ML-DSA-65", "k1"),
			map[string]any{"sub": "u1", "owner": "admin", "iss": testIssuer, "aud": testAudience, "exp": time.Now().Add(time.Hour).Unix()}, fixed(sig)),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(raw); err == nil {
				t.Fatal("token accepted")
			}
		})
	}
}

func TestMLDSA65ContextBoundSignatureRefused(t *testing.T) {
	sk := newKey(t)
	v := newVerifier(t, akpServer(t, authz.PublicJWK("k1", sk.PublicKey())).URL)
	raw := jws(t, hdr("ML-DSA-65", "k1"), claims(), func(s string) []byte {
		sig, err := sk.Sign(nil, []byte(s), &mldsa.Options{Context: "x"})
		if err != nil {
			t.Fatal(err)
		}
		return sig
	})
	if _, err := v.Verify(raw); err == nil {
		t.Fatal("context-bound signature accepted")
	}
}

func TestJWKMutationsResolveNoKey(t *testing.T) {
	sk := newKey(t)
	good := jws(t, hdr("ML-DSA-65", "k1"), claims(), mldsaSig(t, sk))
	mut := map[string]func(j *authz.JWK){
		"retired kty": func(j *authz.JWK) { j.Kty = "MLDSA" },
		"wrong alg":   func(j *authz.JWK) { j.Alg = "MLDSA65" },
		"missing alg": func(j *authz.JWK) { j.Alg = "" },
		"use enc":     func(j *authz.JWK) { j.Use = "enc" },
		"short pub":   func(j *authz.JWK) { j.Pub = j.Pub[:len(j.Pub)-4] },
		"empty pub":   func(j *authz.JWK) { j.Pub = "" },
		"padded pub":  func(j *authz.JWK) { j.Pub += "=" },
		"no kid":      func(j *authz.JWK) { j.Kid = "" },
	}
	for name, m := range mut {
		t.Run(name, func(t *testing.T) {
			j := authz.PublicJWK("k1", sk.PublicKey())
			m(&j)
			if _, err := newVerifier(t, akpServer(t, j).URL).Verify(good); err == nil {
				t.Fatal("token accepted through a malformed JWK")
			}
		})
	}
}

func TestBadSiblingDoesNotDenyGoodKey(t *testing.T) {
	sk := newKey(t)
	bad := authz.PublicJWK("bad", sk.PublicKey())
	bad.Alg = "MLDSA65"
	v := newVerifier(t, akpServer(t, bad, authz.PublicJWK("k1", sk.PublicKey())).URL)
	if _, err := v.Verify(jws(t, hdr("ML-DSA-65", "k1"), claims(), mldsaSig(t, sk))); err != nil {
		t.Fatalf("good key denied by a bad sibling: %v", err)
	}
}

// RS256, ES256 and EdDSA tokens, and RSA/EC/OKP JWKs, are refused: ML-DSA-65 is
// the only signature IAM issues and the only one read.
func TestClassicalTokensAndKeysRefused(t *testing.T) {
	sk := newKey(t)
	v := newVerifier(t, akpServer(t, authz.PublicJWK("k1", sk.PublicKey())).URL)
	sig := make([]byte, 256)
	for _, alg := range []string{"RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "ES512", "EdDSA"} {
		t.Run(alg, func(t *testing.T) {
			raw := jws(t, hdr(alg, "k1"), claims(), func(string) []byte { return sig })
			if _, err := v.Verify(raw); err == nil {
				t.Fatal("classical token accepted")
			}
		})
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, jwk := range map[string]map[string]any{
		"rsa jwk": {"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
			"n": b64.EncodeToString(rk.N.Bytes()), "e": "AQAB"},
		"ec jwk": {"kty": "EC", "kid": "k1", "alg": "ES256", "use": "sig", "crv": "P-256",
			"x": b64.EncodeToString(ek.X.Bytes()), "y": b64.EncodeToString(ek.Y.Bytes())},
		"okp jwk": {"kty": "OKP", "kid": "k1", "alg": "EdDSA", "use": "sig", "crv": "Ed25519",
			"x": b64.EncodeToString(ed)},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{jwk}})
			}))
			defer srv.Close()
			if _, err := newVerifier(t, srv.URL).Verify(signMLDSA(t, sk, "k1", claims())); err == nil {
				t.Fatal("token verified through a classical JWK")
			}
		})
	}
}
