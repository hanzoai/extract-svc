package auth

import (
	"errors"
	"testing"

	"hanzo.ai/authz"
)

func TestIssuerIsAListAndEachItemIsMatchedExactly(t *testing.T) {
	sk := newKey(t)
	srv := akpServer(t, authz.PublicJWK("k1", sk.PublicKey()))
	v, err := New(srv.URL, " https://hanzo.ai ,\thttps://hanzo.id,, ", testAudience)
	if err != nil {
		t.Fatal(err)
	}
	with := func(iss string) string {
		c := claims()
		c["iss"] = iss
		return signMLDSA(t, sk, "k1", c)
	}
	for _, iss := range []string{"https://hanzo.ai", "https://hanzo.id"} {
		if _, err := v.Verify(with(iss)); err != nil {
			t.Fatalf("issuer %q refused: %v", iss, err)
		}
	}
	for _, iss := range []string{"https://hanzo.ai/acme", "https://hanzo.ai/", "https://hanzo.ai.evil.example", "https://hanzo", ""} {
		if _, err := v.Verify(with(iss)); !errors.Is(err, ErrWrongIssuer) {
			t.Fatalf("issuer %q: want ErrWrongIssuer, got %v", iss, err)
		}
	}
}

func TestAnIssuerListWithNoItemIsRefused(t *testing.T) {
	for _, list := range []string{"", " ", ",", " , \t,"} {
		if _, err := New("http://127.0.0.1:0", list, testAudience); !errors.Is(err, ErrNoPin) {
			t.Fatalf("issuer list %q: %v", list, err)
		}
	}
}

func TestTheDefaultJWKSIsTheCanonicalHost(t *testing.T) {
	if DefaultJWKSURL != "https://hanzo.ai/v1/iam/.well-known/jwks" {
		t.Fatalf("default JWKS %q", DefaultJWKSURL)
	}
}

func TestAnAnswerWithNoUsableKeyKeepsTheHeldSet(t *testing.T) {
	sk := newKey(t)
	pub := newPublisher(t, authz.PublicJWK("k1", sk.PublicKey()))
	v := newVerifier(t, pub.URL)
	if _, err := v.Verify(signMLDSA(t, sk, "k1", claims())); err != nil {
		t.Fatal(err)
	}

	pub.mu.Lock()
	pub.keys = nil
	pub.mu.Unlock()
	age(v, 2*jwksCacheTTL) // past the TTL, floor lifted: the next verify fetches
	if _, err := v.Verify(signMLDSA(t, sk, "k1", claims())); err != nil {
		t.Fatalf("an empty answer replaced the held set: %v", err)
	}
	if n := pub.hits.Load(); n != 2 {
		t.Fatalf("fetched %d times, want 2", n)
	}

	age(v, jwksMaxStale+1) // an empty answer is no fresh read: the set still ages out
	if _, err := v.Verify(signMLDSA(t, sk, "k1", claims())); err == nil {
		t.Fatal("an empty answer kept a set alive past the bound")
	}
}
