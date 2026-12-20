package auth

import (
	"errors"
	"testing"
	"time"

	"hanzo.ai/authz"
)

func TestNewRefusesAnUnsetIssuerOrAudience(t *testing.T) {
	for name, pin := range map[string][2]string{
		"no issuer":   {"", testAudience},
		"no audience": {testIssuer, ""},
		"neither":     {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := New("http://127.0.0.1:0", pin[0], pin[1]); !errors.Is(err, ErrNoPin) {
				t.Fatalf("a verifier was built from %v: %v", pin, err)
			}
		})
	}
}

func TestExpIssAndAudAreRequired(t *testing.T) {
	sk := newKey(t)
	v := newVerifier(t, akpServer(t, authz.PublicJWK("k1", sk.PublicKey())).URL)
	with := func(edit func(c map[string]any)) string {
		c := claims()
		edit(c)
		return jws(t, hdr("ML-DSA-65", "k1"), c, mldsaSig(t, sk))
	}

	for name, c := range map[string]struct {
		edit func(map[string]any)
		want error
	}{
		"no exp":             {func(c map[string]any) { delete(c, "exp") }, ErrNoExpiry},
		"exp zero":           {func(c map[string]any) { c["exp"] = 0 }, ErrNoExpiry},
		"expired":            {func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }, ErrExpired},
		"no iss":             {func(c map[string]any) { delete(c, "iss") }, ErrWrongIssuer},
		"wrong iss":          {func(c map[string]any) { c["iss"] = "https://evil.example" }, ErrWrongIssuer},
		"iss with a suffix":  {func(c map[string]any) { c["iss"] = testIssuer + "/" }, ErrWrongIssuer},
		"no aud":             {func(c map[string]any) { delete(c, "aud") }, ErrWrongAudience},
		"wrong aud":          {func(c map[string]any) { c["aud"] = "another-service" }, ErrWrongAudience},
		"aud array without":  {func(c map[string]any) { c["aud"] = []string{"a", "b"} }, ErrWrongAudience},
		"aud empty array":    {func(c map[string]any) { c["aud"] = []string{} }, ErrWrongAudience},
		"aud not a string":   {func(c map[string]any) { c["aud"] = 7 }, ErrWrongAudience},
		"aud prefix of ours": {func(c map[string]any) { c["aud"] = testAudience + "-2" }, ErrWrongAudience},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(with(c.edit)); !errors.Is(err, c.want) {
				t.Fatalf("want %v, got %v", c.want, err)
			}
		})
	}

	t.Run("aud as a string is accepted", func(t *testing.T) {
		if _, err := v.Verify(with(func(c map[string]any) { c["aud"] = testAudience })); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("aud as an array holding ours is accepted", func(t *testing.T) {
		if _, err := v.Verify(with(func(c map[string]any) { c["aud"] = []string{"other", testAudience} })); err != nil {
			t.Fatal(err)
		}
	})
}

func TestAudienceIsACommaSeparatedList(t *testing.T) {
	sk := newKey(t)
	url := akpServer(t, authz.PublicJWK("k1", sk.PublicKey())).URL
	token := func(aud any) string {
		c := claims()
		c["aud"] = aud
		return jws(t, hdr("ML-DSA-65", "k1"), c, mldsaSig(t, sk))
	}

	for name, list := range map[string]string{
		"two items":               "svc-a,svc-b",
		"spaces and tabs":         " \tsvc-a ,\t svc-b\t",
		"empty items are ignored": ",,svc-a,, ,svc-b,",
	} {
		t.Run(name, func(t *testing.T) {
			v, err := New(url, testIssuer, list)
			if err != nil {
				t.Fatal(err)
			}
			for _, aud := range []any{"svc-a", "svc-b", []string{"other", "svc-b"}} {
				if _, err := v.Verify(token(aud)); err != nil {
					t.Fatalf("aud %v refused under %q: %v", aud, list, err)
				}
			}
			for _, aud := range []any{"svc-c", "", []string{"svc-c", "svc-d"}, "svc-a,svc-b"} {
				if _, err := v.Verify(token(aud)); !errors.Is(err, ErrWrongAudience) {
					t.Fatalf("aud %v under %q: %v", aud, list, err)
				}
			}
		})
	}

	for name, list := range map[string]string{
		"empty":           "",
		"only commas":     ",,,",
		"only whitespace": " \t , \t ",
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			if _, err := New(url, testIssuer, list); !errors.Is(err, ErrNoPin) {
				t.Fatalf("a verifier was built from audience %q: %v", list, err)
			}
		})
	}

	t.Run("a lookalike space is part of the item", func(t *testing.T) {
		v, err := New(url, testIssuer, "\u00a0svc-a")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(token("svc-a")); !errors.Is(err, ErrWrongAudience) {
			t.Fatalf("a no-break space was trimmed: %v", err)
		}
	})
}
