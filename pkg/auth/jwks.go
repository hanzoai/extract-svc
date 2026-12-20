// Package auth verifies bearer JWTs against the Hanzo IAM JWKS
// endpoint. It is intentionally minimal: ML-DSA-65 (and, until IAM's
// issuance has moved, RS256 / RS512), 10-minute JWKS cache (a held set
// outlives a failed fetch for at most an hour), no token introspection. If
// the JWT can't be cryptographically verified against a known key, the
// request is unauthenticated. Period.
package auth

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"hanzo.ai/authz"
)

const (
	DefaultJWKSURL   = "https://hanzo.ai/v1/iam/.well-known/jwks"
	jwksCacheTTL     = 10 * time.Minute
	httpFetchTimeout = 10 * time.Second

	// jwksRefetchFloor is the least time between two fetches of the JWKS, whether
	// the first succeeded or not: a token naming an unknown kid, or an IAM that is
	// down, is asked about once per floor, not once per request.
	jwksRefetchFloor = 10 * time.Second
	// jwksMaxStale is the oldest a held set may be and still be served after IAM
	// stops answering: four TTLs, never under an hour (a token lives an hour). Past
	// it the set holds nothing, so a key IAM removed does not verify for as long as
	// IAM stays down.
	jwksMaxStale = max(4*jwksCacheTTL, time.Hour)
)

// Claims is the small slice of the JWT we care about. Everything else
// is preserved in Raw for callers that need it.
type Claims struct {
	Subject  string         `json:"sub"`
	Email    string         `json:"email"`
	Owner    string         `json:"owner"`
	Name     string         `json:"name"`
	Audience any            `json:"aud"`
	Issuer   string         `json:"iss"`
	Expires  int64          `json:"exp"`
	IssuedAt int64          `json:"iat"`
	Raw      map[string]any `json:"-"`
}

// Verifier is safe for concurrent use. Construct via New().
type Verifier struct {
	jwksURL   string
	issuers   []string
	audiences []string
	httpc     *http.Client

	mu      sync.RWMutex
	keys    map[string]crypto.PublicKey
	fetched time.Time // the last fetch that succeeded

	fetchMu sync.Mutex // one fetch at a time; held for the length of the request
	floor   time.Duration
	tried   time.Time // the last fetch attempted, whether or not it succeeded
	lastErr error     // that fetch's outcome
}

// New returns a verifier that accepts only tokens whose iss is one of issuer and
// whose aud names one of audience. Each is a comma-separated list (spaces and tabs
// around an item are dropped, empty items are ignored) and each item is matched
// exactly. Both are required: a verifier that skips either check accepts a token
// minted for another service.
func New(jwksURL, issuer, audience string) (*Verifier, error) {
	issuers := csvList(issuer)
	audiences := csvList(audience)
	if len(issuers) == 0 || len(audiences) == 0 {
		return nil, ErrNoPin
	}
	if jwksURL == "" {
		jwksURL = DefaultJWKSURL
	}
	return &Verifier{
		jwksURL:   jwksURL,
		issuers:   issuers,
		audiences: audiences,
		httpc:     &http.Client{Timeout: httpFetchTimeout},
		floor:     jwksRefetchFloor,
	}, nil
}

var (
	ErrMissingBearer = errors.New("missing bearer token")
	ErrBadToken      = errors.New("malformed token")
	ErrBadSignature  = errors.New("invalid signature")
	ErrExpired       = errors.New("token expired")
	ErrNoExpiry      = errors.New("token has no exp")
	ErrWrongIssuer   = errors.New("token issuer not accepted")
	ErrWrongAudience = errors.New("token audience not accepted")
	ErrNoPin         = errors.New("issuer and audience are both required")
	ErrUnknownKey    = errors.New("unknown signing key")
	ErrAlgNotAllowed = errors.New("alg not allowed")
)

// FromRequest pulls the bearer token, verifies it, returns the claims.
func (v *Verifier) FromRequest(r *http.Request) (*Claims, error) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return nil, ErrMissingBearer
	}
	return v.Verify(strings.TrimPrefix(h, "Bearer "))
}

// Verify parses the JWT, locates the signing key by `kid`, and
// validates ML-DSA-65 / RS256 / RS512. exp, iss and aud are required; iat is informational.
func (v *Verifier) Verify(token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrBadToken
	}
	headerB, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header b64: %v", ErrBadToken, err)
	}
	payloadB, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload b64: %v", ErrBadToken, err)
	}
	sigB, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: sig b64: %v", ErrBadToken, err)
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerB, &hdr); err != nil {
		return nil, fmt.Errorf("%w: header json: %v", ErrBadToken, err)
	}
	if hdr.Alg != authz.AlgMLDSA65 && hdr.Alg != "RS256" && hdr.Alg != "RS512" {
		return nil, fmt.Errorf("%w: %s", ErrAlgNotAllowed, hdr.Alg)
	}
	if hdr.Kid == "" {
		return nil, fmt.Errorf("%w: token names no key id", ErrUnknownKey)
	}
	key, err := v.lookupKey(hdr.Kid)
	if err != nil {
		return nil, err
	}

	signing := parts[0] + "." + parts[1]
	if verifyErr := verifySignature(hdr.Alg, signing, sigB, key); verifyErr != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadSignature, verifyErr)
	}

	// Parse claims twice: once strongly-typed, once into Raw so callers
	// can inspect custom fields (org, roles, …) without us hardcoding.
	c := &Claims{}
	if err := json.Unmarshal(payloadB, c); err != nil {
		return nil, fmt.Errorf("%w: claims json: %v", ErrBadToken, err)
	}
	if err := json.Unmarshal(payloadB, &c.Raw); err != nil {
		return nil, fmt.Errorf("%w: claims raw: %v", ErrBadToken, err)
	}
	if c.Expires <= 0 {
		return nil, ErrNoExpiry
	}
	if time.Now().Unix() >= c.Expires {
		return nil, ErrExpired
	}
	if !slices.Contains(v.issuers, c.Issuer) {
		return nil, ErrWrongIssuer
	}
	if !audienceNames(c.Audience, v.audiences) {
		return nil, ErrWrongAudience
	}
	return c, nil
}

// csvList splits a comma-separated list, trimming ASCII space and tab
// around each item and dropping the empty ones.
func csvList(list string) []string {
	var out []string
	for _, item := range strings.Split(list, ",") {
		if item = strings.Trim(item, " \t"); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// audienceNames reports whether aud, a string or an array of strings, holds any of want.
func audienceNames(aud any, want []string) bool {
	holds := func(s string) bool { return slices.Contains(want, s) }
	switch a := aud.(type) {
	case string:
		return holds(a)
	case []any:
		for _, e := range a {
			if s, ok := e.(string); ok && holds(s) {
				return true
			}
		}
	}
	return false
}

// verifySignature checks sig over the JWS signing input under the key that
// belongs to alg; a key of another type fails.
func verifySignature(alg, signing string, sig []byte, key crypto.PublicKey) error {
	if alg == authz.AlgMLDSA65 {
		return authz.SigningMethodMLDSA65.Verify(signing, sig, key)
	}
	pk, ok := key.(*rsa.PublicKey)
	if !ok {
		return errors.New("key is not an RSA key")
	}
	h := crypto.SHA256
	sum := sha256.Sum256([]byte(signing))
	digest := sum[:]
	if alg == "RS512" {
		h = crypto.SHA512
		s512 := sha512.Sum512([]byte(signing))
		digest = s512[:]
	}
	return rsa.VerifyPKCS1v15(pk, h, digest, sig)
}

// lookupKey returns the key published under kid. The set is fetched again when
// it is past the TTL or lacks kid, at most once per floor; a fetch that fails keeps
// the set already held, which is served until it is older than jwksMaxStale.
func (v *Verifier) lookupKey(kid string) (crypto.PublicKey, error) {
	v.mu.RLock()
	fresh := time.Since(v.fetched) < jwksCacheTTL
	k, ok := v.keys[kid]
	v.mu.RUnlock()
	if ok && fresh {
		return k, nil
	}
	err := v.refresh()
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.keys == nil || time.Since(v.fetched) >= jwksMaxStale {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: kid=%q", ErrUnknownKey, kid)
	}
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%w: kid=%q", ErrUnknownKey, kid)
}

// refresh fetches the JWKS unless one was attempted within the floor, in which
// case it returns that attempt's outcome. A caller that finds a fetch running
// waits for it and reuses it.
func (v *Verifier) refresh() error {
	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()
	if time.Since(v.tried) < v.floor {
		return v.lastErr
	}
	v.tried = time.Now()
	v.lastErr = v.fetch()
	return v.lastErr
}

func (v *Verifier) fetch() error {
	req, err := http.NewRequest(http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.httpc.Do(req)
	if err != nil {
		return fmt.Errorf("jwks fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks fetch: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("jwks read: %w", err)
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Pub string `json:"pub"`
			N   string `json:"n"`
			E   string `json:"e"`
			Use string `json:"use"`
			Alg string `json:"alg"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("jwks json: %w", err)
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range doc.Keys {
		if k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		if k.Kty == authz.KtyAKP {
			// A malformed AKP entry yields no key; it never fails the set.
			if pk, err := (authz.JWK{Kty: k.Kty, Alg: k.Alg, Use: k.Use, Kid: k.Kid, Pub: k.Pub}).PublicKey(); err == nil {
				keys[k.Kid] = pk
			}
			continue
		}
		if k.Kty != "RSA" {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			// some providers emit standard base64; tolerate both
			if nBytes, err = base64.StdEncoding.DecodeString(k.N); err != nil {
				continue
			}
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			if eBytes, err = base64.StdEncoding.DecodeString(k.E); err != nil {
				continue
			}
		}
		// `e` is typically 3 bytes (0x010001). Pad to 8 to use binary.BigEndian.
		var padded [8]byte
		copy(padded[8-len(eBytes):], eBytes)
		e := int(binary.BigEndian.Uint64(padded[:]))
		keys[k.Kid] = &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: e,
		}
	}
	if len(keys) == 0 {
		// An answer with no usable key is a failed read: the set already held stays,
		// and ages toward jwksMaxStale, instead of being replaced by nothing.
		return errors.New("jwks fetch: no usable signing keys")
	}
	v.mu.Lock()
	v.keys = keys
	v.fetched = time.Now()
	v.mu.Unlock()
	return nil
}
