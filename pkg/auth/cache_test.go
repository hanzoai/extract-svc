package auth

import (
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/authz"
)

// publisher serves a mutable JWKS, counts the fetches it answers and can be made to fail.
type publisher struct {
	*httptest.Server
	hits atomic.Int32
	down atomic.Bool
	mu   sync.Mutex
	keys []authz.JWK
}

func newPublisher(t *testing.T, keys ...authz.JWK) *publisher {
	t.Helper()
	p := &publisher{keys: keys}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		p.hits.Add(1)
		if p.down.Load() {
			http.Error(w, "iam down", http.StatusServiceUnavailable)
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": p.keys})
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *publisher) publish(k authz.JWK) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = append(p.keys, k)
}

// signMLDSA signs claims under kid the way IAM does.
func signMLDSA(t *testing.T, sk *mldsa.PrivateKey, kid string, c map[string]any) string {
	t.Helper()
	return jws(t, hdr(authz.AlgMLDSA65, kid), c, mldsaSig(t, sk))
}

// age makes the held set d old and lifts the floor.
func age(v *Verifier, d time.Duration) {
	v.mu.Lock()
	v.fetched = time.Now().Add(-d)
	v.mu.Unlock()
	v.fetchMu.Lock()
	v.tried = time.Time{}
	v.fetchMu.Unlock()
}

func TestUnknownKidFetchesAtMostOncePerFloor(t *testing.T) {
	first, late := newKey(t), newKey(t)
	pub := newPublisher(t, authz.PublicJWK("k1", first.PublicKey()))
	v := newVerifier(t, pub.URL)

	if _, err := v.Verify(signMLDSA(t, first, "k1", claims())); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := v.Verify(signMLDSA(t, first, "ghost", claims())); !errors.Is(err, ErrUnknownKey) {
				t.Errorf("err = %v, want ErrUnknownKey", err)
			}
		}()
	}
	wg.Wait()
	if n := pub.hits.Load(); n != 1 {
		t.Fatalf("50 unknown kids fetched %d times inside the floor, want 1", n)
	}

	pub.publish(authz.PublicJWK("late", late.PublicKey()))
	if _, err := v.Verify(signMLDSA(t, late, "late", claims())); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("a kid published inside the floor was found: %v", err)
	}
	age(v, 0)
	if _, err := v.Verify(signMLDSA(t, late, "late", claims())); err != nil {
		t.Fatalf("a kid published after the floor is not found: %v", err)
	}
	if n := pub.hits.Load(); n != 2 {
		t.Fatalf("fetched %d times, want 2", n)
	}
}

func TestFailedFetchStartsTheFloorToo(t *testing.T) {
	sk := newKey(t)
	pub := newPublisher(t, authz.PublicJWK("k1", sk.PublicKey()))
	pub.down.Store(true)
	v := newVerifier(t, pub.URL)
	for range 20 {
		if _, err := v.Verify(signMLDSA(t, sk, "k1", claims())); err == nil {
			t.Fatal("a token verified with no key set")
		}
	}
	if n := pub.hits.Load(); n != 1 {
		t.Fatalf("an IAM that is down was asked %d times, want 1", n)
	}
}

func TestSetOlderThanTheBoundIsNotServed(t *testing.T) {
	sk := newKey(t)
	pub := newPublisher(t, authz.PublicJWK("k1", sk.PublicKey()))
	v := newVerifier(t, pub.URL)
	if _, err := v.Verify(signMLDSA(t, sk, "k1", claims())); err != nil {
		t.Fatal(err)
	}
	pub.down.Store(true)

	age(v, 3*jwksCacheTTL)
	if _, err := v.Verify(signMLDSA(t, sk, "k1", claims())); err != nil {
		t.Fatalf("a set past the TTL and inside the bound was refused while IAM is down: %v", err)
	}
	age(v, jwksMaxStale+time.Second)
	if _, err := v.Verify(signMLDSA(t, sk, "k1", claims())); err == nil {
		t.Fatal("a set older than the bound verified a token while IAM is down")
	}

	pub.down.Store(false)
	age(v, jwksMaxStale+time.Second)
	if _, err := v.Verify(signMLDSA(t, sk, "k1", claims())); err != nil {
		t.Fatalf("a successful fetch does not serve again: %v", err)
	}
}

func TestBoundIsFourTTLsAndAtLeastAnHour(t *testing.T) {
	if jwksMaxStale != time.Hour || jwksMaxStale < 4*jwksCacheTTL {
		t.Fatalf("bound %v with a %v TTL", jwksMaxStale, jwksCacheTTL)
	}
}
