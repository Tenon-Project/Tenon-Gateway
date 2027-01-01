package osrepoproxy

import (
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVerifiedTransientReadRangeAndLease(t *testing.T) {
	body := []byte("controlled held package")
	hash := fmt.Sprintf("%x", sha256.Sum256(body))
	key := "00" + strings.Repeat("d", 62)
	root := t.TempDir()
	t.Setenv("TENON_OS_REPO_TRANSIT_ROOT", root)
	if e := os.Mkdir(filepath.Join(root, "0"), 0755); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(root, "0", key+".blob")
	if e := os.WriteFile(file, body, 0444); e != nil {
		t.Fatal(e)
	}
	d := Decision{State: "transit", TransitID: key, SHA256: hash, Size: int64(len(body))}
	s := New(samplePolicy{d, "Bearer test"}, "", 4, time.Second)
	req := func(auth, rng string) (int, string) {
		r := httptest.NewRequest("GET", "https://pkg.test/apt/stable/pool/p.deb", nil)
		r.Header.Set("Authorization", auth)
		if rng != "" {
			r.Header.Set("Range", rng)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if st, data := req("Bearer test", ""); st != 200 || data != string(body) {
		t.Fatal(st)
	}
	if st, data := req("Bearer test", "bytes=1-3"); st != 206 || data != string(body[1:4]) {
		t.Fatal(st)
	}
	if st, _ := req("Bearer stale", ""); st != 401 {
		t.Fatal(st)
	}
	if e := os.Remove(file); e != nil {
		t.Fatal(e)
	}
	if st, _ := req("Bearer test", ""); st != 503 {
		t.Fatal(st)
	}
	r := httptest.NewRequest("GET", "https://packages.test/r", nil)
	d = Decision{State: "ready", URL: "https://cdn.test/n?sig=fixture"}
	r.Header.Set("X-Tenon-Direct-Download", "1")
	if directAllowed(r, d, "https://cdn.test") {
		t.Fatal("redirect default")
	}
	t.Setenv("TENON_OS_PROXY_DIRECT_DOWNLOAD", "1")
	t.Setenv("TENON_OS_PROXY_DIRECT_STORAGE_ORIGIN", "https://cdn.test")
	if !directAllowed(r, d, "https://cdn.test") {
		t.Fatal("consenting TLS client")
	}
	r.Host = "cdn.test"
	if directAllowed(r, d, "https://cdn.test") {
		t.Fatal("credential scope overlap")
	}
}
