package osrepoproxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type progressiveFixture struct {
	samplePolicy
	terminal Decision
	reads    atomic.Int32
	expire   bool
}

func (p *progressiveFixture) Part(_ context.Context, auth, f, repo, path string, offset, generation int64) (Decision, int, error) {
	p.reads.Add(1)
	if p.expire || auth != p.token {
		return Decision{}, 401, nil
	}
	if offset != packagePart || generation != 1 {
		return Decision{}, 400, nil
	}
	return p.terminal, 200, nil
}
func TestProgressiveVerifiedTransfer(t *testing.T) {
	data := bytes.Repeat([]byte("A"), int(packagePart)+61)
	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("forwarded client credentials")
		}
		switch r.URL.Path {
		case "/part":
			http.ServeContent(w, r, "part", time.Time{}, bytes.NewReader(data[:packagePart]))
		case "/ready":
			http.ServeContent(w, r, "full", time.Time{}, bytes.NewReader(data))
		default:
			http.NotFound(w, r)
		}
	}))
	defer s3.Close()
	valid := fmt.Sprintf("%x", sha256.Sum256(data))
	for _, tc := range []struct {
		name                       string
		changed, revoked, mismatch bool
	}{{"success", false, false, false}, {"restart", true, false, false}, {"revoked", false, true, false}, {"mismatch", false, false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			hash := valid
			if tc.mismatch {
				hash = fmt.Sprintf("%x", sha256.Sum256([]byte("other manifest")))
			}
			first := Decision{State: "part", URL: s3.URL + "/part", Generation: 1, Size: int64(len(data)), SHA256: hash}
			last := first
			last.State = "ready"
			last.URL = s3.URL + "/ready"
			if tc.changed {
				last.Generation++
			}
			p := &progressiveFixture{samplePolicy: samplePolicy{first, "Bearer fixture"}, terminal: last, expire: tc.revoked}
			srv := httptest.NewServer(New(p, s3.URL, 8, 4*time.Second))
			defer srv.Close()
			req, _ := http.NewRequest("GET", srv.URL+"/apt/stable/pool/p.deb", nil)
			req.Header.Set("Authorization", p.token)
			res, e := srv.Client().Do(req)
			if e != nil {
				t.Fatal(e)
			}
			defer res.Body.Close()
			got, e := io.ReadAll(res.Body)
			if tc.name == "success" {
				if e != nil || !bytes.Equal(got, data) {
					t.Fatalf("transfer: %d, %v", len(got), e)
				}
			} else if e == nil || len(got) >= len(data) {
				t.Fatal("unexpected complete transfer")
			}
			if p.reads.Load() != 1 {
				t.Fatal("expected lease revalidation")
			}
		})
	}
}
