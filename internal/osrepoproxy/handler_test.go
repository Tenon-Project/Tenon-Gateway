package osrepoproxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

type samplePolicy struct {
	d     Decision
	token string
}

func (p samplePolicy) Check(ctx context.Context, token, format, repo string) (int, error) {
	if token != p.token || format != "apt" || repo != "stable" {
		return http.StatusUnauthorized, nil
	}
	return http.StatusOK, nil
}
func (p samplePolicy) Resolve(ctx context.Context, token, format, repo, path string) (Decision, int, error) {
	if path != "pool/p.deb" {
		return Decision{}, 404, nil
	}
	return p.d, 200, nil
}

func TestAuthenticatedObjectReads(t *testing.T) {
	body := []byte("bounded test package")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("client credential reached storage")
		}
		http.ServeContent(w, r, "fixture", time.Unix(100, 0), bytes.NewReader(body))
	}))
	defer origin.Close()
	digest := fmt.Sprintf("%x", sha256.Sum256(body))
	d := Decision{State: "ready", URL: origin.URL + "/immutable", SHA256: digest, Size: int64(len(body)), Modified: time.Unix(100, 0).UTC().Format(http.TimeFormat)}
	token := "Bearer fixture-lease"
	s := httptest.NewServer(New(samplePolicy{d, token}, origin.URL, 4, time.Second))
	defer s.Close()
	for _, tc := range []struct {
		method, auth, rang, tag, date string
		status                        int
		data                          string
	}{
		{"GET", token, "", "", "", 200, string(body)}, {"HEAD", token, "", "", "", 200, ""},
		{"GET", token, "bytes=2-5", "", "", 206, string(body[2:6])}, {"GET", token, "bytes=-3", "", "", 206, string(body[len(body)-3:])},
		{"GET", token, "", strconv.Quote(digest), "", 304, ""}, {"GET", token, "", "", d.Modified, 304, ""},
		{"GET", "Bearer expired", "", strconv.Quote(digest), "", 401, ""},
		{"GET", token, "bytes=32-40", "", "", 416, ""},
	} {
		req, _ := http.NewRequest(tc.method, s.URL+"/apt/stable/pool/p.deb", nil)
		req.Header.Set("Authorization", tc.auth)
		if tc.rang != "" {
			req.Header.Set("Range", tc.rang)
		}
		if tc.tag != "" {
			req.Header.Set("If-None-Match", tc.tag)
		}
		if tc.date != "" {
			req.Header.Set("If-Modified-Since", tc.date)
		}
		res, err := s.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != tc.status || tc.status < 400 && string(got) != tc.data {
			t.Errorf("%s %q: status %d, %q", tc.method, tc.rang, res.StatusCode, got)
		}
		if tc.status == 401 && res.Header.Get("ETag") != "" {
			t.Error("conditional response exposed metadata before authorization")
		}
	}
}
