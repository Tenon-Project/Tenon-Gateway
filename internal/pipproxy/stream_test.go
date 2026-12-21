package pipproxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

type tailResolver struct {
	next   *FileResolution
	offset int64
}

func (t *tailResolver) ResolveAt(_ context.Context, _, _, _ string, offset int64) (*FileResolution, error) {
	t.offset = offset
	return t.next, nil
}

func TestChunkThenFinalRange(t *testing.T) {
	data := append(bytes.Repeat([]byte("x"), 8<<20), []byte("tail")...)
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	objects := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/chunk" {
			w.Header().Set("Content-Length", "8388608")
			w.Write(data[:8<<20])
			return
		}
		if r.Header.Get("Range") != "bytes=8388608-" {
			t.Error("incorrect final offset")
		}
		w.Header().Set("Content-Range", "bytes 8388608-8388611/8388612")
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(206)
		w.Write(data[8<<20:])
	}))
	defer objects.Close()
	target, _ := url.Parse(objects.URL + "/final")
	reader := &tailResolver{next: &FileResolution{Filename: "demo", CachedTarget: target, ExpectedSHA256: digest}}
	start := &FileResolution{Filename: "demo", Stream: "transfer", ChunkURL: objects.URL + "/chunk", ExpectedSHA256: digest}
	w := httptest.NewRecorder()
	NewServer(ServerConfig{}).streamParts(w, httptest.NewRequest("GET", "/", nil), reader, start, "demo")
	if !w.Flushed || reader.offset != 8<<20 || !bytes.Equal(w.Body.Bytes(), data) {
		t.Fatal("stream did not preserve the complete file")
	}
}


func TestInvalidFallbackDigestAborts(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("invalid"))
	}))
	defer origin.Close()
	target, _ := url.Parse(origin.URL)
	defer func() {
		if recover() != http.ErrAbortHandler {
			t.Fatal("invalid content must abort the response")
		}
	}()
	NewServer(ServerConfig{}).transferFile(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), &FileResolution{
		UpstreamTarget: target,
		ExpectedSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("expected"))),
	})
}
