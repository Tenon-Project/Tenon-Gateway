package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRegisteredPartitionChallengeAndRevocation(t *testing.T) {
	var events []string
	allowedToken := "task_" + strings.Repeat("a", 43)
	active := true
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok {
			events = append(events, "challenge")
			w.Header().Set("WWW-Authenticate", `Basic realm="Tenon"`)
			w.WriteHeader(401)
			return
		}
		if !active || user != "tenon-session" || pass != allowedToken {
			events = append(events, "revoked")
			w.WriteHeader(403)
			return
		}
		events = append(events, "ok")
		w.Header().Set("Content-Length", "6")
		fmt.Fprint(w, "signed")
	})
	srv := httptest.NewTLSServer(handler)
	defer srv.Close()
	root := t.TempDir()
	write := func(n, s string) {
		if err := os.WriteFile(filepath.Join(root, n), []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cert := func(c *x509.Certificate) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	ru, _ := url.Parse(srv.URL)
	write("scoped", srv.URL+"/apk/test/25.12/target/packages.adb\n")
	write("cred", "machine "+ru.Hostname()+" login tenon-session password "+allowedToken+"\n")
	write("ca", cert(srv.Certificate()))
	for k, n := range map[string]string{"TENON_APK_SOURCES": "scoped", "NETRC": "cred", "SSL_CERT_FILE": "ca"} {
		t.Setenv(k, filepath.Join(root, n))
	}
	get := func(path string) (string, error) {
		var b bytes.Buffer
		err := run([]string{"-q", "-T", "4", srv.URL + path, "-O", "-"}, &b)
		if err != nil && strings.Contains(err.Error(), allowedToken) {
			t.Fatal("credential in error")
		}
		return b.String(), err
	}
	path := "/apk/test/25.12/target/test.apk"
	body, err := get(path)
	if err != nil || body != "signed" || strings.Join(events, ",") != "challenge,ok" {
		t.Fatal("challenge + exact bytes not verified", err, events)
	}
	active = false
	if body, err = get(path); err == nil || body != "" || !strings.HasSuffix(strings.Join(events, ","), "challenge,revoked") {
		t.Fatal("revoked credential was accepted")
	}
	count := len(events)
	if _, err = get("/apk/another/25.12/target/test.apk"); err == nil || len(events) != count {
		t.Fatal("unregistered scope")
	}
	write("ca", "not a CA")
	if _, err = get(path); err == nil || len(events) != count {
		t.Fatal("invalid CA")
	}
}

func TestNoCredentialsToRedirectOrWrongRealm(t *testing.T) {
	if _, err := restricted("http://fixture.invalid/apk/group/path"); err == nil {
		t.Fatal("plaintext")
	}
	for _, s := range []string{"https://fixture.invalid/apk/group/a?q=1", "https://fixture.invalid/apk/group/../other", "https://fixture.invalid/apk/group/a%2Fb"} {
		if _, err := restricted(s); err == nil {
			t.Fatal("invalid scope")
		}
	}
}
