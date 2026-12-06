package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiagnosticsEmbeddingExplicitOrigin(t *testing.T) {
	t.Setenv("QUASAR_DIAGNOSTICS_EMBED_ORIGIN", "http://198.51.100.10:8123")
	h := diagnosticsAccess(func() bool { return true }, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	for _, tc := range []struct {
		method, dest, ref string
		want              int
	}{{"GET", "iframe", "http://198.51.100.10:8123/lovelace", 200}, {"GET", "iframe", "http://198.51.100.11:8123/", 403}, {"POST", "iframe", "http://198.51.100.10:8123/", 403}, {"GET", "empty", "http://198.51.100.10:8123/", 403}} {
		r := httptest.NewRequest(tc.method, "http://192.0.2.10:2704/diagnostics/", nil)
		r.RemoteAddr = "192.0.2.20:1234"
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		r.Header.Set("Sec-Fetch-Dest", tc.dest)
		r.Header.Set("Referer", tc.ref)
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != tc.want {
			t.Fatalf("%+v: %d", tc, w.Code)
		}
		if tc.want == 200 && !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors http://198.51.100.10:8123;") {
			t.Fatal("wrong frame policy")
		}
	}
}
func TestDiagnosticsEmbeddingInvalidOrigin(t *testing.T) {
	for _, origin := range []string{"", "*", "http://198.51.100.10:8123/path", "http://198.51.100.10:8123/?x=1", "http://user@198.51.100.10:8123"} {
		t.Setenv("QUASAR_DIAGNOSTICS_EMBED_ORIGIN", origin)
		if diagnosticsEmbeddingOrigin() != "" {
			t.Fatalf("accepted %s", origin)
		}
	}
}

func TestDiagnosticsEmbeddingConfigurationValidation(t *testing.T) {
	for _, value := range []string{`"*"`, `"http://198.51.100.10:8123/path"`} {
		if _, err := parseConfig([]byte(`{"mode":"observe","diagnostics":{"embed_origin":`+value+`}}`), false); err == nil {
			t.Fatal("invalid embedding origin accepted")
		}
	}
	c, err := parseConfig([]byte(`{"mode":"observe","diagnostics":{"embed_origin":"http://198.51.100.10:8123"}}`), false)
	if err != nil || c.Diagnostics.EmbedOrigin != "http://198.51.100.10:8123" {
		t.Fatalf("valid config rejected: %v", err)
	}
}
