package main

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
)

// diagnosticsAccess keeps localhost as the default and reads live access state
// for each request. Numeric network hosts avoid trusting arbitrary DNS names.
func diagnosticsAccess(network func() bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		peer, _, err := net.SplitHostPort(r.RemoteAddr)
		ip, parseErr := netip.ParseAddr(peer)
		host := r.Host
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
		hostIP, hostErr := netip.ParseAddr(host)
		localhost := strings.EqualFold(host, "localhost")
		networkEnabled := network != nil && network()
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		embeddingOrigin := diagnosticsEmbeddingOrigin()
		ref, refErr := url.Parse(r.Referer())
		embeddedDocument := networkEnabled && embeddingOrigin != "" && r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Dest") == "iframe" && refErr == nil && ref.Scheme+"://"+ref.Host == embeddingOrigin
		origin := r.Header.Get("Origin")
		if err != nil || parseErr != nil || (!localhost && hostErr != nil) ||
			(!networkEnabled && (!ip.Unmap().IsLoopback() || (!localhost && !hostIP.Unmap().IsLoopback()))) ||
			(r.Header.Get("Sec-Fetch-Site") == "cross-site" && !embeddedDocument) || (origin != "" && origin != scheme+"://"+r.Host && !(embeddedDocument && origin == embeddingOrigin)) {
			http.Error(w, "Diagnostics access denied; localhost is required unless network access is enabled.", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		ancestors := "'none'"
		if embeddingOrigin != "" {
			ancestors = embeddingOrigin
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors "+ancestors+"; base-uri 'none'; form-action 'none'")
		next(w, r)
	}
}

// Opt-in embedding permits one exact numeric origin; API same-origin checks stay intact.
// Set once during startup; configuration changes require a restart.
var configuredDiagnosticsEmbeddingOrigin string

func diagnosticsEmbeddingOrigin() string {
	raw := configuredDiagnosticsEmbeddingOrigin
	if raw == "" {
		raw = os.Getenv("QUASAR_DIAGNOSTICS_EMBED_ORIGIN")
	}
	return parseDiagnosticsEmbeddingOrigin(raw)
}
func parseDiagnosticsEmbeddingOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return ""
	}
	if _, err := netip.ParseAddr(u.Hostname()); err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
