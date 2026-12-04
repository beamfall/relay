package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadinessURL(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want string
	}{
		{"", "http://127.0.0.1:9080/readyz"},
		{":8080", "http://127.0.0.1:8080/readyz"},
		{"0.0.0.0:8080", "http://127.0.0.1:8080/readyz"},
		{"[::]:8080", "http://[::1]:8080/readyz"},
		{" 192.168.1.30:8080 ", "http://192.168.1.30:8080/readyz"},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			got, err := readinessURL(tc.addr)
			if err != nil || got != tc.want {
				t.Fatalf("readiness URL = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
	if _, err := readinessURL("127.0.0.1"); err == nil {
		t.Fatal("accepted admin address without a port")
	}
}

func TestCheckReadyRequiresOKFromReadinessEndpoint(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable, http.StatusFound} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/readyz" {
				if status == http.StatusFound {
					w.Header().Set("Location", "/healthz")
				}
				w.WriteHeader(status)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		err := checkReady(strings.TrimPrefix(srv.URL, "http://"))
		srv.Close()
		if (err == nil) != (status == http.StatusOK) {
			t.Fatalf("checking %d returned %v", status, err)
		}
	}
}
