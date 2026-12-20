package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProductionAdminAsset(t *testing.T) {
	// The public asset contains only immutable JS; no service or credentials needed.
	web := &Web{}
	r := httptest.NewRecorder()
	web.ServeHTTP(r, httptest.NewRequest("GET", "/assets/admin.js", nil))
	if r.Code != 200 || r.Body.String() != adminJS || !strings.Contains(r.Header().Get("Content-Type"), "javascript") {
		t.Fatal("missing or invalid embedded JS")
	}
	csp := r.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "script-src 'unsafe-inline'") {
		t.Fatal(csp)
	}
	r = httptest.NewRecorder()
	web.ServeHTTP(r, httptest.NewRequest("POST", "/assets/admin.js", nil))
	if r.Code != 405 {
		t.Fatal("unexpected asset method", r.Code)
	}
	if strings.Contains(pageHTML, "Logcat88") || strings.Contains(pageHTML, "通知模拟") || strings.Contains(pageHTML, "本机演示") || !strings.Contains(pageHTML, `src="/assets/admin.js"`) {
		t.Fatal("demo UI or missing script")
	}
}
