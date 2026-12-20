package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestInitialPassword(t *testing.T) {
	re := regexp.MustCompile(`^[A-Za-z0-9]{8}$`)
	for i := 0; i < 1000; i++ {
		p, err := initialPassword()
		if err != nil || !re.MatchString(p) {
			t.Fatal("invalid password generation")
		}
	}
	if len(token(24)) != 32 || len(token(32)) != 43 {
		t.Fatal("salt/session token lengths changed")
	}
	p, err := initialPassword()
	if err != nil {
		t.Fatal(err)
	}
	c := credential("admin", p)
	if !c.verify("admin", p) || c.verify("admin", p+"x") {
		t.Fatal("8 character credentials")
	}
}
func TestMigrateWebBind(t *testing.T) {
	for _, tc := range []struct {
		name, addr, cert, key string
		changed               bool
	}{
		{"legacy", "127.0.0.1:8080", "", "", true},
		{"already", "0.0.0.0:8080", "", "", false},
		{"custom port", "127.0.0.1:8081", "", "", false},
		{"custom ip", "192.0.2.12:8080", "", "", false},
		{"TLS", "127.0.0.1:8080", "/cert", "/key", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.json")
			c := defaults()
			c.WebAddr = tc.addr
			c.TLSCert = tc.cert
			c.TLSKey = tc.key
			c.PushEnabled = true
			c.CPU = 71
			if err := saveJSON(p, c); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(p)
			changed, err := migrateWebBind(p)
			if err != nil || changed != tc.changed {
				t.Fatalf("changed=%t err=%v", changed, err)
			}
			after, _ := os.ReadFile(p)
			if !changed {
				if string(before) != string(after) {
					t.Fatal("unchanged config rewritten")
				}
				return
			}
			var a, b map[string]any
			json.Unmarshal(before, &a)
			json.Unmarshal(after, &b)
			a["web_addr"] = "0.0.0.0:8080"
			aa, _ := json.Marshal(a)
			bb, _ := json.Marshal(b)
			if string(aa) != string(bb) {
				t.Fatal("other settings changed")
			}
			if changed, err := migrateWebBind(p); changed || err != nil {
				t.Fatal("not idempotent", err)
			}
		})
	}
	p := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(p, []byte(`{"web_addr":`), 0600)
	if _, err := migrateWebBind(p); err == nil {
		t.Fatal("invalid config accepted")
	}
}

func TestPasswordPolicy(t *testing.T) {
	for _, tc := range []struct {
		p  string
		ok bool
	}{{"1234567", false}, {"12345678", true}, {"123456789", true}, {"密码密码密码密", false}, {"密码密码密码密码", true}, {string(make([]byte, 257)), false}, {"\xff12345678", false}} {
		if validPassword(tc.p) != tc.ok {
			t.Fatalf("password policy length %d", len(tc.p))
		}
	}
	a := newAuth(credential("admin", "old-password"), filepath.Join(t.TempDir(), "admin.json"))
	if e := a.change("old-password", "admin", "1234567"); e == nil {
		t.Fatal("7 accepted")
	}
	if e := a.change("old-password", "admin", "12345678"); e != nil {
		t.Fatal(e)
	}
	if _, ok := a.login("127.0.0.1", "admin", "12345678"); !ok {
		t.Fatal("8 failed")
	}
	if e := a.change("12345678", "admin", "longer-password"); e != nil {
		t.Fatal(e)
	}
}
