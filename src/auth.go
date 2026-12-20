package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
	"unicode/utf8"
)

const rounds = 600000
const minPasswordChars = 8
const maxPasswordBytes = 256

func validPassword(p string) bool {
	return utf8.ValidString(p) && utf8.RuneCountInString(p) >= minPasswordChars && len(p) <= maxPasswordBytes
}

type Credentials struct {
	Username string `json:"username"`
	Salt     string `json:"salt"`
	Hash     string `json:"hash"`
}

func token(n int) string {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Exactly eight ASCII alphanumeric characters, unbiased cryptographic randomness.
// Session tokens and password salts retain their original lengths.
func initialPassword() (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	var out [minPasswordChars]byte
	var b [1]byte
	for i := range out {
		for {
			if _, err := rand.Read(b[:]); err != nil {
				return "", err
			}
			if b[0] < 248 {
				out[i] = alphabet[int(b[0])%len(alphabet)]
				break
			}
		}
	}
	return string(out[:]), nil
}
func derive(p string, s []byte) []byte {
	m := hmac.New(sha256.New, []byte(p))
	m.Write(s)
	m.Write([]byte{0, 0, 0, 1})
	u := m.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < rounds; i++ {
		m.Reset()
		m.Write(u)
		u = m.Sum(u[:0])
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}
func credential(u, p string) Credentials {
	s := token(24)
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return Credentials{u, s, base64.RawURLEncoding.EncodeToString(derive(p, b))}
}
func (c Credentials) verify(u, p string) bool {
	s, e := base64.RawURLEncoding.DecodeString(c.Salt)
	if e != nil {
		return false
	}
	h, e := base64.RawURLEncoding.DecodeString(c.Hash)
	if e != nil {
		return false
	}
	return subtle.ConstantTimeCompare(derive(p, s), h) == 1 && u == c.Username
}
func loadCred(path string) (Credentials, error) {
	var c Credentials
	b, e := os.ReadFile(path)
	if e != nil {
		return c, e
	}
	e = json.Unmarshal(b, &c)
	if e != nil {
		return c, e
	}
	s, se := base64.RawURLEncoding.DecodeString(c.Salt)
	h, he := base64.RawURLEncoding.DecodeString(c.Hash)
	if c.Username == "" || se != nil || he != nil || len(s) != 24 || len(h) != 32 {
		return c, fmt.Errorf("无效的管理员凭据")
	}
	return c, nil
}

type Session struct {
	CSRF             string
	Expiry           time.Time
	FlashPath, Flash string
}
type Attempt struct {
	Count int
	Until time.Time
}
type Auth struct {
	mu       sync.Mutex
	cred     Credentials
	sessions map[string]Session
	attempts map[string]Attempt
	global   Attempt
	path     string
}

func newAuth(c Credentials, p string) *Auth {
	return &Auth{cred: c, path: p, sessions: map[string]Session{}, attempts: map[string]Attempt{}}
}
func (a *Auth) login(ip, u, p string) (string, bool) {
	k, reason := a.loginResult(ip, u, p)
	return k, reason == ""
}
func (a *Auth) loginResult(ip, u, p string) (string, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for k, v := range a.attempts {
		if now.After(v.Until) {
			delete(a.attempts, k)
		}
	}
	for k, v := range a.sessions {
		if now.After(v.Expiry) {
			delete(a.sessions, k)
		}
	}
	if now.After(a.global.Until) {
		a.global = Attempt{0, now.Add(time.Minute)}
	}
	v := a.attempts[ip]
	if v.Count >= 5 {
		return "", "登录尝试过于频繁，请等待约5分钟后重试。"
	}
	if a.global.Count >= 30 {
		return "", "登录请求过多，请稍后重试（约1分钟）。"
	}
	if len(a.sessions) >= 1000 {
		return "", "登录会话已满，请稍后重试。"
	}
	if !a.cred.verify(u, p) {
		if v.Count == 0 {
			v.Until = now.Add(5 * time.Minute)
		}
		v.Count++
		a.attempts[ip] = v
		a.global.Count++
		return "", "用户名或密码错误，请确认使用升级前的账号及密码。"
	}
	delete(a.attempts, ip)
	k := token(32)
	a.sessions[k] = Session{CSRF: token(32), Expiry: now.Add(8 * time.Hour)}
	return k, ""
}
func (a *Auth) session(k string) (Session, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	v, ok := a.sessions[k]
	if !ok || time.Now().After(v.Expiry) {
		delete(a.sessions, k)
		return Session{}, false
	}
	return v, true
}
func (a *Auth) logout(k string) { a.mu.Lock(); defer a.mu.Unlock(); delete(a.sessions, k) }
func (a *Auth) change(old, newUser, p string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.cred.verify(a.cred.Username, old) {
		return fmt.Errorf("当前密码错误")
	}
	if !validPassword(p) || len(newUser) < 1 || len(newUser) > 64 {
		return fmt.Errorf("用户名 1–64 字节；密码至少 8 个字符，最多 256 字节")
	}
	c := credential(newUser, p)
	if e := saveJSON(a.path, c); e != nil {
		return e
	}
	a.cred = c
	a.sessions = map[string]Session{}
	return nil
}

// Store at most one bounded, server-generated notice per session.
func (a *Auth) setFlash(k, path, msg string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s, ok := a.sessions[k]; ok {
		s.FlashPath, s.Flash = path, msg
		a.sessions[k] = s
	}
}
func (a *Auth) takeFlash(k, path string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[k]
	if !ok || s.FlashPath != path {
		return ""
	}
	msg := s.Flash
	s.FlashPath, s.Flash = "", ""
	a.sessions[k] = s
	return msg
}
