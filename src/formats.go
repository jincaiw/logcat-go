package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Syslog framing is independent of the body format selected by a device rule.
// Header metadata is untrusted message data, never the identity of the UDP sender.
type envelope struct {
	Body, Format string
	Fields       map[string]string
}

var bsdHeader = regexp.MustCompile(`^((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2})(?: +|$)`)
var bsdTag = regexp.MustCompile(`^([A-Za-z0-9_./-]+)(?:\[([0-9]+)\])?:[ \t]*`)
var versionToken = regexp.MustCompile(`^[1-9][0-9]{0,2}$`)
var timestamp5424 = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})$`)

func printToken(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := range len(s) {
		if s[i] < 33 || s[i] > 126 {
			return false
		}
	}
	return true
}
func sdName(s string) bool { return printToken(s, 32) && !strings.ContainsAny(s, `="]`) }
func timestampValid(s string) bool {
	if s == "-" {
		return true
	}
	if !timestamp5424.MatchString(s) {
		return false
	}
	if s[len(s)-1] != 'Z' {
		z := s[len(s)-5:]
		if z[:2] > "23" || z[3:] > "59" {
			return false
		}
	}
	_, err := time.Parse(time.RFC3339Nano, s)
	return err == nil
}
func putMeta(m map[string]string, k, v string) {
	if v != "-" && v != "" {
		m["@syslog."+k] = v
	}
}
func decodeEnvelope(input string) (envelope, error) {
	s := strings.TrimLeft(strings.TrimRight(input, "\r\n"), " \t\r\n")
	// A single UDP datagram is one event. Preserve interior whitespace and legacy raw messages.
	e := envelope{Body: strings.TrimSpace(s), Format: "raw", Fields: map[string]string{}}
	bad := func(reason string) (envelope, error) { e.Body = ""; return e, fmt.Errorf("%s", reason) }
	pri := false
	if strings.HasPrefix(s, "<") && len(s) > 1 && s[1] >= '0' && s[1] <= '9' {
		end := strings.IndexByte(s, '>')
		if end < 2 || end > 4 || !digits.MatchString(s[1:end]) {
			return bad("无效 Syslog PRI")
		}
		n, _ := strconv.Atoi(s[1:end])
		if n > 191 {
			return bad("Syslog PRI 超出 0–191")
		}
		// Preserve historic vendor PRI-only form, including whitespace.
		pri = true
		e.Format = "pri"
		putMeta(e.Fields, "pri", strconv.Itoa(n))
		putMeta(e.Fields, "facility", strconv.Itoa(n/8))
		putMeta(e.Fields, "severity", strconv.Itoa(n%8))
		s = strings.TrimLeft(s[end+1:], " \t")
	}
	s = strings.TrimPrefix(s, "\ufeff")
	first, rest, hasSpace := strings.Cut(s, " ")
	if hasSpace && versionToken.MatchString(first) {
		next, _, _ := strings.Cut(rest, " ")
		// A legacy raw log starting with a number is not necessarily a syslog header.
		looks := next == "-" || (len(next) >= 10 && next[4] == '-' && next[7] == '-')
		if looks || (pri && first == "1" && len(strings.Fields(rest)) >= 5) {
			e.Format = "rfc5424"
			if first != "1" {
				return bad("不支持的 Syslog VERSION")
			}
			if !pri { // previous versions accepted a header with missing PRI; keep compatibility.
				e.Format = "rfc5424-compatible"
			}
			// IBM LEEF commonly uses the shortened timestamp/host envelope.
			short := strings.SplitN(rest, " ", 3)
			if pri && len(short) == 3 && timestampValid(short[0]) && printToken(short[1], 255) && strings.HasPrefix(short[2], "LEEF:") {
				e.Format = "leef-syslog-compatible"
				putMeta(e.Fields, "timestamp", short[0])
				putMeta(e.Fields, "hostname", short[1])
				putMeta(e.Fields, "version", first)
				e.Body = strings.TrimSpace(short[2])
				return e, nil
			}
			a := strings.SplitN(rest, " ", 6)
			if len(a) != 6 || !timestampValid(a[0]) || !printToken(a[1], 255) || !printToken(a[2], 48) || !printToken(a[3], 128) || !printToken(a[4], 32) {
				return bad("无效 RFC5424 报文头")
			}
			for i, k := range []string{"timestamp", "hostname", "app_name", "proc_id", "msg_id"} {
				putMeta(e.Fields, k, a[i])
			}
			putMeta(e.Fields, "version", first)
			rem := a[5]
			if rem == "-" {
				e.Body = ""
				return e, nil
			}
			if strings.HasPrefix(rem, "- ") {
				e.Body = strings.TrimPrefix(rem[2:], "\ufeff")
				return e, nil
			}
			if !strings.HasPrefix(rem, "[") {
				return bad("缺少 RFC5424 STRUCTURED-DATA")
			}
			body, err := decodeSD(rem, e.Fields)
			if err != nil {
				return bad(err.Error())
			}
			e.Body = strings.TrimPrefix(body, "\ufeff")
			return e, nil
		}
	}
	if idx := bsdHeader.FindStringSubmatchIndex(s); idx != nil {
		stamp := s[idx[2]:idx[3]]
		if _, err := time.Parse("Jan _2 15:04:05", stamp); err != nil {
			return bad("无效 RFC3164 时间")
		}
		tail := s[idx[1]:]
		host, after, ok := strings.Cut(tail, " ")
		e.Format = "rfc3164"
		if !pri {
			e.Format = "rfc3164-compatible"
		}
		putMeta(e.Fields, "timestamp", stamp)
		if strings.HasPrefix(host, "CEF:") || strings.HasPrefix(host, "LEEF:") { // vendor format without hostname
			e.Format = "rfc3164-compatible"
			e.Body = strings.TrimSpace(tail)
			return e, nil
		}
		if !printToken(host, 255) {
			return bad("无效 RFC3164 主机名")
		}
		putMeta(e.Fields, "hostname", host)
		if !ok {
			e.Body = ""
			return e, nil
		}
		tail = strings.TrimLeft(after, " ")
		if !strings.HasPrefix(tail, "CEF:") && !strings.HasPrefix(tail, "LEEF:") {
			if tag := bsdTag.FindStringSubmatchIndex(tail); tag != nil {
				putMeta(e.Fields, "app_name", tail[tag[2]:tag[3]])
				if tag[4] >= 0 {
					putMeta(e.Fields, "proc_id", tail[tag[4]:tag[5]])
				}
				tail = tail[tag[1]:]
			}
		}
		e.Body = strings.TrimSpace(tail)
		return e, nil
	}
	e.Body = strings.TrimSpace(s)
	return e, nil
}

// Parse SD syntax, with bounded metadata, including escaped quote/backslash/closing bracket.
// Duplicate parameter names are rejected rather than choosing a potentially wrong field.
func decodeSD(s string, m map[string]string) (string, error) {
	errSD := fmt.Errorf("无效或重复 RFC5424 结构化数据")
	ids := map[string]bool{}
	i := 0
	for i < len(s) && s[i] == '[' {
		i++
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != ']' {
			i++
		}
		id := s[start:i]
		if !sdName(id) || ids[id] || len(ids) >= 128 {
			return "", errSD
		}
		ids[id] = true
		for i < len(s) && s[i] == ' ' {
			i++
			start = i
			for i < len(s) && s[i] != '=' && s[i] != ' ' && s[i] != ']' {
				i++
			}
			name := s[start:i]
			if !sdName(name) || i+1 >= len(s) || s[i] != '=' || s[i+1] != '"' {
				return "", errSD
			}
			i += 2
			var v strings.Builder
			closed := false
			for i < len(s) {
				ch := s[i]
				i++
				if ch == '"' {
					closed = true
					break
				}
				if ch == ']' {
					return "", errSD
				}
				if ch == '\\' && i < len(s) && strings.ContainsRune("\\\"\x5d", rune(s[i])) {
					ch = s[i]
					i++
				}
				v.WriteByte(ch)
			}
			// Use a slash boundary to preserve SD-ID and PARAM-NAME containing dots.
			key := "@syslog.sd." + strings.ReplaceAll(strings.ReplaceAll(id, "%", "%25"), "/", "%2F") + "/" + strings.ReplaceAll(strings.ReplaceAll(name, "%", "%25"), "/", "%2F")
			if !closed || len(m) >= 512 || len(key) > 128 || !utf8.ValidString(v.String()) {
				return "", errSD
			}
			if _, exists := m[key]; exists {
				return "", errSD
			}
			m[key] = v.String()
		}
		if i >= len(s) || s[i] != ']' {
			return "", errSD
		}
		i++
	}
	if i == len(s) {
		return "", nil
	}
	if s[i] != ' ' {
		return "", errSD
	}
	return s[i+1:], nil
}

// CEF header with escaped pipe/backslash. Extension names are available as sent.
func cefFields(s string) map[string]string {
	if !strings.HasPrefix(s, "CEF:") {
		return nil
	}
	rest := s[4:]
	h := []string{}
	for range 7 {
		var b strings.Builder
		done := false
		for i := 0; i < len(rest); i++ {
			ch := rest[i]
			if ch == '\\' {
				i++
				if i >= len(rest) || (rest[i] != '\\' && rest[i] != '|') {
					return nil
				}
				b.WriteByte(rest[i])
				continue
			}
			if ch == '|' {
				h = append(h, b.String())
				rest = rest[i+1:]
				done = true
				break
			}
			b.WriteByte(ch)
		}
		if !done {
			return nil
		}
	}
	if h[0] != "0" && h[0] != "1" {
		return nil
	}
	m := map[string]string{}
	for i, k := range []string{"format_version", "vendor", "product", "product_version", "event_id", "name", "severity"} {
		if h[i] == "" {
			return nil
		}
		m["cef."+k] = h[i]
	}
	rest = strings.TrimSpace(rest)
	for rest != "" {
		k, rem, ok := strings.Cut(rest, "=")
		if !ok || !extensionKey(k) || len(m) >= 512 {
			return nil
		}
		if _, dup := m[k]; dup {
			return nil
		}
		var v strings.Builder
		i := 0
		for i < len(rem) {
			ch := rem[i]
			if ch == '\\' {
				i++
				if i == len(rem) {
					return nil
				}
				switch rem[i] {
				case '\\', '=':
					v.WriteByte(rem[i])
				case 'n':
					v.WriteByte('\n')
				case 'r':
					v.WriteByte('\r')
				default:
					return nil
				}
				i++
				continue
			}
			if ch == '=' {
				return nil
			}
			if ch == ' ' {
				j := i + 1
				for j < len(rem) && rem[j] == ' ' {
					j++
				}
				end := j
				for end < len(rem) && keyChar(rem[end]) {
					end++
				}
				if end > j && end < len(rem) && rem[end] == '=' {
					v.WriteString(rem[i : j-1])
					i = j
					break
				}
				// Consume the space run once, avoiding quadratic scanning.
				v.WriteString(rem[i:j])
				i = j
				continue
			}
			v.WriteByte(ch)
			i++
		}
		m[k] = v.String()
		rest = rem[i:]
	}
	return m
}
func keyChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-'
}
func extensionKey(k string) bool {
	if len(k) == 0 || len(k) > 128 {
		return false
	}
	for i := range len(k) {
		if !keyChar(k[i]) {
			return false
		}
	}
	return true
}
func leefFields(s string) map[string]string {
	if !strings.HasPrefix(s, "LEEF:") {
		return nil
	}
	parts := strings.SplitN(s[5:], "|", 6)
	if len(parts) != 6 || (parts[0] != "1.0" && parts[0] != "2.0") {
		return nil
	}
	m := map[string]string{}
	for i, k := range []string{"format_version", "vendor", "product", "product_version", "event_id"} {
		if parts[i] == "" {
			return nil
		}
		m["leef."+k] = parts[i]
	}
	delim, attrs := "\t", parts[5]
	if parts[0] == "2.0" {
		var ok bool
		delim, attrs, ok = strings.Cut(attrs, "|")
		if !ok {
			return nil
		}
		if len(delim) > 1 && (strings.HasPrefix(delim, "0x") || strings.HasPrefix(delim, "x") || strings.HasPrefix(delim, "0X") || strings.HasPrefix(delim, "X")) {
			hex := delim[strings.IndexAny(delim, "xX")+1:]
			if len(hex) == 0 || len(hex) > 4 {
				return nil
			}
			n, err := strconv.ParseUint(hex, 16, 16)
			if err != nil || n == 0 || !utf8.ValidRune(rune(n)) {
				return nil
			}
			delim = string(rune(n))
		}
		r, n := utf8.DecodeRuneInString(delim)
		if n != len(delim) || n == 0 || r == utf8.RuneError || strings.ContainsAny(delim, "=\r\n") {
			return nil
		}
	}
	if attrs == "" {
		return m
	}
	for _, part := range strings.Split(attrs, delim) {
		k, v, ok := strings.Cut(part, "=")
		if !ok || !extensionKey(k) || len(m) >= 512 {
			return nil
		}
		if _, dup := m[k]; dup {
			return nil
		}
		m[k] = v
	}
	return m
}
func envelopeLabel(f string) string {
	switch f {
	case "rfc3164":
		return "RFC 3164"
	case "rfc5424":
		return "RFC 5424 v1"
	case "rfc3164-compatible":
		return "RFC 3164 兼容封装"
	case "rfc5424-compatible":
		return "RFC 5424 兼容封装"
	case "leef-syslog-compatible":
		return "LEEF 简化 Syslog 封装"
	case "pri":
		return "PRI 前缀"
	default:
		return "原始正文（无 Syslog 报文头）"
	}
}
func parserFormatLabel(t string) string {
	if t == "pipeline" {
		return "组合解析"
	}
	switch t {
	case "json":
		return "JSON"
	case "kv":
		return "KV 键值对"
	case "kv_quoted":
		return "KV 带引号"
	case "regex":
		return "Regex 正则"
	case "cef":
		return "CEF 0 / 1"
	case "leef":
		return "LEEF 1.0 / 2.0"
	case "syslog":
		return "Syslog 报文头 / 正文"
	default:
		return t
	}
}

// Opt-in quote-aware KV mode keeps historical literal KV behavior unchanged.
// Values starting with a quote may contain separators. Other backslashes stay literal.
func quotedKV(s, sep, assign string) map[string]string {
	if sep == "" || assign == "" {
		return nil
	}
	m := map[string]string{}
	for len(s) > 0 {
		if strings.HasPrefix(s, sep) {
			s = s[len(sep):]
			continue
		}
		k, rest, ok := strings.Cut(s, assign)
		k = strings.TrimSpace(k)
		if !ok || k == "" || len(k) > 128 || strings.Contains(k, sep) || strings.ContainsAny(k, "'\"\r\n") || len(m) >= 512 {
			return nil
		}
		if _, dup := m[k]; dup {
			return nil
		}
		// permit spaces before quotes only for separators other than whitespace
		if strings.TrimSpace(sep) != "" {
			rest = strings.TrimLeft(rest, " \t")
		}
		if len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'') {
			quote := rest[0]
			var b strings.Builder
			i := 1
			closed := false
			for i < len(rest) {
				ch := rest[i]
				i++
				if ch == quote {
					closed = true
					break
				}
				if ch == '\\' && i < len(rest) && (rest[i] == quote || rest[i] == '\\') {
					ch = rest[i]
					i++
				}
				b.WriteByte(ch)
			}
			if !closed {
				return nil
			}
			tail := rest[i:]
			if strings.TrimSpace(sep) != "" {
				tail = strings.TrimLeft(tail, " \t")
			}
			if tail != "" && !strings.HasPrefix(tail, sep) {
				return nil
			}
			m[k] = b.String()
			s = tail
		} else {
			v, tail, found := strings.Cut(rest, sep)
			m[k] = strings.TrimSpace(v)
			if !found {
				break
			}
			s = tail
		}
	}
	return m
}
