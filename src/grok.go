package main

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

// Extensions are registered at build time. Compile once, execute without I/O.
// Each decoder only sees its input and emits fields through runSteps' checks.
type stepDecoder func(string) map[string]string
type stepExtension struct {
	Label   string
	Compile func(ParseStep) (stepDecoder, error)
}

var stepExtensions = map[string]stepExtension{
	"grok": {"Grok 模式", compileGrok},
}

var grokTypes = map[string]string{
	"IP":       `[0-9A-Fa-f:.]+`,
	"IPV6":     `[0-9A-Fa-f:.]+`,
	"PORT":     `[0-9]{1,5}`,
	"NUMBER":   `[-+]?[0-9]+(?:\.[0-9]+)?`,
	"WORD":     `[\p{L}\p{N}_-]+`,
	"DATETIME": `[0-9]{4}[-/][0-9]{2}[-/][0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?`,
	"MAC":      `[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}`,
	"URL":      `https?://[^\s]+`,
	"DATA":     `.+?`,
}
var captureName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,63}$`)

func compileGrok(s ParseStep) (stepDecoder, error) {
	var pattern strings.Builder
	pattern.WriteString("^")
	names := map[string]string{}
	// %% quotes a literal percent, including a literal placeholder.
	for rest := s.Arg; rest != ""; {
		before, after, ok := strings.Cut(rest, "%")
		pattern.WriteString(regexp.QuoteMeta(before))
		if !ok {
			break
		}
		if strings.HasPrefix(after, "%") {
			pattern.WriteByte('%')
			rest = after[1:]
			continue
		}
		if !strings.HasPrefix(after, "{") {
			pattern.WriteByte('%')
			rest = after
			continue
		}
		token, tail, end := strings.Cut(after[1:], "}")
		kind, name, _ := strings.Cut(token, ":")
		expr := grokTypes[kind]
		if !end || expr == "" || !captureName.MatchString(name) || names[name] != "" || len(names) >= 64 {
			return nil, fmt.Errorf("Grok 类型或字段名无效、重复或超过 64 项")
		}
		names[name] = kind
		pattern.WriteString("(?P<" + name + ">" + expr + ")")
		rest = tail
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("需要 Grok 占位符，例如 %%{IP:src_ip}")
	}
	re, err := regexp.Compile(pattern.String() + "$")
	if err != nil {
		return nil, err
	}
	return func(input string) map[string]string {
		fields := extract(compiledParser{ParserRule: ParserRule{Type: "regex"}, re: re}, envelope{Body: input, Format: "raw"})
		for k, v := range fields {
			switch names[k] {
			case "IP", "IPV6":
				ip := net.ParseIP(v)
				if ip == nil || names[k] == "IPV6" && !strings.Contains(v, ":") {
					return nil
				}
			case "PORT":
				if !validStandard("src_port", v) {
					return nil
				}
			}
		}
		return fields
	}, nil
}
