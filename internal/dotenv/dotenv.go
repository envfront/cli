// Package dotenv parses and serializes .env files.
package dotenv

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// Parse reads KEY=VALUE lines. Supports comments, blank lines, `export `,
// single quotes (literal), double quotes (escapes, may span lines), and
// unquoted values with trailing ` # comment`.
func Parse(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	lineNo := 0
	first := true
	for sc.Scan() {
		lineNo++
		text := strings.TrimSuffix(sc.Text(), "\r") // CRLF files
		if first {
			text = strings.TrimPrefix(text, "\ufeff") // UTF-8 BOM
			first = false
		}
		line := strings.TrimSpace(text)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		line = strings.TrimSpace(line)
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("line %d: expected KEY=VALUE", lineNo)
		}
		key := strings.TrimSpace(line[:eq])
		if key == "" {
			return nil, fmt.Errorf("line %d: empty key", lineNo)
		}
		raw := strings.TrimSpace(line[eq+1:])
		var val string
		switch {
		case strings.HasPrefix(raw, `"`):
			// gather until unescaped closing quote, possibly across lines
			buf := raw[1:]
			for {
				if idx := closingQuote(buf); idx >= 0 {
					val = unescape(buf[:idx])
					break
				}
				if !sc.Scan() {
					return nil, fmt.Errorf("line %d: unterminated double quote", lineNo)
				}
				lineNo++
				buf += "\n" + strings.TrimSuffix(sc.Text(), "\r")
			}
		case strings.HasPrefix(raw, `'`):
			end := strings.IndexByte(raw[1:], '\'')
			if end < 0 {
				return nil, fmt.Errorf("line %d: unterminated single quote", lineNo)
			}
			val = raw[1 : 1+end]
		default:
			if i := strings.Index(raw, " #"); i >= 0 {
				raw = raw[:i]
			}
			val = strings.TrimSpace(raw)
		}
		out[key] = val
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ParseString is Parse over a string.
func ParseString(s string) (map[string]string, error) {
	return Parse(strings.NewReader(s))
}

func closingQuote(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case '"':
			b.WriteByte('"')
		case '\\':
			b.WriteByte('\\')
		case '$':
			b.WriteByte('$')
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

var plain = regexp.MustCompile(`^[A-Za-z0-9_./:@+=,%~-]+$`)

// Quote renders a value safely.
func Quote(v string) string {
	if v != "" && plain.MatchString(v) {
		return v
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return `"` + r.Replace(v) + `"`
}

// Serialize renders sorted KEY=VALUE lines with an optional key prefix.
func Serialize(values map[string]string, prefix string) string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(prefix + k + "=" + Quote(values[k]) + "\n")
	}
	return b.String()
}
