package gedition

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validUTF8Strings(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		if i+1 >= len(raw) {
			return false
		}
		i++
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return false
		}
		code, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		switch {
		case code >= 0xd800 && code <= 0xdbff:
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		case code >= 0xdc00 && code <= 0xdfff:
			return false
		}
	}
	return true
}

// decodeStrictJSON decodes exactly one JSON object into dst while rejecting
// invalid UTF-8, unpaired surrogates, duplicate keys, unknown fields, and
// trailing tokens.
func decodeStrictJSON(raw []byte, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return fmt.Errorf("gedition: empty JSON payload")
	}
	if !validUTF8Strings(raw) {
		return fmt.Errorf("gedition: invalid UTF-8 or unpaired surrogate")
	}
	if err := checkUniqueJSONKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("gedition: decode json: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("gedition: trailing data after JSON value")
	}
	return nil
}

// decodeStrictObjectMap decodes one JSON object into an exact member map,
// rejecting non-objects, duplicate members, invalid UTF-8, and trailing data.
func decodeStrictObjectMap(raw []byte) (map[string]json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("gedition: empty JSON payload")
	}
	if !validUTF8Strings(raw) {
		return nil, fmt.Errorf("gedition: invalid UTF-8 or unpaired surrogate")
	}
	if err := checkUniqueJSONKeys(raw); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("gedition: expected JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var out map[string]json.RawMessage
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("gedition: decode object: %w", err)
	}
	if out == nil {
		return nil, fmt.Errorf("gedition: expected JSON object")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("gedition: trailing data after JSON object")
	}
	return out, nil
}

func checkUniqueJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("gedition: invalid JSON: %w", err)
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return fmt.Errorf("gedition: invalid JSON object key: %w", err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return fmt.Errorf("gedition: non-string object key")
				}
				if seen[key] {
					return fmt.Errorf("gedition: duplicate JSON member %q", key)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return fmt.Errorf("gedition: unterminated JSON object")
			}
		case json.Delim('['):
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return fmt.Errorf("gedition: unterminated JSON array")
			}
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("gedition: trailing JSON token")
	}
	return nil
}

func frameStrings(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(strconv.Itoa(len(p)))
		b.WriteByte(':')
		b.WriteString(p)
		b.WriteByte('|')
	}
	return b.String()
}
