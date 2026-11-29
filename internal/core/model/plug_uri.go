package model

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// PlugURI identifies a node in one ledger. An empty authority selects the
// client's default ledger. Ref is scalar and retains case for historical IDs.
type PlugURI struct {
	Authority string
	Ref       string
	Revision  *Natural
}

var dnsLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var decimalRevision = regexp.MustCompile("^(0|[1-9][0-9]*)$")

// ValidateNodeAuthority admits a canonical DNS endpoint without URL credentials,
// ports, IP literals, search-domain expansion or trailing root dots.
func ValidateNodeAuthority(host string) error {
	labels := strings.Split(host, ".")
	if _, err := netip.ParseAddr(host); err == nil || len(host) > 253 || len(labels) < 2 {
		return fmt.Errorf("node authority must be a fully qualified lowercase DNS name")
	}
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return fmt.Errorf("invalid DNS label in node authority")
		}
	}
	// DNS hostnames may not end in an all-numeric label (RFC 1123).
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return fmt.Errorf("numeric top-level node authority label")
	}
	return nil
}

func (u PlugURI) Validate() error {
	if u.Authority != "" {
		if err := ValidateNodeAuthority(u.Authority); err != nil {
			return err
		}
	}
	if u.Ref == "" || u.Ref == "." || u.Ref == ".." || strings.Contains(u.Ref, "\\") ||
		!utf8.ValidString(u.Ref) || strings.IndexFunc(u.Ref, unicode.IsControl) >= 0 {
		return fmt.Errorf("node URI requires one nonempty node reference segment")
	}
	if u.Revision != nil && !decimalRevision.MatchString(string(*u.Revision)) {
		return fmt.Errorf("node URI rev must be canonical nonnegative decimal")
	}
	if strings.Contains(u.Ref, "/") {
		const hint = "A flat node URI cannot contain a slash in its reference. Use a current slug in the URI if available, or pass the exact ID directly to the CLI or RPC."
		return &Error{Message: string(CodeUnsupported) + ": " + hint, Data: ErrorData{Code: CodeUnsupported, Hint: hint}}
	}
	return nil
}

func (u PlugURI) render(scheme string) string {
	if u.Validate() != nil || scheme == "https" && u.Authority == "" {
		return ""
	}
	result := scheme + "://" + u.Authority + "/" + url.PathEscape(u.Ref)
	if u.Revision != nil {
		result += "?rev=" + string(*u.Revision)
	}
	return result
}

func (u PlugURI) String() string { return u.render("plug") }
func (u PlugURI) HTTPS() string  { return u.render("https") }

func ParsePlugURI(raw string) (PlugURI, error) {
	if !strings.HasPrefix(raw, "plug://") {
		return PlugURI{}, fmt.Errorf("expected plug:// node URI")
	}
	return ParseNodeURI(raw)
}

// RetiredNodeDestination validates the authorized destination supplied by the
// ledger. A current slug can replace the ID only when the ID has no flat URI.
func RetiredNodeDestination(id, raw, authority string) (PlugURI, bool) {
	uri, err := ParsePlugURI(raw)
	if id == "" || err != nil || uri.Revision != nil || (authority != "" && uri.Authority != "" && uri.Authority != authority) {
		return PlugURI{}, false
	}
	if uri.Ref != id && ((PlugURI{Ref: id}).Validate() == nil || ValidateSlug(uri.Ref) != nil) {
		return PlugURI{}, false
	}
	return uri, true
}

// ParseNodeURI admits only the canonical flat spelling. Comparing the raw
// input also rejects alternate escaping, fragments, userinfo and extra queries.
func ParseNodeURI(raw string) (PlugURI, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "plug" && parsed.Scheme != "https" {
		return PlugURI{}, fmt.Errorf("expected plug:// or https:// node URI")
	}
	// A literal slash starts another segment and retains the historical
	// validation error. A slash decoded inside the single segment receives the
	// typed diagnostic from Validate.
	if parsed.User != nil {
		return PlugURI{}, fmt.Errorf("noncanonical node URI")
	}
	if strings.Contains(strings.TrimPrefix(parsed.EscapedPath(), "/"), "/") {
		return PlugURI{}, fmt.Errorf("node URI requires one nonempty node reference segment")
	}
	u := PlugURI{Authority: parsed.Host, Ref: strings.TrimPrefix(parsed.Path, "/")}
	if parsed.RawQuery != "" {
		digits, ok := strings.CutPrefix(parsed.RawQuery, "rev=")
		if !ok {
			return PlugURI{}, fmt.Errorf("unknown node URI query")
		}
		rev := Natural(digits)
		u.Revision = &rev
	}
	if err := u.Validate(); err != nil {
		return PlugURI{}, err
	}
	if u.render(parsed.Scheme) != raw {
		return PlugURI{}, fmt.Errorf("noncanonical node URI")
	}
	return u, nil
}
