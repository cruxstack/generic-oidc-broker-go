package cognito

import (
	"fmt"
	"slices"
	"strings"
)

// A ListUsers filter is `AttributeName Filter-Type "AttributeValue"`, where
// Filter-Type is = (exact) or ^= (prefix), and a quote or backslash in the
// value is escaped with a backslash. An empty filter matches every user.
// https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_ListUsers.html

// filterAttributes are the attributes a filter may search.
var filterAttributes = []string{
	"username", "email", "phone_number", "name", "given_name", "family_name",
	"preferred_username", "cognito:user_status", "status", "sub",
}

const maxFilterLength = 256

// filter is a parsed ListUsers filter.
type filter struct {
	attribute string
	prefix    bool
	value     string
}

// parseFilter parses a ListUsers filter. It returns nil for an empty one.
func parseFilter(s string) (*filter, error) {
	invalid := func(why string) error {
		return apiErr("InvalidParameterException", fmt.Sprintf("Invalid filter %q: %s", s, why))
	}
	if len(s) > maxFilterLength {
		return nil, invalid(fmt.Sprintf("longer than %d characters", maxFilterLength))
	}
	rest := strings.TrimSpace(s)
	if rest == "" {
		return nil, nil
	}

	var f filter
	quoted := strings.HasPrefix(rest, `"`)
	rest = strings.TrimPrefix(rest, `"`)
	end := strings.IndexFunc(rest, func(r rune) bool {
		return !(r == '_' || r == ':' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	})
	if end <= 0 {
		return nil, invalid("expected an attribute name")
	}
	f.attribute, rest = rest[:end], rest[end:]
	if quoted {
		var ok bool
		if rest, ok = strings.CutPrefix(rest, `"`); !ok {
			return nil, invalid("unterminated attribute name")
		}
	}
	if !slices.Contains(filterAttributes, f.attribute) {
		return nil, invalid(fmt.Sprintf("%s cannot be searched; searchable attributes are %s", f.attribute, strings.Join(filterAttributes, ", ")))
	}

	rest = strings.TrimSpace(rest)
	switch {
	case strings.HasPrefix(rest, "^="):
		f.prefix, rest = true, rest[2:]
	case strings.HasPrefix(rest, "="):
		rest = rest[1:]
	default:
		return nil, invalid("expected = or ^=")
	}

	rest = strings.TrimSpace(rest)
	if !strings.HasPrefix(rest, `"`) {
		return nil, invalid("the value must be in double quotes")
	}
	var value strings.Builder
	closed := false
	i := 1
	for ; i < len(rest); i++ {
		switch c := rest[i]; {
		case c == '\\' && i+1 < len(rest):
			i++
			value.WriteByte(rest[i])
		case c == '"':
			closed = true
		default:
			value.WriteByte(c)
		}
		if closed {
			break
		}
	}
	if !closed {
		return nil, invalid("unterminated value")
	}
	if strings.TrimSpace(rest[i+1:]) != "" {
		return nil, invalid("unexpected text after the value")
	}
	f.value = value.String()
	return &f, nil
}

// matches reports whether u matches the filter. username and status are
// compared case-sensitively, everything else case-insensitively.
func (f *filter) matches(u *User) bool {
	if f == nil {
		return true
	}
	var actual string
	sensitive := false
	switch f.attribute {
	case "username":
		actual, sensitive = u.Username, true
	case "status":
		actual, sensitive = "Enabled", true
		if !u.Enabled {
			actual = "Disabled"
		}
	case "cognito:user_status":
		actual = u.Status
	default:
		var ok bool
		if actual, ok = u.Attributes[f.attribute]; !ok {
			return false
		}
	}
	want := f.value
	if !sensitive {
		actual, want = strings.ToLower(actual), strings.ToLower(want)
	}
	if f.prefix {
		return strings.HasPrefix(actual, want)
	}
	return actual == want
}
