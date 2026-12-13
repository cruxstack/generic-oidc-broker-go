package cognito

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseFilter(t *testing.T) {
	cases := []struct {
		in   string
		want *filter
	}{
		{``, nil},
		{`   `, nil},
		{`email = "a@example.com"`, &filter{"email", false, "a@example.com"}},
		{`email="a@example.com"`, &filter{"email", false, "a@example.com"}},
		{`  given_name ^= "Al"  `, &filter{"given_name", true, "Al"}},
		{`"email" = "a@example.com"`, &filter{"email", false, "a@example.com"}},
		{`cognito:user_status = "CONFIRMED"`, &filter{"cognito:user_status", false, "CONFIRMED"}},
		{`name = "say \"hi\""`, &filter{"name", false, `say "hi"`}},
		{`name = "back\\slash"`, &filter{"name", false, `back\slash`}},
		{`name = ""`, &filter{"name", false, ""}},
	}
	for _, tc := range cases {
		got, err := parseFilter(tc.in)
		require.NoError(t, err, tc.in)
		assert.Equal(t, tc.want, got, tc.in)
	}
}

func TestParseFilter_Rejects(t *testing.T) {
	for _, in := range []string{
		`email`,
		`email =`,
		`email = a@example.com`,
		`email = "unterminated`,
		`email != "a"`,
		`email = "a" and name = "b"`,
		`custom:team = "x"`,
		`locale = "en"`,
		`= "x"`,
		`"email = "x"`,
		`email = "` + strings.Repeat("a", 250) + `"`,
	} {
		_, err := parseFilter(in)
		var apiError *APIError
		require.ErrorAs(t, err, &apiError, in)
		assert.Equal(t, "InvalidParameterException", apiError.Type, in)
	}
}

func TestFilterMatches(t *testing.T) {
	u := &User{
		Username: "google_123", Status: StatusExternal, Enabled: true,
		Attributes: map[string]string{"email": "Alice@Example.com", "name": "Alice", "sub": "abc"},
	}
	for in, want := range map[string]bool{
		``:                            true,
		`email = "alice@example.com"`: true,
		`email ^= "ALICE"`:            true,
		`email = "alice"`:             false,
		`username = "google_123"`:     true,
		`username = "GOOGLE_123"`:     false,
		`username ^= "google_"`:       true,
		`status = "Enabled"`:          true,
		`status = "enabled"`:          false,
		`cognito:user_status = "external_provider"`: true,
		`family_name = ""`:                          false,
		`sub = "abc"`:                               true,
	} {
		f, err := parseFilter(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, f.matches(u), in)
	}
}
