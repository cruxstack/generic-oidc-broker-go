package store

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSealer(t *testing.T) {
	s, err := newSealer(strings.Repeat("s", 32))
	require.NoError(t, err)

	sealed := s.seal("CODE1", []byte(`{"sub":"x"}`))
	assert.NotContains(t, string(sealed), "sub", "values are encrypted")

	opened, err := s.open("CODE1", sealed)
	require.NoError(t, err)
	assert.Equal(t, `{"sub":"x"}`, string(opened))

	_, err = s.open("CODE2", sealed)
	assert.Error(t, err, "a value can't be moved to another code")

	_, err = s.open("CODE1", []byte(`{"sub":"forged"}`))
	assert.Error(t, err, "values written without the key are rejected")

	other, err := newSealer(strings.Repeat("o", 32))
	require.NoError(t, err)
	_, err = other.open("CODE1", sealed)
	assert.Error(t, err, "values sealed with another secret are rejected")
}
