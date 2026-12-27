package main

import (
	"fmt"
	"io"
	"strings"
)

// read returns the token, trimmed. The token is never printed or logged.
func (t *tokenFile) read() (string, error) {
	b, err := io.ReadAll(io.LimitReader(t.f, 4096))
	if err != nil {
		return "", fmt.Errorf("read --token-file: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// Close releases the checked handle.
func (t *tokenFile) Close() error { return t.f.Close() }
