package platform

import "unicode/utf8"

// Clip returns s, or its first n bytes (whole characters) and "…" when it is
// longer. Text another system sent goes through it before it is logged, put in
// an error or kept: the sender must not decide how much that is.
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && cut > n-utf8.UTFMax && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
