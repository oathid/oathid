package identity

import "testing"

// TestMaskEmailPreview is the mask of the preview of a sign-in link (record 0032,
// item 68): the first two characters and the last character of the local part, and
// the domain. A local part of 4 or fewer characters keeps the first character only.
func TestMaskEmailPreview(t *testing.T) {
	for in, want := range map[string]string{
		"ada.lovelace@example.com": "ad•••e@example.com",
		"adele@example.com":        "ad•••e@example.com",
		"abcd@example.com":         "a•••@example.com",
		"ada@example.com":          "a•••@example.com",
		"a@example.com":            "a•••@example.com",
		"élodie@example.fr":        "él•••e@example.fr",
		"invalid":                  "•••",
		"@example.com":             "•••",
	} {
		if got := MaskEmailPreview(in); got != want {
			t.Errorf("MaskEmailPreview(%q) = %q, want %q", in, got, want)
		}
	}
}
