package main

import (
	"fmt"
	"strconv"
	"strings"
)

// The parse of the WWW-Authenticate header (RFC 9110, section 11.6.1) for the
// step-up challenge of RFC 9470. The SDKs implement the same rules:
//
//   - The header is a list of challenges: a scheme, then a token68 or a list of
//     parameters. Commas separate the parameters and the challenges.
//   - The scheme and the parameter names are not case-sensitive.
//   - A parameter value is a token or a quoted string. A backslash in a quoted
//     string escapes the next character. A value without quotes ends at the next
//     comma or space.
//   - Two or more header lines are one list, in their sequence.
//   - The step-up challenge is the first challenge with the scheme Bearer and the
//     parameter error = insufficient_user_authentication.
//   - max_age is a decimal integer of 0 or more. Another value gives no max_age.

// challenge is one challenge of a WWW-Authenticate header.
type challenge struct {
	scheme string
	params map[string]string
}

// stepUp is the result of the parse.
type stepUp struct {
	StepUp    bool    `json:"step_up"`
	ACRValues *string `json:"acr_values"`
	MaxAge    *int    `json:"max_age"`
}

func isTChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

func isToken68Char(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("-._~+/", c) >= 0
}

// lexer reads a header value.
type lexer struct {
	s string
	i int
}

func (l *lexer) skipSpace() {
	for l.i < len(l.s) && (l.s[l.i] == ' ' || l.s[l.i] == '\t') {
		l.i++
	}
}

func (l *lexer) token() string {
	start := l.i
	for l.i < len(l.s) && isTChar(l.s[l.i]) {
		l.i++
	}
	return l.s[start:l.i]
}

func (l *lexer) quoted() (string, error) {
	l.i++ // the opening quote
	var b strings.Builder
	for l.i < len(l.s) {
		c := l.s[l.i]
		switch c {
		case '\\':
			if l.i+1 >= len(l.s) {
				return "", fmt.Errorf("a backslash at the end of the header")
			}
			b.WriteByte(l.s[l.i+1])
			l.i += 2
		case '"':
			l.i++
			return b.String(), nil
		default:
			b.WriteByte(c)
			l.i++
		}
	}
	return "", fmt.Errorf("a quoted string without its end")
}

// paramAhead tells if a parameter (a token, then "=") starts at the position.
// It returns false for a token68 that ends with "=".
func (l *lexer) paramAhead() bool {
	j := l.i
	for j < len(l.s) && isTChar(l.s[j]) {
		j++
	}
	if j == l.i {
		return false
	}
	for j < len(l.s) && (l.s[j] == ' ' || l.s[j] == '\t') {
		j++
	}
	if j >= len(l.s) || l.s[j] != '=' {
		return false
	}
	// "a==" is a token68, not a parameter.
	return j+1 >= len(l.s) || l.s[j+1] != '='
}

// parseChallenges parses the values of the WWW-Authenticate header lines.
func parseChallenges(lines []string) ([]challenge, error) {
	l := &lexer{s: strings.Join(lines, ", ")}
	var out []challenge
	for {
		for l.i < len(l.s) && (l.s[l.i] == ',' || l.s[l.i] == ' ' || l.s[l.i] == '\t') {
			l.i++
		}
		if l.i >= len(l.s) {
			return out, nil
		}
		scheme := l.token()
		if scheme == "" {
			return nil, fmt.Errorf("no scheme at position %d", l.i)
		}
		c := challenge{scheme: strings.ToLower(scheme), params: map[string]string{}}
		l.skipSpace()
		if l.i < len(l.s) && l.s[l.i] != ',' && !l.paramAhead() {
			// A token68.
			for l.i < len(l.s) && isToken68Char(l.s[l.i]) {
				l.i++
			}
			for l.i < len(l.s) && l.s[l.i] == '=' {
				l.i++
			}
			out = append(out, c)
			continue
		}
		for l.paramAhead() {
			name := strings.ToLower(l.token())
			l.skipSpace()
			l.i++ // "="
			l.skipSpace()
			var value string
			if l.i < len(l.s) && l.s[l.i] == '"' {
				v, err := l.quoted()
				if err != nil {
					return nil, err
				}
				value = v
			} else {
				// RFC 9110 permits only a token. Some servers send other
				// characters, for example an acr value "urn:...". The parse
				// takes all characters to the next comma or space.
				start := l.i
				for l.i < len(l.s) && l.s[l.i] != ',' && l.s[l.i] != ' ' && l.s[l.i] != '\t' {
					l.i++
				}
				value = l.s[start:l.i]
			}
			if _, dup := c.params[name]; !dup {
				c.params[name] = value
			}
			l.skipSpace()
			if l.i >= len(l.s) || l.s[l.i] != ',' {
				break
			}
			// After a comma: the next parameter of this challenge, or a new
			// challenge.
			save := l.i
			for l.i < len(l.s) && (l.s[l.i] == ',' || l.s[l.i] == ' ' || l.s[l.i] == '\t') {
				l.i++
			}
			if !l.paramAhead() {
				l.i = save
				break
			}
		}
		out = append(out, c)
	}
}

// parseStepUp returns the step-up challenge of the header lines. A header that
// the parser cannot read gives no step-up challenge.
func parseStepUp(lines []string) stepUp {
	chs, err := parseChallenges(lines)
	if err != nil {
		return stepUp{}
	}
	for _, c := range chs {
		if c.scheme != "bearer" || c.params["error"] != "insufficient_user_authentication" {
			continue
		}
		r := stepUp{StepUp: true}
		if v, ok := c.params["acr_values"]; ok {
			r.ACRValues = &v
		}
		if v, ok := c.params["max_age"]; ok && v != "" && strings.Trim(v, "0123456789") == "" {
			if n, err := strconv.Atoi(v); err == nil {
				r.MaxAge = &n
			}
		}
		return r
	}
	return stepUp{}
}

// wwwVector is a vector of www-authenticate.json.
type wwwVector struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Headers     []string `json:"headers"`
	Expect      stepUp   `json:"expect"`
}

// buildWWWAuthenticate makes the vectors of www-authenticate.json. The expected
// result of each case must be the result of the parser.
func buildWWWAuthenticate(*spec) (any, int, error) { return wwwFrom(wwwCases) }

func wwwFrom(cases []wwwCase) (any, int, error) {
	var out []wwwVector
	for _, c := range cases {
		got := parseStepUp(c.headers)
		if got.StepUp != c.want.StepUp || !equalStr(got.ACRValues, c.want.ACRValues) || !equalInt(got.MaxAge, c.want.MaxAge) {
			return nil, 0, fmt.Errorf("%s: the parser gives %+v, the case expects %+v", c.id, got, c.want)
		}
		out = append(out, wwwVector{ID: c.id, Description: c.desc, Headers: c.headers, Expect: c.want})
	}
	return out, len(out), nil
}
