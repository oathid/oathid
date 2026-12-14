package session

// SupportedACR are the ACR values that OathID knows, from the lowest level to the
// highest level. The discovery document gives them as acr_values_supported.
var SupportedACR = []string{AAL1, AAL2}

// KnownACR returns the values of the OIDC parameter acr_values that OathID knows,
// each value one time, in the sequence of the request. OIDC Core, section 3.1.2.1,
// lists the values in the sequence of preference. OathID ignores the values that it
// does not know. If it knows no value, the result is empty: no requirement.
func KnownACR(values []string) []string {
	var out []string
	for _, v := range values {
		for _, known := range SupportedACR {
			if v == known && !contains(out, v) {
				out = append(out, v)
			}
		}
	}
	return out
}

// MeetsACR tells if the ACR value have satisfies the requirement want. An empty
// requirement and AAL1 are always satisfied. AAL2 needs AAL2.
func MeetsACR(have, want string) bool {
	return want != AAL2 || have == AAL2
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
