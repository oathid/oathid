package connectors

import "unicode/utf16"

// The data_coding values of SMPP 3.4 that sms.smpp uses.
const (
	// codingDefault is the default alphabet of the SMSC: the GSM 7-bit default
	// alphabet (3GPP TS 23.038), one septet in each octet.
	codingDefault = 0x00
	// codingLatin1 is ISO 8859-1.
	codingLatin1 = 0x03
	// codingUCS2 is UCS-2: UTF-16 in big-endian byte order.
	codingUCS2 = 0x08
)

// gsmEscape is the escape to the extension table of the GSM 7-bit default alphabet.
const gsmEscape = 0x1B

// gsmBasic is the basic character set of the GSM 7-bit default alphabet (3GPP TS
// 23.038, section 6.2.1). The index is the septet. The septet 0x1B is the escape:
// it has no character.
var gsmBasic = [128]rune{
	'@', '£', '$', '¥', 'è', 'é', 'ù', 'ì', 'ò', 'Ç', '\n', 'Ø', 'ø', '\r', 'Å', 'å',
	'Δ', '_', 'Φ', 'Γ', 'Λ', 'Ω', 'Π', 'Ψ', 'Σ', 'Θ', 'Ξ', -1, 'Æ', 'æ', 'ß', 'É',
	' ', '!', '"', '#', '¤', '%', '&', '\'', '(', ')', '*', '+', ',', '-', '.', '/',
	'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', ':', ';', '<', '=', '>', '?',
	'¡', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O',
	'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'Ä', 'Ö', 'Ñ', 'Ü', '§',
	'¿', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
	'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'ä', 'ö', 'ñ', 'ü', 'à',
}

// gsmExtension is the extension table of the GSM 7-bit default alphabet (3GPP TS
// 23.038, section 6.2.1.1): a character after the escape.
var gsmExtension = map[rune]byte{
	'\f': 0x0A, '^': 0x14, '{': 0x28, '}': 0x29, '\\': 0x2F, '[': 0x3C, '~': 0x3D, ']': 0x3E, '|': 0x40, '€': 0x65,
}

// gsmIndex is the septet of each character of the basic character set.
var gsmIndex = func() map[rune]byte {
	m := make(map[rune]byte, len(gsmBasic))
	for i, r := range gsmBasic {
		if r >= 0 {
			m[r] = byte(i)
		}
	}
	return m
}()

// The encodings of the configuration of sms.smpp.
const (
	encodingGSM7   = "gsm7"
	encodingLatin1 = "latin1"
	encodingUCS2   = "ucs2"
)

// encodeText encodes the text of an SMS for SMPP with the encoding:
//   - gsm7 (the default): if the GSM 7-bit default alphabet has each character, the
//     result is one septet in each octet with the data_coding 0.
//   - latin1: if ISO 8859-1 has each character, the result is one octet for each
//     character with the data_coding 3.
//
// Else, and for ucs2, the result is UCS-2 with the data_coding 8. A character
// outside the Basic Multilingual Plane becomes a UTF-16 surrogate pair.
func encodeText(text, encoding string) (data []byte, coding byte) {
	switch encoding {
	case "", encodingGSM7:
		if out, ok := encodeGSM7(text); ok {
			return out, codingDefault
		}
	case encodingLatin1:
		if out, ok := encodeLatin1(text); ok {
			return out, codingLatin1
		}
	}
	u := utf16.Encode([]rune(text))
	out := make([]byte, 0, 2*len(u))
	for _, c := range u {
		out = append(out, byte(c>>8), byte(c))
	}
	return out, codingUCS2
}

// encodeGSM7 returns the septets of the text, one in each octet. It returns false
// if the GSM 7-bit default alphabet does not have a character of the text.
func encodeGSM7(text string) ([]byte, bool) {
	out := make([]byte, 0, len(text))
	for _, r := range text {
		if b, ok := gsmIndex[r]; ok {
			out = append(out, b)
		} else if b, ok := gsmExtension[r]; ok {
			out = append(out, gsmEscape, b)
		} else {
			return nil, false
		}
	}
	return out, true
}

// encodeLatin1 returns the ISO 8859-1 octets of the text. It returns false if ISO
// 8859-1 does not have a character of the text.
func encodeLatin1(text string) ([]byte, bool) {
	out := make([]byte, 0, len(text))
	for _, r := range text {
		if r > 0xFF {
			return nil, false
		}
		out = append(out, byte(r))
	}
	return out, true
}
