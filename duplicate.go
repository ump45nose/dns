package dns

import "strings"

//go:generate go run duplicate_generate.go

// IsDuplicate checks of r1 and r2 are duplicates of each other, excluding the TTL.
// So this means the header data is equal *and* the RDATA is the same. Returns true
// if so, otherwise false. It's a protocol violation to have identical RRs in a message.
func IsDuplicate(r1, r2 RR) bool {
	// Check whether the record header is identical.
	if !r1.Header().isDuplicate(r2.Header()) {
		return false
	}

	// Check whether the RDATA is identical.
	return r1.isDuplicate(r2)
}

func (r1 *RR_Header) isDuplicate(_r2 RR) bool {
	r2, ok := _r2.(*RR_Header)
	if !ok {
		return false
	}
	if r1.Class != r2.Class {
		return false
	}
	if r1.Rrtype != r2.Rrtype {
		return false
	}
	if !isDuplicateName(r1.Name, r2.Name) {
		return false
	}
	// ignore TTL
	return true
}

// isDuplicateName checks if the domain names s1 and s2 are equal.
func isDuplicateName(s1, s2 string) bool {
	if !strings.ContainsRune(s1, '\\') && !strings.ContainsRune(s2, '\\') {
		return equal(s1, s2)
	}
	// Escapes can encode the same wire name in different ways, e.g. a.example.
	// and \097.example. Compare the uncompressed wire format instead.
	var buf1, buf2 [256]byte
	n1, err1 := PackDomainName(s1, buf1[:], 0, nil, false)
	n2, err2 := PackDomainName(s2, buf2[:], 0, nil, false)
	if err1 != nil || err2 != nil {
		// Keep the presentation-format comparison for invalid names.
		return equal(s1, s2)
	}
	return equalWireNames(buf1[:n1], buf2[:n2])
}

// equalWireNames compares two uncompressed wire-format domain names
// case-insensitively as ASCII.
func equalWireNames(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		ai, bi := a[i], b[i]
		if ai >= 'A' && ai <= 'Z' {
			ai |= 'a' - 'A'
		}
		if bi >= 'A' && bi <= 'Z' {
			bi |= 'a' - 'A'
		}
		if ai != bi {
			return false
		}
	}
	return true
}
