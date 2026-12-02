package main

import "math"

// ====================================================================
//  SHANNON ENTROPY (used by several analyzers)
// ====================================================================

// shannonEntropy returns bits/byte entropy of a buffer (0..8).
func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var freq [256]int
	for _, c := range b {
		freq[c]++
	}
	var h float64
	n := float64(len(b))
	for _, f := range freq {
		if f == 0 {
			continue
		}
		p := float64(f) / n
		h -= p * math.Log2(p)
	}
	return h
}

// entropyGrade labels an entropy value.
func entropyGrade(h float64) string {
	switch {
	case h >= 7.5:
		return "very-high (packed/encrypted)"
	case h >= 6.5:
		return "high (compressed/encoded)"
	case h >= 5.0:
		return "moderate"
	case h >= 3.0:
		return "low"
	default:
		return "very-low (plain/structured)"
	}
}
