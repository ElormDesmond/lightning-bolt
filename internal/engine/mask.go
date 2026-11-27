package engine

import (
	"fmt"
)

// Mask represents a pattern of characters to generate candidate passwords.
type Mask struct {
	pattern  string
	charSets [][]rune
	keyspace uint64
}

// ParseMask parses a mask pattern containing standard placeholders (e.g. ?l, ?u, ?d, ?s, ?a)
// and returns a Mask object.
func ParseMask(pattern string) (*Mask, error) {
	var charSets [][]rune
	runes := []rune(pattern)
	for i := 0; i < len(runes); i++ {
		if runes[i] == '?' {
			if i+1 < len(runes) {
				next := runes[i+1]
				var set []rune
				switch next {
				case 'l':
					set = []rune("abcdefghijklmnopqrstuvwxyz")
				case 'u':
					set = []rune("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
				case 'd':
					set = []rune("0123456789")
				case 's':
					set = []rune(" !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
				case 'a':
					set = []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
				case '?':
					set = []rune{'?'}
				default:
					return nil, fmt.Errorf("unknown mask placeholder ?%c", next)
				}
				charSets = append(charSets, set)
				i++ // skip the placeholder character
			} else {
				return nil, fmt.Errorf("trailing '?' at the end of mask")
			}
		} else {
			charSets = append(charSets, []rune{runes[i]})
		}
	}

	// Calculate keyspace
	var keyspace uint64 = 1
	for _, set := range charSets {
		if len(set) == 0 {
			continue
		}
		// Prevent overflow
		if keyspace > (1<<64-1)/uint64(len(set)) {
			return nil, fmt.Errorf("mask keyspace is too large (overflows uint64)")
		}
		keyspace *= uint64(len(set))
	}

	return &Mask{
		pattern:  pattern,
		charSets: charSets,
		keyspace: keyspace,
	}, nil
}

// Keyspace returns the total number of candidate combinations represented by the mask.
func (m *Mask) Keyspace() uint64 {
	return m.keyspace
}

// Generate constructs the candidate string at the given index (from 0 to keyspace-1).
// It uses an odometer-like algorithm to construct the string efficiently.
func (m *Mask) Generate(idx uint64) string {
	if idx >= m.keyspace {
		return ""
	}
	res := make([]rune, len(m.charSets))
	temp := idx
	for i := len(m.charSets) - 1; i >= 0; i-- {
		set := m.charSets[i]
		if len(set) == 0 {
			res[i] = 0
			continue
		}
		mod := temp % uint64(len(set))
		res[i] = set[mod]
		temp /= uint64(len(set))
	}
	return string(res)
}
