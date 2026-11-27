package generator

import (
	"strings"
)

// Generate expands a list of seed base words by applying mutations (case changes,
// combinations, and common numeric suffixes) to produce a larger set of candidate passwords.
func Generate(baseWords []string) []string {
	seen := make(map[string]bool)
	var candidates []string

	add := func(w string) {
		w = strings.TrimSpace(w)
		if w != "" && !seen[w] {
			seen[w] = true
			candidates = append(candidates, w)
		}
	}

	// 1. Add base words and basic case mutations
	for _, w := range baseWords {
		add(w)
		add(strings.ToLower(w))
		add(strings.ToUpper(w))
		if len(w) > 0 {
			// Title case (e.g., "joker" -> "Joker")
			add(strings.ToUpper(w[:1]) + strings.ToLower(w[1:]))
		}
	}

	// 2. Pair combinations (e.g., "joker" + "lives" -> "jokerlives")
	for i := 0; i < len(baseWords); i++ {
		for j := 0; j < len(baseWords); j++ {
			w1 := baseWords[i]
			w2 := baseWords[j]

			// Simple concatenation
			comb := w1 + w2
			add(comb)
			add(strings.ToLower(comb))
			add(strings.ToUpper(comb))

			// Title combination (e.g. "JokerLives")
			if len(w1) > 0 && len(w2) > 0 {
				t1 := strings.ToUpper(w1[:1]) + strings.ToLower(w1[1:])
				t2 := strings.ToUpper(w2[:1]) + strings.ToLower(w2[1:])
				add(t1 + t2)
			}
		}
	}

	// Common numeric suffixes and special characters
	suffixes := []string{
		"123", "123456", "12345678", "1234567890",
		"0987654321", "098765432", "1", "2024", "2025", "2026", "!",
	}

	// 3. Append suffixes to all current candidates
	currentCount := len(candidates)
	for i := 0; i < currentCount; i++ {
		cand := candidates[i]
		for _, suff := range suffixes {
			add(cand + suff)
		}
	}

	return candidates
}

// GenerateWithClue creates candidates based on a target length, a base keyword name,
// and a character set type (dg: digits, alp: alphabets, digalp: alphanumeric, das: digits/alphabets/symbols).
func GenerateWithClue(length int, name string, charsetType string) []string {
	var candidates []string
	seen := make(map[string]bool)

	add := func(w string) {
		if len(w) == length && !seen[w] {
			seen[w] = true
			candidates = append(candidates, w)
		}
	}

	// Determine the character set
	var charset string
	switch charsetType {
	case "dg":
		charset = "0123456789"
	case "alp":
		charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	case "digalp":
		charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	case "das":
		charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+-=[]{}|;':\",./<>?"
	default:
		charset = "0123456789"
	}

	// If no name keyword is provided, generate pure combination space of the given length
	if name == "" {
		paddings := generatePaddings(length, charset, 100000)
		for _, p := range paddings {
			add(p)
		}
		return candidates
	}

	// Generate case variations of the base name
	var nameVariations []string
	nameVariations = append(nameVariations, name)
	nameVariations = append(nameVariations, strings.ToLower(name))
	nameVariations = append(nameVariations, strings.ToUpper(name))
	if len(name) > 0 {
		nameVariations = append(nameVariations, strings.ToUpper(name[:1])+strings.ToLower(name[1:]))
	}

	for _, n := range nameVariations {
		remLen := length - len(n)
		if remLen < 0 {
			continue // Keyword is already longer than target length
		}
		if remLen == 0 {
			add(n)
			continue
		}

		// Proactively add repeating character paddings (highly common and fast)
		for i := 0; i < len(charset); i++ {
			p := strings.Repeat(string(charset[i]), remLen)
			add(n + p)
			add(p + n)
		}

		// Generate combinations up to a max count to avoid OOM
		paddings := generatePaddings(remLen, charset, 100000)
		for _, p := range paddings {
			add(n + p)
			add(p + n)
		}
	}

	return candidates
}

// generatePaddings recursively generates all permutations of length 'remLen' over 'charset' up to 'maxCount'.
func generatePaddings(remLen int, charset string, maxCount int) []string {
	var results []string
	var current []byte

	var backtrack func(depth int)
	backtrack = func(depth int) {
		if len(results) >= maxCount {
			return
		}
		if depth == remLen {
			results = append(results, string(current))
			return
		}
		for i := 0; i < len(charset); i++ {
			current = append(current, charset[i])
			backtrack(depth + 1)
			current = current[:len(current)-1]
		}
	}

	backtrack(0)
	return results
}
