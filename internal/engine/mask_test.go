package engine

import (
	"testing"
)

func TestParseMask(t *testing.T) {
	tests := []struct {
		pattern  string
		keyspace uint64
		wantErr  bool
	}{
		{"?d?d?d", 1000, false},
		{"Admin?d", 10, false},
		{"?u?l?d", 26 * 26 * 10, false},
		{"??test??", 1, false},
		{"?x", 0, true},
		{"?d?", 0, true},
	}

	for _, tt := range tests {
		m, err := ParseMask(tt.pattern)
		if (err != nil) != tt.wantErr {
			t.Errorf("ParseMask(%q) error = %v, wantErr %v", tt.pattern, err, tt.wantErr)
			continue
		}
		if !tt.wantErr && m.Keyspace() != tt.keyspace {
			t.Errorf("ParseMask(%q) keyspace = %d, want %d", tt.pattern, m.Keyspace(), tt.keyspace)
		}
	}
}

func TestMaskGenerate(t *testing.T) {
	m, err := ParseMask("A?d?d")
	if err != nil {
		t.Fatalf("Failed to parse mask: %v", err)
	}

	if m.Keyspace() != 100 {
		t.Fatalf("Expected keyspace 100, got %d", m.Keyspace())
	}

	// Test bounds and intermediate generation
	tests := []struct {
		idx  uint64
		want string
	}{
		{0, "A00"},
		{1, "A01"},
		{9, "A09"},
		{10, "A10"},
		{99, "A99"},
		{100, ""}, // Out of bounds
	}

	for _, tt := range tests {
		got := m.Generate(tt.idx)
		if got != tt.want {
			t.Errorf("Generate(%d) = %q, want %q", tt.idx, got, tt.want)
		}
	}
}
