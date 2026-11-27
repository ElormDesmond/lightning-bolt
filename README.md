# Lightning Bolt ⚡

> **A high-performance distributed password auditing framework written in Go.**

Lightning Bolt is a CGO-powered, smart-mask password cracker that runs locally or as a distributed manager-worker cluster. It wraps `libxcrypt` for native hash computation with zero runtime-allocation overhead in the hot path.

---

## ✨ Features

| Feature | Detail |
|---|---|
| **Smart-mask engine** | Hashcat-style placeholders: `?l` `?u` `?d` `?s` `?a` + literal prefix/suffix |
| **O(1)-memory generator** | Odometer algorithm — works on billion-candidate keyspaces without OOM |
| **CGO → libxcrypt** | Direct C bridge to `crypt_r` — no subprocess, no alloc in hot path |
| **Local crack** | Multi-threaded local auditing via `-mask` or `-wordlist` |
| **Distributed cluster** | Manager streams GOB-encoded batches to N workers over TCP |
| **TLS / mTLS / token auth** | Cluster transport hardening (Phase 2) |

---

## 🗂️ Project Structure

```
lightning-bolt/
├── cmd/lbolt/
│   └── main.go              # CLI router (crack / server / worker sub-commands)
├── internal/
│   ├── engine/
│   │   ├── engine.go        # CGO bridge wrapping libxcrypt crypt_r
│   │   ├── mask.go          # Smart-mask parser + odometer generator
│   │   └── mask_test.go     # Unit tests for keyspace & pattern generation
│   ├── cluster/
│   │   ├── manager.go       # Distributed server — streams mask/wordlist batches
│   │   ├── worker.go        # Distributed worker — processes GOB packets
│   │   └── protocol.go      # Network message packet definitions
│   └── generator/
│       └── generator.go     # Shared candidate-generation helpers
├── testdata/
│   ├── wordlist.txt         # Sample wordlist for testing
│   └── seeds.txt            # Seed words for mutation tests
├── gen_target_digits.go     # Dev helper: generates a test hash
├── go.mod
└── project_status.md        # Detailed milestone log
```

---

## 🚀 Usage

### Prerequisites

- Go 1.21+
- `libxcrypt-dev` (Linux): `sudo apt install libxcrypt-dev`

### Build

```bash
# Build the main binary
go build -o bolt ./cmd/lbolt

# Run tests
go test ./...
```

### Commands

```bash
# Local mask-based crack
./bolt crack -hash '<hash>' -mask 'prefix?d?d?d'

# Local wordlist crack
./bolt crack -hash '<hash>' -wordlist testdata/wordlist.txt

# Distributed — start the manager
./bolt server -addr 0.0.0.0:9000 -hash '<hash>' -mask 'prefix?d?d?d'

# Distributed — start a worker (on any machine)
./bolt worker -addr <manager-ip>:9000
```

### Mask Placeholders

| Placeholder | Character set |
|---|---|
| `?l` | `abcdefghijklmnopqrstuvwxyz` |
| `?u` | `ABCDEFGHIJKLMNOPQRSTUVWXYZ` |
| `?d` | `0123456789` |
| `?s` | Special characters |
| `?a` | All printable ASCII |

---

## ✅ Verified Tests

```bash
# Mask crack — cracked jokerlives001 in ~35ms
./bolt crack \
  -hash '$y$j9T$7pQfqSZqBOyVfnfKi6kND0$4SG79SV0zpLyLzzWLxyuvlR/NJ9RJ/RmximP7YaaqF4' \
  -mask 'jokerlives?d?d?d'

# Unit tests
go test ./internal/engine/   # PASS 0.007s
```

---

## ⚠️ Legal Notice

**For authorized password auditing only.** Use this tool exclusively on hashes you own or have explicit written permission to test. Unauthorized access to computer systems is illegal.

---

## 📄 License

MIT
