# Project Status: Lightning Bolt ⚡

This document summarizes the architecture, achievements, verification tests, and planned enhancements for the **Lightning Bolt** distributed password auditing framework.

## 📋 Project Overview
Lightning Bolt is a high-performance distributed password auditing tool.
* **Engine**: CGO bridge to native `libxcrypt` (`crypt_r`), avoiding runtime allocation overhead.
* **Architecture**: Phase 2 distributed manager-worker cluster communicating via GOB over TCP (supporting TLS/mTLS and token authentication).

---

## ⚡ Current Status & Accomplishments

### 1. Smart-Mask Engine (Milestone 1) — Complete!
* Implemented the smart-mask parsing and candidate generator in [internal/engine/mask.go](internal/engine/mask.go).
* Built comprehensive unit tests in [internal/engine/mask_test.go](internal/engine/mask_test.go).
* Supported standard placeholders: `?l` (lowercase), `?u` (uppercase), `?d` (digits), `?s` (special chars), `?a` (all characters), and literal prefix/suffix characters.
* Implemented an $O(1)$-memory generator using an odometer-based algorithm to prevent OOM issues on massive keyspaces.

### 2. Functional Local Cracking (`crack`)
* Extended local concurrent auditing with mask support using the `-mask` flag in [cmd/lbolt/main.go](cmd/lbolt/main.go).
* **Verification Test**:
  * **Command**: `./bolt crack -hash '$y$j9T$7pQfqSZqBOyVfnfKi6kND0$4SG79SV0zpLyLzzWLxyuvlR/NJ9RJ/RmximP7YaaqF4' -mask 'jokerlives?d?d?d'`
  * **Result**: Successfully cracked the password `jokerlives001` in 52ms.

### 3. Distributed Architecture (`server` & `worker`)
* Updated the manager in [internal/cluster/manager.go](internal/cluster/manager.go) to support streaming batches dynamically from the mask pattern.
* **Verification Test**:
  * Launched the manager server with `-mask 'jokerlives?d?d?d'`.
  * Ran the worker node.
  * **Result**: The cluster successfully matched and cracked the hash.

---

## 📂 Codebase File Map

* [cmd/lbolt/main.go](cmd/lbolt/main.go) — CLI router, parses `-mask` for both local crack and manager modes.
* [internal/engine/engine.go](internal/engine/engine.go) — Low-level CGO bridge wrapping `libxcrypt` with zero allocations in the hot path.
* [internal/engine/mask.go](internal/engine/mask.go) — Smart-mask parser and odometer-like generator.
* [internal/engine/mask_test.go](internal/engine/mask_test.go) — Unit tests for keyspace calculation and pattern generation.
* [internal/cluster/manager.go](internal/cluster/manager.go) — Distributed server streaming mask/wordlist batches.
* [internal/cluster/worker.go](internal/cluster/worker.go) — Distributed worker processing GOB packets and hashing concurrently.
* [internal/cluster/protocol.go](internal/cluster/protocol.go) — Network message packets definition.

---

## 🚀 Next Steps
1. **Performance Optimizations**: Further benchmark the CGO barrier and worker batch sizes to maximize aggregate H/s.
2. **Advanced TUI Improvements**: Polish terminal output reporting on the manager and worker status.
