// Package engine is the native execution bridge (Milestone 2): it feeds
// candidate passwords from Go directly into libxcrypt's crypt_r() via cgo,
// bypassing any high-level hashing runtime. It targets memory-hard schemes
// such as yescrypt ($y$), but works for any prefix libcrypt understands
// (sha512crypt $6$, bcrypt $2b$, etc.).
package engine

/*
#cgo LDFLAGS: -lcrypt
#define _GNU_SOURCE
#include <crypt.h>
#include <stdlib.h>
#include <string.h>

// lb_hash computes crypt_r(candidate, setting) into the caller-owned data
// buffer and returns the pointer into that buffer (do not free it).
static char *lb_hash(const char *candidate, const char *setting, struct crypt_data *data) {
    return crypt_r(candidate, setting, data);
}

// lb_verify hashes candidate under `setting` (the target hash string doubles
// as the setting; crypt parses params+salt from it) and returns:
//   1  -> match, 0 -> no match, -1 -> crypt failed / unsupported prefix.
static int lb_verify(const char *candidate, const char *setting, const char *expected, struct crypt_data *data) {
    char *res = crypt_r(candidate, setting, data);
    if (res == NULL || res[0] == '*') return -1;
    return strcmp(res, expected) == 0 ? 1 : 0;
}
*/
import "C"

import (
	"errors"
	"unsafe"
)

// ErrUnsupported means libcrypt returned NULL — usually an unknown/malformed
// hash prefix, or params the local libxcrypt build wasn't compiled to support.
var ErrUnsupported = errors.New("engine: crypt_r returned NULL (unsupported or malformed hash setting)")

// Hasher owns a reusable C crypt_data buffer so the hot loop performs zero
// per-candidate C allocations. It is NOT safe for concurrent use — construct
// one Hasher per worker goroutine (see NewHasher).
type Hasher struct {
	data *C.struct_crypt_data
}

// NewHasher allocates a zeroed crypt_data buffer in C memory. Call Close when
// done to release it.
func NewHasher() *Hasher {
	d := (*C.struct_crypt_data)(C.calloc(1, C.size_t(unsafe.Sizeof(C.struct_crypt_data{}))))
	return &Hasher{data: d}
}

// Close frees the underlying crypt_data buffer.
func (h *Hasher) Close() {
	if h.data != nil {
		C.free(unsafe.Pointer(h.data))
		h.data = nil
	}
}

// Hash returns the full crypt string for candidate under the given setting
// (a full hash string, or a "$prefix$params$salt" setting).
func (h *Hasher) Hash(candidate, setting string) (string, error) {
	cCand := C.CString(candidate)
	cSet := C.CString(setting)
	defer C.free(unsafe.Pointer(cCand))
	defer C.free(unsafe.Pointer(cSet))

	res := C.lb_hash(cCand, cSet, h.data)
	if res == nil {
		return "", ErrUnsupported
	}
	goRes := C.GoString(res)
	if len(goRes) > 0 && goRes[0] == '*' {
		return "", ErrUnsupported
	}
	return goRes, nil
}

// Verify reports whether candidate hashes to target. This is the hot path used
// by the cracking loop.
func (h *Hasher) Verify(candidate, target string) (bool, error) {
	cCand := C.CString(candidate)
	cTgt := C.CString(target)
	defer C.free(unsafe.Pointer(cCand))
	defer C.free(unsafe.Pointer(cTgt))

	r := C.lb_verify(cCand, cTgt, cTgt, h.data)
	switch r {
	case 1:
		return true, nil
	case 0:
		return false, nil
	default:
		return false, ErrUnsupported
	}
}
