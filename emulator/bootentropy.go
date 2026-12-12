package emulator

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// A restored machine continues the same boot. Only these boot-scoped
// values survive a snapshot, never a stream of future random bytes.
type bootIdentity struct {
	Hostname    string
	HostnameSet bool // an explicitly empty name differs from the boot default
	Session     string
	Sentinel    string
	Salt        [4]byte
}

func newBootIdentity() bootIdentity {
	var u [16]byte
	var sentinel [4]byte
	var b bootIdentity
	rand.Read(u[:])
	u[6], u[8] = u[6]&0x0f|0x40, u[8]&0x3f|0x80
	b.Session = uuidText(u[:])
	// Sandbox uses this prefix for temporary files during atomic writes.
	// Measured on macOS 27.2.1, with the same format in the iPad kext.
	rand.Read(sentinel[:])
	b.Sentinel = fmt.Sprintf(".sb-%x", sentinel)
	rand.Read(b.Salt[:])
	return b
}

// XNU kern_exec.c hashes the four salt bytes, the full uuid_string_t
// including its NUL and the raw 20-byte CDHash, then keeps 20 bytes.
func (b bootIdentity) executableHash(cdhash [20]byte) string {
	h := sha256.New()
	h.Write(b.Salt[:])
	h.Write(str(b.Session))
	h.Write(cdhash[:])
	return hex.EncodeToString(h.Sum(nil)[:20])
}

// exec_add_entropy_key clears the second byte of the guard and formats
// each word as unpadded hexadecimal. Fork inherits these from the stack.
func execEntropy() (guard, malloc, munge string) {
	var buf [32]byte
	rand.Read(buf[:])
	buf[1] = 0
	return fmt.Sprintf("stack_guard=0x%x", le.Uint64(buf[:8])),
		fmt.Sprintf("malloc_entropy=0x%x,0x%x", le.Uint64(buf[8:16]), le.Uint64(buf[16:24])),
		fmt.Sprintf("ptr_munge=0x%x", le.Uint64(buf[24:]))
}

// Older snapshots have the original fixed values cached in process
// memory and sysctls. Preserve those values for newly started processes.
func legacyBootIdentity() bootIdentity {
	u := sha256.Sum256([]byte("ipswrun boot session"))
	u[6], u[8] = u[6]&0x0f|0x40, u[8]&0x3f|0x80
	sentinel := sha256.Sum256([]byte("ipswrun sandbox sentinel"))
	b := bootIdentity{Session: uuidText(u[:]), Sentinel: fmt.Sprintf(".sb-%x", sentinel[:4])}
	// limit(diverge): Older snapshots have no executable boot hash salt. A new salt on load cannot reproduce hashes in already running processes.
	rand.Read(b.Salt[:])
	return b
}
