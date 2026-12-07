package emulator

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// The host's mDNSResponder is asked for a record of a kind other than an address and its data
// is given as it came, or that there is none: as dns_sd's DNSServiceQueryRecord answered on
// macOS 27.2.1, of the loopback's name by its address and of localhost's text.
func TestHostQuery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	found, err := hostQuery(ctx, "1.0.0.127.in-addr.arpa", 12) // PTR
	if err != nil {
		t.Fatalf("PTR: %v", err)
	}
	if len(found) != 1 || found[0].rrtype != 12 || !bytes.Equal(found[0].rdata, []byte("\x09localhost\x00")) || found[0].ttl == 0 {
		t.Errorf("PTR of 127.0.0.1 = %+v, want localhost", found)
	}
	none, err := hostQuery(ctx, "localhost", 16) // TXT
	if err != nil || len(none) != 0 {
		t.Errorf("TXT of localhost = %+v, %v, want none", none, err)
	}
}
