package emulator

import (
	"strings"
	"testing"
)

// Never send this call to the host. All calls below are guest SVCs.
func TestGuestPanicWithData(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const key = "com.apple.private.allow-ext_paniclog"
		p.uid = 0
		p.entitlements = "<plist><dict><key>" + key + "</key><false/></dict></plist>"
		if got := p.result(t, "panic_with_data", 1, 1, 5000, 0, 1); got != -ePERM {
			t.Fatalf("unentitled root got %d", got)
		}
		p.entitlements = "<plist><dict><key>" + key + "</key><true/></dict></plist>"
		p.write(dataAddr, []byte("guest failure\x00"))
		_, _, stopped := p.trap(number(t, "panic_with_data"), 0, dataAddr, 3000, 0, dataAddr)
		if !strings.Contains(stopped, "guest failure") || !strings.Contains(stopped, "2048 bytes") {
			t.Fatalf("panic diagnostic: %q", stopped)
		}
		_, _, stopped = p.trap(number(t, "panic_with_data"), 1, 1, 3000, 0, 1)
		if !strings.Contains(stopped, "message copyin failed") || !strings.Contains(stopped, "0 bytes") {
			t.Fatalf("faulted panic diagnostic: %q", stopped)
		}
	})
}
