package emulator

import (
	"io"
	"strings"
	"testing"
)

func TestLogdDataVolume(t *testing.T) {
	var empty, upper, base Run
	upper.Data, base.DataBase = "upper", "base"
	if empty.hasDataVolume(nil) || !upper.hasDataVolume(nil) || !base.hasDataVolume(nil) {
		t.Fatal("cold boot must use the requested volume")
	}
	snap := &Snapshot{}
	snap.state.Mounts = []snapMount{{Data: true, HasHome: true}, {Guest: "/custom"}}
	if upper.hasDataVolume(snap) || base.hasDataVolume(snap) {
		t.Fatal("restore options cannot supply a missing data volume")
	}
	snap.state.Mounts = append(snap.state.Mounts, snapMount{Guest: "/private/var", Data: true})
	if !empty.hasDataVolume(snap) {
		t.Fatal("lost the saved data volume with a temporary upper")
	}
}

func TestPrelinkedRequestStops(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.m.uuid = make([]byte, 16)
		for _, cached := range []bool{true, false} {
			keys := "<string>OSBundleAllPrelinked</string>"
			if cached {
				keys = ""
				for key := range logCatalogKeys {
					keys += "<string>" + key + "</string>"
				}
			}
			req := "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request Arguments</key><dict><key>Kext Request Info Keys</key><array>" + keys + "</array></dict></dict>"
			p.write(dataAddr, []byte(req))
			body := make([]byte, 64)
			le.PutUint64(body[28:], dataAddr)
			le.PutUint32(body[40:], uint32(len(req)))
			for _, want := range []StopKind{StopOther, StopUnimplemented} {
				p.m.cfg.KernelCache = func() ([]byte, error) {
					if want == StopOther {
						return nil, io.ErrUnexpectedEOF
					}
					return []byte("invalid kernelcache"), nil
				}
				p.m.cfg.KernelReading = func(_ string, read func([]byte) ([]byte, error)) ([]byte, error) {
					kc, err := p.m.cfg.KernelCache()
					if err != nil {
						return nil, err
					}
					return read(kc)
				}
				func() {
					defer func() {
						got, ok := recover().(stop)
						if !ok || got.kind != want || !strings.Contains(got.message, "prelinked") {
							t.Errorf("cached=%v: got %+v, want stop %v", cached, got, want)
						}
					}()
					p.kextRequest(body, false)
				}()
			}
		}
	})
}

func TestRestoredIdentity(t *testing.T) {
	var plain, asked Run
	asked.Identity = true
	snap := &Snapshot{}
	if plain.hasIdentity(nil) || !asked.hasIdentity(nil) || plain.hasIdentity(snap) || !asked.hasIdentity(snap) {
		t.Fatal("a run without a saved identity has one only when it asks")
	}
	snap.state.Identity = &Identity{}
	if !plain.hasIdentity(snap) {
		t.Fatal("lost the saved identity of a restore that did not ask again")
	}
}
