package emulator

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A run's display can be watched and its keyboard and trackpad used as it runs (Run.Live):
// the machine serves a page to this computer alone that shows what the display shows, and
// takes what is done at the page's keyboard and pointer as the script of Run.Input is
// taken. The page is the host's side of the machine, as a virtual Mac's window is.
//
// limit(divergence): the live display is a page that asks for the display's picture some twenty times a second at most, as JPEGs, and not the display's own frames; keys the browser or the host keeps to itself (Command-Q, Command-Tab) do not reach the guest, and there is no scrolling

// liveView is a run's page.
type liveView struct {
	m        *Machine
	listener net.Listener
	server   *http.Server
	host     string       // what the page is asked for by: nothing else is answered
	secret   string       // the page's own path, which nothing that was not told it can ask for
	encoding sync.Mutex   // one picture of the display is made at a time
	input    atomic.Int64 // when something was last done at the page, in nanoseconds
}

// startLive serves the run's page at an address of this computer's own.
func (m *Machine) startLive() error {
	if m.cfg.Live == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(m.cfg.Live)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%s is not an address of this computer alone (127.0.0.1)", host)
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return err
	}
	// The page is at a path made up for the run, so that another program or user of this
	// computer, which can reach the address, cannot watch the display or type at it unless it
	// was told the path.
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		listener.Close()
		return err
	}
	m.ensureEvents()
	v := &liveView{m: m, listener: listener, host: listener.Addr().String(), secret: "/" + hex.EncodeToString(secret) + "/"}
	mux := http.NewServeMux()
	mux.HandleFunc(v.secret, v.page)
	mux.HandleFunc(v.secret+"frame", v.frame)
	mux.HandleFunc(v.secret+"input", v.typed)
	v.server = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	m.liveView = v
	go v.server.Serve(listener)
	fmt.Fprintf(os.Stderr, "ipswrun: the display is live at http://%s%s\n", v.host, v.secret)
	return nil
}

func (m *Machine) stopLive() {
	if m.liveView != nil {
		m.liveView.server.Close()
		m.liveView = nil
	}
}

// ours says whether a request is the page's own: one made to the address the page is at, so
// that no other site's page, whatever name it has for this computer, is answered.
func (v *liveView) ours(w http.ResponseWriter, r *http.Request) bool {
	if r.Host != v.host {
		http.Error(w, "not the page's address", http.StatusForbidden)
		return false
	}
	return true
}

func (v *liveView) page(w http.ResponseWriter, r *http.Request) {
	if !v.ours(w, r) {
		return
	}
	if r.URL.Path != v.secret {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	io.WriteString(w, livePage)
}

// display is the machine's display, asked of the machine as the host asks anything of it.
func (v *liveView) display() gfxHost {
	got := make(chan gfxHost, 1)
	go v.m.post(func() {
		if v.m.kext != nil && v.m.kext.gfx != nil {
			got <- v.m.kext.gfx
			return
		}
		got <- nil
	})
	select {
	case host := <-got:
		return host
	case <-v.m.quit:
	case <-time.After(5 * time.Second):
	}
	return nil
}

// frame answers with what the display shows, once it shows something the page has not seen
// (its "seen" is the count of frames it has) or something was just done at the page, the
// pointer not being a frame of the compositor's: at most some twenty a second, and one every
// few seconds whatever happens.
func (v *liveView) frame(w http.ResponseWriter, r *http.Request) {
	if !v.ours(w, r) {
		return
	}
	seen, _ := strconv.ParseUint(r.URL.Query().Get("seen"), 10, 64)
	host := v.display()
	if host == nil {
		http.Error(w, "the machine has no display yet", http.StatusServiceUnavailable)
		return
	}
	began := time.Now()
	for {
		waited := time.Since(began)
		recent := time.Since(time.Unix(0, v.input.Load())) < 500*time.Millisecond
		if waited >= 50*time.Millisecond && (host.frameCount() != seen || recent) || waited >= 3*time.Second {
			break
		}
		select {
		case <-r.Context().Done():
			return
		case <-v.m.quit:
			http.Error(w, "the run has ended", http.StatusGone)
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
	v.encoding.Lock()
	defer v.encoding.Unlock()
	width, height, pixels, frames, err := host.frame()
	if err != nil {
		http.Error(w, "the display's frame could not be read: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	if pixels == nil {
		http.Error(w, "the display shows nothing yet", http.StatusServiceUnavailable)
		return
	}
	shown := &image.RGBA{Pix: pixels, Stride: 4 * width, Rect: image.Rect(0, 0, width, height)}
	for i := 0; i+3 < len(pixels); i += 4 {
		pixels[i], pixels[i+2], pixels[i+3] = pixels[i+2], pixels[i], 0xff
	}
	var data bytes.Buffer
	if err := jpeg.Encode(&data, shown, &jpeg.Options{Quality: 85}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frames", strconv.FormatUint(frames, 10))
	w.Write(data.Bytes())
}

// liveInput is what a line of the page's says was done: "p <x> <y> <buttons>" for the pointer,
// its place as fractions of the display, and "k <usage> <0|1>" for a key of the keyboard's
// page let go or pressed.
func liveInput(line string) (InputEvent, bool) {
	words := strings.Fields(line)
	switch {
	case len(words) == 4 && words[0] == "p":
		x, errX := strconv.ParseFloat(words[1], 64)
		y, errY := strconv.ParseFloat(words[2], 64)
		buttons, errB := strconv.ParseUint(words[3], 10, 3)
		if errX != nil || errY != nil || errB != nil || !(x >= 0 && x <= 1 && y >= 0 && y <= 1) {
			return InputEvent{}, false
		}
		return InputEvent{Pointer: true, X: x, Y: y, Buttons: uint32(buttons)}, true
	case len(words) == 3 && words[0] == "k":
		usage, errU := strconv.ParseUint(words[1], 10, 8)
		if errU != nil || usage < 0x04 || usage > 0xe7 || words[2] != "0" && words[2] != "1" {
			return InputEvent{}, false
		}
		return InputEvent{Usage: uint32(usage), Down: words[2] == "1"}, true
	}
	return InputEvent{}, false
}

// typed takes what was done at the page, in the order it was done. Only the page's own
// script sends it: another site's page cannot set the header without this one's leave, which
// it is not given.
func (v *liveView) typed(w http.ResponseWriter, r *http.Request) {
	if !v.ours(w, r) {
		return
	}
	if r.Method != http.MethodPost || r.Header.Get("X-Ipswrun-Live") != "1" {
		http.Error(w, "not the page's", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<16))
	if err != nil {
		http.Error(w, "more than is done at a keyboard and a trackpad at once", http.StatusRequestEntityTooLarge)
		return
	}
	// All of it is something done, or none of it is taken.
	var events []InputEvent
	for _, line := range strings.Split(string(body), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		e, ok := liveInput(line)
		if !ok {
			http.Error(w, "not something done at a keyboard or a trackpad: "+line, http.StatusBadRequest)
			return
		}
		events = append(events, e)
	}
	for _, e := range events {
		v.m.post(func() { v.m.input(e) })
	}
	v.input.Store(time.Now().UnixNano())
	w.WriteHeader(http.StatusNoContent)
}

// livePage is the page: the display's picture, asked for again as soon as each has come, and
// what is done over it sent on in order. Its keys are named as a browser names them, by
// where they are on the keyboard, with their usages on the keyboard's page (the HID usage
// tables).
const livePage = `<!doctype html>
<meta charset="utf-8">
<title>ipswrun</title>
<style>
html, body { margin: 0; height: 100%; background: #111; color: #999; font: 13px system-ui, sans-serif; }
body { display: flex; flex-direction: column; align-items: center; justify-content: center; }
canvas { max-width: 100vw; max-height: calc(100vh - 24px); outline: none; background: #000; }
p { margin: 4px; height: 16px; }
</style>
<canvas id="display" tabindex="0" width="1920" height="1080"></canvas>
<p id="state">waiting for the display</p>
<script>
const display = document.getElementById('display'), state = document.getElementById('state');
const pen = display.getContext('2d');
let seen = 0, ended = false;
async function frames() {
  while (!ended) {
    try {
      const got = await fetch('frame?seen=' + seen, {cache: 'no-store'});
      if (got.status == 410) { ended = true; state.textContent = 'the run has ended'; break; }
      if (!got.ok) { state.textContent = await got.text(); await new Promise(r => setTimeout(r, 500)); continue; }
      seen = got.headers.get('X-Frames');
      const picture = await createImageBitmap(await got.blob());
      if (display.width != picture.width || display.height != picture.height) { display.width = picture.width; display.height = picture.height; }
      pen.drawImage(picture, 0, 0);
      state.textContent = 'click the display to type into it';
    } catch (e) { ended = true; state.textContent = 'the run has ended'; }
  }
}
frames();

let waiting = [], sending = false;
async function send() {
  if (sending) return;
  sending = true;
  while (waiting.length && !ended) {
    const lines = waiting.join('\n'); waiting = [];
    try { await fetch('input', {method: 'POST', headers: {'X-Ipswrun-Live': '1'}, body: lines}); } catch (e) { break; }
  }
  sending = false;
}
function did(line) { waiting.push(line); send(); }

let buttons = 0, place = null, moved = false;
function at(e) {
  const box = display.getBoundingClientRect();
  const x = Math.min(1, Math.max(0, (e.clientX - box.left) / box.width)), y = Math.min(1, Math.max(0, (e.clientY - box.top) / box.height));
  place = x.toFixed(5) + ' ' + y.toFixed(5);
}
function pointer() { if (place) did('p ' + place + ' ' + buttons); }
// A browser's buttons are the left, the right and the middle as 1, 2 and 4, as the trackpad's are.
display.addEventListener('pointermove', e => { at(e); if (!moved) { moved = true; requestAnimationFrame(() => { moved = false; pointer(); }); } });
display.addEventListener('pointerdown', e => { display.focus(); display.setPointerCapture(e.pointerId); at(e); buttons = e.buttons & 7; pointer(); e.preventDefault(); });
display.addEventListener('pointerup', e => { at(e); buttons = e.buttons & 7; pointer(); e.preventDefault(); });
display.addEventListener('contextmenu', e => e.preventDefault());

const keys = {Enter: 0x28, Escape: 0x29, Backspace: 0x2a, Tab: 0x2b, Space: 0x2c, Minus: 0x2d, Equal: 0x2e, BracketLeft: 0x2f, BracketRight: 0x30,
  Backslash: 0x31, Semicolon: 0x33, Quote: 0x34, Backquote: 0x35, Comma: 0x36, Period: 0x37, Slash: 0x38, CapsLock: 0x39,
  Home: 0x4a, PageUp: 0x4b, Delete: 0x4c, End: 0x4d, PageDown: 0x4e, ArrowRight: 0x4f, ArrowLeft: 0x50, ArrowDown: 0x51, ArrowUp: 0x52,
  ControlLeft: 0xe0, ShiftLeft: 0xe1, AltLeft: 0xe2, MetaLeft: 0xe3, ControlRight: 0xe4, ShiftRight: 0xe5, AltRight: 0xe6, MetaRight: 0xe7};
for (let i = 0; i < 26; i++) keys['Key' + String.fromCharCode(65 + i)] = 0x04 + i;
for (let i = 1; i <= 9; i++) keys['Digit' + i] = 0x1d + i;
keys.Digit0 = 0x27;
for (let i = 1; i <= 12; i++) keys['F' + i] = 0x39 + i;
const held = new Set();
function key(e, down) {
  const usage = keys[e.code];
  if (usage === undefined) return;
  e.preventDefault();
  if (down) held.add(usage); else if (!held.delete(usage)) return;
  did('k ' + usage + ' ' + (down ? 1 : 0));
}
display.addEventListener('keydown', e => key(e, true));
display.addEventListener('keyup', e => key(e, false));
// A key held as the page is left is let go: its letting go is not told to the page.
display.addEventListener('blur', () => { for (const usage of held) did('k ' + usage + ' 0'); held.clear(); if (buttons) { buttons = 0; pointer(); } });
</script>
`
