package emulator

// Darwin ttyoutput and ttyrub (bsd/kern/tty.c). Column counts bytes,
// including UTF-8 continuation bytes, even when IUTF8 changes erasing.
// See tests/kernel/tty/ptyout.c.
const (
	termNoEOT       = 0x8
	termCRToNL      = 0x10
	termNoColumnCR  = 0x20
	termFlushOutput = 0x800000
	termInputBell   = 0x2000
)

// XNU ttsetwater uses ten bits per character and rounds the high
// mark to whole clist blocks (64 bytes less a pointer and quote bits).
func (t *terminal) outputLow() int { return int(min(max(t.outSpeed/20, 32), 256)) }

func (t *terminal) outputHigh() int {
	const block = 48
	n := min(max(t.outSpeed/10+uint64(t.outputLow()), 100), 2048)
	return int((n+block-1)/block) * block
}

func (p *Process) terminalAppend(t *terminal, c byte) bool {
	if len(t.shown) == outputMost {
		p.m.flushHostTTY(t)
		if len(t.shown) == outputMost {
			return false
		}
	}
	t.shown = append(t.shown, c)
	return true
}

// A short expansion leaves the characters already sent in the queue.
// A retried tab starts at the new column, but a retried ONLCR newline
// sends its return again.
func (p *Process) terminalPut(t *terminal, c byte) bool {
	if t.output&termProcess == 0 {
		return p.terminalAppend(t, c)
	}
	switch {
	case c == '\t' && t.output&termTabs != 0:
		for n := 8 - t.column%8; n > 0; n-- {
			if !p.terminalAppend(t, ' ') {
				return false
			}
			t.column++
		}
		return true
	case c == 4 && t.output&termNoEOT != 0:
		return true
	case c == '\n' && t.output&termNewlineBoth != 0:
		if !p.terminalAppend(t, '\r') {
			return false
		}
	case c == '\r' && t.output&termCRToNL != 0:
		c = '\n'
	case c == '\r' && t.output&termNoColumnCR != 0 && t.column == 0:
		return true
	}
	if !p.terminalAppend(t, c) {
		return false
	}
	switch c {
	case '\b':
		t.column = max(t.column-1, 0)
	case '\n', '\r':
		t.column = 0
	case '\t':
		t.column = (t.column + 8) &^ 7
	default:
		if c >= ' ' && c != 127 {
			t.column++
		}
	}
	return true
}

// Echo is best effort: ttyecho ignores a full output queue.
func (p *Process) terminalShow(t *terminal, echo ...byte) {
	for _, c := range echo {
		p.terminalPut(t, c)
	}
}

func control(c byte) bool { return c < 0x20 && c != '\t' && c != '\n' || c == 0x7f }

func (p *Process) terminalEcho(t *terminal, c byte) {
	p.echoByte(t, c, false)
}

func (p *Process) echoByte(t *terminal, c byte, quoted bool) {
	t.local &^= termFlushOutput
	switch {
	case !t.is(termEcho) && !(t.is(termEchoNewline) && !quoted && c == '\n'):
	case (control(c) || quoted && (c == '\t' || c == '\n')) && t.is(termEchoControl):
		p.terminalShow(t, '^', c^0x40)
	default:
		p.terminalShow(t, c)
	}
}

// The first byte of a retyped line starts in column zero. A tab
// erased later is measured against the replayed prefix of that line.
func (p *Process) terminalRetype(t *terminal) {
	if c := t.characters[ccReprint]; c != ccNone {
		p.terminalEcho(t, c)
	}
	p.terminalShow(t, '\n')
	for _, c := range t.typed {
		p.terminalEcho(t, c)
	}
	for i, c := range t.line {
		p.echoByte(t, c, t.quoted[i])
	}
	t.echoed, t.lineColumn, t.erasing = len(t.line), 0, false
}

func (p *Process) terminalRub(t *terminal) {
	i := len(t.line) - 1
	c, quoted := t.line[i], t.quoted[i]
	delete(t.quoted, i)
	t.line = t.line[:i]
	if !t.is(termEcho) {
		return
	}
	t.local &^= termFlushOutput
	switch {
	case !t.is(termEchoErase):
		if t.is(termEchoPrint) {
			if !t.erasing {
				p.terminalShow(t, '\\')
				t.erasing = true
			}
			p.echoByte(t, c, quoted)
		} else {
			p.terminalEcho(t, t.characters[ccErase])
		}
	case t.echoed == 0 || c == '\t' && !quoted && t.echoed < len(t.line):
		p.terminalRetype(t)
		return
	case quoted && (c == '\t' || c == '\n'):
		p.terminalShow(t, '\b', ' ', '\b', '\b', ' ', '\b')
	case c == '\t':
		// XNU replays the prefix with output suppressed (TS_CNTTB).
		// Drain the scratch queue after each byte to avoid backpressure.
		scratch := terminal{column: t.lineColumn, local: t.local, output: t.output}
		for i, b := range t.line {
			p.echoByte(&scratch, b, t.quoted[i])
			scratch.shown = scratch.shown[:0]
		}
		for n := min(8, t.column-scratch.column); n > 0; n-- {
			p.terminalShow(t, '\b')
		}
	case control(c) || c == '\n':
		if t.is(termEchoControl) {
			p.terminalShow(t, '\b', ' ', '\b', '\b', ' ', '\b')
		}
	case t.input&termUTF8 == 0 || c&0xc0 != 0x80:
		p.terminalShow(t, '\b', ' ', '\b')
	}
	t.echoed--
}

// ISALPHA in XNU includes digits, underscore and all high bytes.
func terminalWord(c byte) bool {
	return c >= 128 || c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func (p *Process) terminalEraseWord(t *terminal) {
	blank := func() bool {
		i := len(t.line) - 1
		return !t.quoted[i] && (t.line[i] == ' ' || t.line[i] == '\t')
	}
	for len(t.line) > 0 && blank() {
		p.terminalRub(t)
	}
	if len(t.line) == 0 {
		return
	}
	// ALTWERASE uses the character *before* the final character
	// to determine the class of the rest of the word.
	p.terminalRub(t)
	if len(t.line) == 0 {
		return
	}
	word := terminalWord(t.line[len(t.line)-1])
	for len(t.line) > 0 && !blank() && (!t.is(termAltWordErase) || terminalWord(t.line[len(t.line)-1]) == word) {
		p.terminalRub(t)
	}
}
