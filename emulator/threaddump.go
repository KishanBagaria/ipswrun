package emulator

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/blacktop/go-macho"
)

// A dump of every guest thread, asked for by a signal to the host's process while a run goes on:
// for each process and each of its threads, what it waits for and in which call, and where it
// is, as a backtrace named by image and symbol. It is a debugging aid of the host's, which the
// guests do not see: it is made on the machine's own goroutine where the guests' state is at
// rest (between two turns, or as a thread enters the kernel), with the machine's clock stopped
// while it reads symbols from the build, and the run goes on after it.

// dumpFrames is the most frames of one thread's backtrace a dump shows.
const dumpFrames = 64

// dumpBytes is the most a dump writes: a machine of many processes is cut there.
const dumpBytes = 4 << 20

// dumps are where the dumps are written, once SetDumpWriter has said, and the machines that run
// now, with the channel each takes what to do on.
var dumps struct {
	sync.Mutex
	w        io.Writer
	machines map[*Machine]chan func()
}

// SetDumpWriter has the machines that run from now on write their dumps of their threads to w,
// when AskThreadDumps asks for them.
func SetDumpWriter(w io.Writer) {
	dumps.Lock()
	dumps.w = w
	dumps.Unlock()
}

// AskThreadDumps asks every machine that is running for a dump of its threads, which it writes
// once it is at a point where they may be read.
func AskThreadDumps() {
	dumps.Lock()
	defer dumps.Unlock()
	for m, events := range dumps.machines {
		m.dumpAsked.Store(true)
		select { // wakes a machine that waits for the host; one that is busy sees the flag
		case events <- m.dumpIfAsked:
		default:
		}
	}
}

// watchDumps makes the machine one that dumps its threads when asked, for as long as it runs.
func (m *Machine) watchDumps() func() {
	dumps.Lock()
	defer dumps.Unlock()
	if dumps.w == nil {
		return func() {}
	}
	m.ensureEvents()
	if dumps.machines == nil {
		dumps.machines = map[*Machine]chan func(){}
	}
	dumps.machines[m] = m.events
	return func() {
		dumps.Lock()
		delete(dumps.machines, m)
		dumps.Unlock()
	}
}

// dumpIfAsked writes the dump if one was asked for and not yet written.
func (m *Machine) dumpIfAsked() {
	if !m.dumpAsked.CompareAndSwap(true, false) {
		return
	}
	dumps.Lock()
	w := dumps.w
	dumps.Unlock()
	if w != nil {
		w.Write(m.threadDump())
	}
}

// threadDump describes every thread of the machine's processes and kexts.
func (m *Machine) threadDump() []byte {
	var b bytes.Buffer
	away(m.clock, func() (struct{}, error) { // the symbols are read from the build
		fmt.Fprintf(&b, "ipswrun: thread dump at %.3fs of the machine's clock\n", m.clock.now().Sub(m.clock.boot).Seconds())
		for _, p := range m.procs {
			if !p.exited && b.Len() <= dumpBytes {
				p.dumpThreads(&b)
			}
		}
		if m.kext != nil {
			m.kext.dumpThreads(&b)
		}
		return struct{}{}, nil
	})
	if b.Len() > dumpBytes {
		b.Truncate(dumpBytes)
		b.WriteString("\n... (the dump is cut here)\n")
	}
	b.WriteString("ipswrun: end of thread dump\n")
	return b.Bytes()
}

// dumpThreads describes each thread of the process that has not ended.
func (p *Process) dumpThreads(b *bytes.Buffer) {
	fmt.Fprintf(b, "process %d %s (%s)\n", p.pid, p.path, p.label)
	for _, t := range p.threads {
		if t.state == dead {
			continue
		}
		name := ""
		if t.name != "" {
			name = fmt.Sprintf(" %q", t.name)
		}
		if t.runningOn != nil && p.m.multiCore() { // on a CPU of its own now: its registers are not at rest to be read
			fmt.Fprintf(b, "  thread %d%s port %#x: running\n", t.id, name, t.port)
			continue
		}
		// The registers of the thread that has the engine are in it; the others' in their contexts.
		live := t == p.current && !p.m.multiCore() || t.ctx == 0
		reg := func(id int) uint64 {
			if live {
				return p.uc.reg(id)
			}
			return p.uc.contextReg(t.ctx, id)
		}
		what := p.threadState(t)
		inKernel := t.state == waiting || t == p.current && p.m.stepping && !p.m.multiCore()
		if t.state == runnable && inKernel {
			what = "running, in the kernel"
		}
		if inKernel {
			what += ", in " + callName(int64(reg(regX0+16)))
		}
		fmt.Fprintf(b, "  thread %d%s port %#x: %s\n", t.id, name, t.port, what)
		pc := t.pc
		if live {
			pc = reg(regPC)
		}
		fmt.Fprintf(b, "    pc %s\n    lr %s\n", p.symbolize(pc), p.symbolize(reg(regLR)&0xFFFFFFFFFFFF))
		for i, ret := range p.frames(reg(regX29), dumpFrames) {
			fmt.Fprintf(b, "    #%-2d %s\n", i, p.symbolize(ret))
		}
	}
}

// callName names the system call or Mach trap a thread made, by the number it put in x16.
func callName(n int64) string {
	switch {
	case n == 0:
		return "syscall (by number)"
	case n > 0 && n&0xFFFFFFFF == 0x80000000:
		return "a machine-dependent call"
	case n < 0:
		if name, ok := machNames[-n]; ok {
			return "mach trap " + name
		}
		return fmt.Sprintf("mach trap %d", -n)
	}
	if name, ok := bsdNames[n]; ok {
		return name
	}
	return fmt.Sprintf("syscall %d", n)
}

// symbolize names a guest address by its image and the symbol it is in, where the image's symbol
// table says; else as where does. It reads the cache's files, and so is called with the clock
// stopped.
func (p *Process) symbolize(addr uint64) string {
	r := p.findRegion(addr)
	switch {
	case r == nil:
		return fmt.Sprintf("%#x", addr)
	case r.kind == cacheRegion && p.cache != nil:
		image, name, off, err := p.cache.Symbol(addr - p.slide)
		switch {
		case err != nil || image == "":
			return fmt.Sprintf("%#x (cache)", addr)
		case name == "":
			return fmt.Sprintf("%#x (%s+%#x)", addr, path.Base(image), off)
		}
		return fmt.Sprintf("%#x %s`%s+%#x", addr, path.Base(image), name, off)
	case r.kind == fileRegion:
		image, _, _ := strings.Cut(r.name, ":")
		if s := p.imageSymbols(image); s != nil {
			if i := sort.Search(len(s.syms), func(i int) bool { return s.syms[i].Value > addr }) - 1; i >= 0 {
				return fmt.Sprintf("%#x %s`%s+%#x", addr, s.name, s.syms[i].Name, addr-s.syms[i].Value)
			}
		}
	}
	return p.where(addr)
}

// machoSymbols are the defined symbols of a Mach-O the host loaded itself (the guest's
// executable, or dyld), slid to where they are and sorted by address.
type machoSymbols struct {
	name string
	syms []macho.Symbol
}

// imageSymbols reads, once, the symbols of an image the host loaded by the name its regions
// have: "guest" or "dyld".
func (p *Process) imageSymbols(image string) *machoSymbols {
	if s, ok := p.dumpSymbols[image]; ok {
		return s
	}
	if p.dumpSymbols == nil {
		p.dumpSymbols = map[string]*machoSymbols{}
	}
	var data []byte
	var base uint64
	name := image
	switch image {
	case "guest":
		if p.textOff <= uint64(len(p.exe)) {
			data = p.exe[p.textOff:]
		}
		name = path.Base(p.path)
	case "dyld":
		data, base = p.dyld, dyldBase
	}
	var s *machoSymbols
	if f, err := macho.NewFile(bytes.NewReader(data)); err == nil && f.Symtab != nil {
		var slide uint64
		if base != 0 {
			slide = base - lowestSegment(f)
		}
		s = &machoSymbols{name: name}
		for _, sym := range f.Symtab.Syms {
			// Defined in a section, not a debugging entry, and not the header, which is no function.
			if sym.Type&0xE0 == 0 && sym.Type&0x0E == 0x0E && !strings.HasPrefix(sym.Name, "__mh_") {
				s.syms = append(s.syms, macho.Symbol{Name: sym.Name, Value: sym.Value + slide})
			}
		}
		slices.SortFunc(s.syms, func(a, b macho.Symbol) int { return cmp.Compare(a.Value, b.Value) })
	}
	p.dumpSymbols[image] = s
	return s
}

// dumpThreads describes the kernel threads the kexts started: where each stopped, while it sleeps.
func (k *kextHost) dumpThreads(b *bytes.Buffer) {
	if len(k.kernelThreads) == 0 {
		return
	}
	b.WriteString("kext kernel threads\n")
	for i, t := range k.kernelThreads {
		if t.terminated {
			continue
		}
		what := "to run"
		switch {
		case k.thread == t:
			what = "running"
		case t.sleeping:
			what = fmt.Sprintf("sleeping on event %#x", t.event)
		case !t.started:
			what = "not started"
		}
		fmt.Fprintf(b, "  kernel thread %d (started at %s): %s\n", i, k.describeAddr(t.fn), what)
		if !t.sleeping || k.thread == t {
			continue
		}
		fmt.Fprintf(b, "    pc %s\n    lr %s\n", k.describeAddr(t.regs.pc), k.describeAddr(t.regs.x[30]))
		for n, ret := range k.frames(t.regs.x[29], t.stack, t.stack+kextThreadStackSize, dumpFrames) {
			fmt.Fprintf(b, "    #%-2d %s\n", n, k.describeAddr(ret))
		}
	}
}
