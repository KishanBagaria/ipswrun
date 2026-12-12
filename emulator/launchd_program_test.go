package emulator

import (
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

type serviceProgramFile struct {
	memCacheFile
	reads []int64
}

func (f *serviceProgramFile) Pread(off, n int64) ([]byte, error) {
	f.reads = append(f.reads, n)
	if n > 512 {
		return nil, io.ErrUnexpectedEOF
	}
	return f.memCacheFile.Pread(off, n)
}

func TestServiceProgramFirstMessage(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		file := &serviceProgramFile{memCacheFile: make([]byte, 4096)}
		m.cfg.Launch = func(string, bool) (*Guest, error) {
			g := &Guest{Executable: "/service", Services: []string{"selected", "peer"}, Job: &Job{Label: "service", plist: &launchdJob{}}}
			ok, err := g.prepareProgram(func(string) (dyldcache.File, bool, error) { return file, false, nil }, true)
			if !ok {
				t.Errorf("unexpected lookup failure: %v", err)
			}
			return g, err
		}
		m.onDemand("selected", false, false)
		enqueue(m.services["peer"].port, 0, 1001, nil, 0)
		enqueue(m.services["selected"].port, 0, 1001, nil, 0)
		if !slices.Equal(file.reads, []int64{512}) || len(m.deferred) != 1 {
			t.Errorf("before launch: reads %v, launches %d", file.reads, len(m.deferred))
			return
		}
		// Only the actual launch sees the failure reading the rest of the file.
		defer func() {
			got, ok := recover().(stop)
			if !ok || !strings.Contains(got.message, io.ErrUnexpectedEOF.Error()) || !slices.Equal(file.reads, []int64{512, 4096}) {
				t.Errorf("launch stop %v, reads %v", got, file.reads)
			}
		}()
		m.deferred[0]()
	})
}

func TestServiceProgramScripts(t *testing.T) {
	binary := make(memCacheFile, 4096)
	open := func(path string) (dyldcache.File, bool, error) {
		switch path {
		case "/script":
			return memCacheFile("#!/interpreter -x\n"), false, nil
		case "/nested":
			return memCacheFile("#!/script\n"), false, nil
		case "/loop":
			return memCacheFile("#!/loop\n"), false, nil
		case "/interpreter":
			return binary, false, nil
		case "/broken":
			return memCacheFile("#!/missing\n"), false, nil
		}
		return nil, false, nil
	}
	for _, lazy := range []bool{true, false} {
		g := Guest{Executable: "/script", Args: []string{"arg"}}
		ok, err := g.prepareProgram(open, lazy)
		if !ok || err != nil || g.Executable != "/interpreter" || !slices.Equal(g.Args, []string{"-x", "/script", "arg"}) || (g.readImage != nil) != lazy {
			t.Fatalf("lazy=%v: %s %v, ok=%v err=%v", lazy, g.Executable, g.Args, ok, err)
		}
		if lazy {
			g.Image, err = g.readImage()
		}
		if err != nil || !slices.Equal(g.Image, binary) {
			t.Errorf("interpreter image: %v", err)
		}
		for _, path := range []string{"/nested", "/loop", "/broken", "/missing"} {
			j := Guest{Executable: path}
			if ok, err := j.prepareProgram(open, lazy); ok || err != nil {
				t.Errorf("unexpected lookup for %s: %v, %v", path, ok, err)
			}
		}
	}
}

func TestServiceProgramMissingImage(t *testing.T) {
	m := newProcess(t).m
	_, err := m.start(Guest{Executable: "/absent", readImage: func() ([]byte, error) { return nil, nil }})
	if err == nil || !strings.Contains(err.Error(), "missing service executable") {
		t.Errorf("missing restore file fell through to host lookup: %v", err)
	}
}
