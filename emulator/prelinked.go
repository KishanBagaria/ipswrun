package emulator

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"maps"
	"strings"

	"github.com/blacktop/go-macho"
)

// OSKext::copyLoadedKextInfo walks the entire catalog if the caller
// includes OSBundleAllPrelinked. A missing or empty identifier list
// requests every entry, including the kernel.
type prelinkedQuery struct {
	keys, ids map[string]bool
}

func parsePrelinkedQuery(question string) (prelinkedQuery, bool) {
	return parseKextQuery(question, true)
}

func parseKextQuery(question string, allPrelinked bool) (prelinkedQuery, bool) {
	q := prelinkedQuery{map[string]bool{}, map[string]bool{}}
	v, ok := ioUnserializeXML([]byte(question))
	d, _ := v.(map[string]any)
	a, _ := d["Kext Request Arguments"].(map[string]any)
	if !ok || len(d) != 2 || d["Kext Request Predicate"] != "Get Loaded Kext Info" {
		return q, false
	}
	for name, value := range a {
		list, ok := value.([]any)
		if !ok || name != "CFBundleIdentifier" && name != "Kext Request Info Keys" {
			return q, false
		}
		for _, item := range list {
			key, ok := item.(string)
			if !ok {
				return q, false
			}
			if name == "CFBundleIdentifier" {
				q.ids[key] = true
				continue
			}
			if !allPrelinked {
				switch key {
				case "CFBundleIdentifier", "OSBundleLoadAddress", "OSBundleMachOHeaders", "OSBundleUUID", "OSBundlePath", "OSBundleExecutablePath":
					q.keys[key] = true
					continue
				default:
					return q, false
				}
			}
			switch key {
			case "OSBundleAllPrelinked", "OSBundleKextsInKernelText", "OSBundleCacheLoadAddress",
				"CFBundleIdentifier", "CFBundlePackageType", "OSBundleExecutablePath", "OSBundleLogStrings",
				"OSBundleTextUUID", "OSBundleLoadAddress", "OSBundleExecLoadAddress", "OSBundleExecLoadSize":
				q.keys[key] = true
			default:
				return q, false
			}
		}
	}
	if allPrelinked {
		return q, q.keys["OSBundleAllPrelinked"]
	}
	return q, q.keys["OSBundleMachOHeaders"]
}

// logd_helper asks for this same catalog on every boot. Cache only
// this fixed projection of the immutable kernelcache. Filtered queries
// must never reuse it or create guest-selected entries on the host.
var logCatalogKeys = map[string]bool{
	"OSBundleAllPrelinked": true, "OSBundleKextsInKernelText": true,
	"OSBundleExecutablePath": true, "OSBundleLogStrings": true,
	"OSBundleTextUUID": true, "OSBundleLoadAddress": true,
	"OSBundleExecLoadAddress": true, "OSBundleExecLoadSize": true,
	"OSBundleCacheLoadAddress": true,
}

type prelinkedInfoError struct{ error }

func (m *Machine) prelinkedInfo(q prelinkedQuery) (string, error) {
	// Only failures interpreting the kernelcache indicate unsupported
	// metadata. Fetching its bytes can fail independently on either path.
	answer := func(kc []byte) (string, error) {
		result, err := q.answer(kc)
		if err != nil {
			return "", prelinkedInfoError{err}
		}
		return result, nil
	}
	if len(q.ids) == 0 && maps.Equal(q.keys, logCatalogKeys) && m.cfg.KernelReading != nil {
		data, err := away(m.clock, func() ([]byte, error) {
			return m.cfg.KernelReading("prelinked log catalog, 1", func(kc []byte) ([]byte, error) {
				result, err := answer(kc)
				return []byte(result), err
			})
		})
		return string(data), err
	}
	kc, err := m.readKernelCache()
	if err != nil {
		return "", err
	}
	return away(m.clock, func() (string, error) { return answer(kc) })
}

// Earlier static caches store one Mach-O header per built-in driver in
// kernel text. XNU indexes __kmod_start by ModuleIndex, with a final
// sentinel delimiting the last module (OSKext::initWithPrelinkedInfoDict).
type builtinTable struct {
	starts []byte
	base   uint64
}

func readBuiltinTable(f *macho.File, kc []byte) (builtinTable, error) {
	info, starts := f.Section("__PRELINK_INFO", "__kmod_info"), f.Section("__PRELINK_INFO", "__kmod_start")
	text := f.Segment("__TEXT")
	if info == nil || starts == nil || text == nil || info.Size == 0 || info.Size%8 != 0 || starts.Size < 8 || starts.Size-8 != info.Size {
		return builtinTable{}, fmt.Errorf("invalid built-in module table")
	}
	// PE_get_kc_baseaddress uses segLOWESTTEXT, ignoring an empty
	// __PRELINK_TEXT segment even if its start precedes __TEXT.
	base := text.Addr
	if pre := f.Segment("__PRELINK_TEXT"); pre != nil && pre.Memsz != 0 {
		base = min(base, pre.Addr)
	}
	off := uint64(starts.Offset)
	if off > uint64(len(kc)) || starts.Size > uint64(len(kc))-off {
		return builtinTable{}, fmt.Errorf("built-in module table outside kernelcache")
	}
	return builtinTable{kc[off : off+starts.Size], base}, nil
}

// An arm64e non-authenticated chained rebase carries a 43-bit target.
// Plain canonical kernel addresses already have the same sign extension.
func builtinAddress(raw uint64) uint64 { return uint64(int64(raw<<21) >> 21) }

func (t builtinTable) image(f *macho.File, kc []byte, index int64) (*macho.File, error) {
	if index < 0 || index >= int64(len(t.starts)/8)-1 {
		return nil, fmt.Errorf("invalid module index %d", index)
	}
	addr := builtinAddress(le.Uint64(t.starts[index*8:]))
	end := builtinAddress(le.Uint64(t.starts[(index+1)*8:]))
	off, err := f.GetOffset(addr)
	if err != nil || end <= addr || off > uint64(len(kc)) || end-addr > uint64(len(kc))-off {
		return nil, fmt.Errorf("invalid module bounds at index %d", index)
	}
	image, err := macho.NewFile(bytes.NewReader(kc[off : off+(end-addr)]))
	if err != nil {
		return nil, err
	}
	text := image.Segment("__TEXT_EXEC")
	if text == nil || builtinAddress(text.Addr) != addr || text.Memsz > end-addr || text.Prot&4 == 0 || image.UUID() == nil {
		return nil, fmt.Errorf("invalid built-in executable at index %d", index)
	}
	return image, nil
}

func (q prelinkedQuery) answer(kc []byte) (string, error) {
	f, err := macho.NewFile(bytes.NewReader(kc))
	if err != nil {
		return "", err
	}
	_, bundles, err := prelinkInfo(f, kc)
	if err != nil {
		return "", err
	}
	if len(bundles) == 0 {
		return "", fmt.Errorf("no prelink dictionary")
	}
	files := map[string]bool{}
	for _, e := range f.FileSets() {
		files[e.EntryID] = true
	}
	kernel := f
	var builtins builtinTable
	if f.FileHeader.Type == 0xc { // MH_FILESET
		kernel, err = f.GetFileSetFileByName("com.apple.kernel")
	} else {
		builtins, err = readBuiltinTable(f, kc)
	}
	if err != nil {
		return "", err
	}
	if kernel.UUID() == nil {
		return "", fmt.Errorf("no kernel UUID")
	}
	var out kextXML
	out.cacheBase = builtins.base
	out.kernelUUID = kernel.UUID().UUID[:]
	out.dict()
	if len(q.ids) == 0 || q.ids["__kernel__"] {
		if err := q.bundle(&out, "__kernel__", nil, kernel); err != nil {
			return "", err
		}
	}
	for _, one := range bundles {
		b, _ := one.(map[string]any)
		id, _ := b["CFBundleIdentifier"].(string)
		if id == "" {
			return "", fmt.Errorf("unnamed prelinked bundle")
		}
		if len(q.ids) > 0 && !q.ids[id] {
			continue
		}
		var image *macho.File
		if index, ok := plistInt(b["ModuleIndex"]); ok {
			image, err = builtins.image(f, kc, index)
		} else if files[id] {
			image, err = f.GetFileSetFileByName(id)
		}
		if err != nil {
			return "", fmt.Errorf("%s: %w", id, err)
		}
		if err := q.bundle(&out, id, b, image); err != nil {
			return "", fmt.Errorf("%s: %w", id, err)
		}
	}
	out.WriteString("</dict>")
	return out.String(), nil
}

func (q prelinkedQuery) bundle(out *kextXML, id string, b map[string]any, image *macho.File) error {
	pkg, _ := b["CFBundlePackageType"].(string)
	path, _ := b["_PrelinkBundlePath"].(string)
	rel, _ := b["_PrelinkExecutableRelativePath"].(string)
	exe, _ := b["CFBundleExecutable"].(string)
	var uuid []byte
	isInterface := b["OSKernelResource"] == true || b["OSBundleIsInterface"] == true
	shareKernelUUID := id == "__kernel__"
	var load, exec, size uint64
	// The interface-only KPIs have a UUID but no Mach-O in the fileset.
	// OSKext gives an unstarted DriverKit bundle an empty log header.
	_, builtin := plistInt(b["ModuleIndex"])
	if builtin {
		// Built-ins share the kernel log strings. Their own Mach-O
		// supplies only text bounds and the text UUID.
		text := image.Segment("__TEXT_EXEC")
		load = builtinAddress(text.Addr)
		exec, size = load, text.Memsz
		uuid = image.UUID().UUID[:]
	} else if image != nil {
		text := image.Segment("__TEXT")
		if text == nil {
			return fmt.Errorf("missing __TEXT")
		}
		load = text.Addr
		for _, seg := range image.Segments() {
			if seg.Prot&4 != 0 {
				exec, size = seg.Addr, seg.Memsz
				break
			}
		}
		if u := image.UUID(); u != nil {
			uuid = u.UUID[:]
		}
	} else if isInterface {
		// OSKext::copyUUID uses the kernel's UUID unless the prelinker
		// provided a separate interface UUID.
		uuid, _ = b["_PrelinkInterfaceUUID"].([]byte)
		if len(uuid) == 0 {
			uuid = out.kernelUUID
			shareKernelUUID = true
		}
	} else if pkg == "DEXT" {
		uuid, _ = b["OSBundleUUID"].([]byte)
	} else if rel != "" || exe != "" {
		return fmt.Errorf("missing fileset executable")
	}
	out.key(id)
	out.dict()
	if q.keys["OSBundleLogStrings"] {
		if image != nil && !builtin {
			logs, err := imageLogStrings(image)
			if err != nil {
				return err
			}
			out.data("OSBundleLogStrings", logs)
		} else if pkg == "DEXT" {
			out.data("OSBundleLogStrings", le32(1, 3, 0, 0, 0, 0, 0, 0))
		}
	}
	out.str("CFBundleIdentifier", id)
	if pkg != "" {
		out.str("CFBundlePackageType", pkg)
	}
	if q.keys["OSBundleExecutablePath"] && path != "" && (rel != "" || pkg == "DEXT") {
		out.str("OSBundleExecutablePath", path+"/"+rel)
	} else if q.keys["OSBundleExecutablePath"] && builtin {
		out.str("OSBundleExecutablePath", id)
	}
	if q.keys["OSBundleTextUUID"] && len(uuid) != 0 {
		if shareKernelUUID && out.kernelRef != 0 {
			fmt.Fprintf(out, `<key>OSBundleTextUUID</key><reference IDREF="%d"/>`, out.kernelRef)
		} else {
			if shareKernelUUID {
				out.kernelRef = out.next
			}
			out.data("OSBundleTextUUID", uuid)
		}
	}
	if image != nil || isInterface || pkg == "DEXT" {
		if q.keys["OSBundleLoadAddress"] {
			out.number("OSBundleLoadAddress", 64, load)
		}
		// OSKext::copyInfo emits these static-cache fields only in
		// the block that computes the requested load addresses.
		if out.cacheBase != 0 && (q.keys["OSBundleLoadAddress"] || q.keys["OSBundleExecLoadAddress"] || q.keys["OSBundleExecLoadSize"]) {
			if load != 0 && q.keys["OSBundleCacheLoadAddress"] {
				out.number("OSBundleCacheLoadAddress", 64, out.cacheBase)
			}
			if id == "__kernel__" && q.keys["OSBundleKextsInKernelText"] {
				out.WriteString("<key>OSBundleKextsInKernelText</key><true/>")
			}
		}
		if q.keys["OSBundleExecLoadAddress"] {
			out.number("OSBundleExecLoadAddress", 64, exec)
		}
		if q.keys["OSBundleExecLoadSize"] {
			out.number("OSBundleExecLoadSize", 32, size)
		}
	}
	out.WriteString("</dict>")
	return nil
}

// OSSerialize numbers objects in encounter order. Dictionary keys do
// not take an ID.
type kextXML struct {
	strings.Builder
	next       int
	kernelUUID []byte
	kernelRef  int
	cacheBase  uint64
}

func (x *kextXML) dict() { fmt.Fprintf(x, `<dict ID="%d">`, x.next); x.next++ }
func (x *kextXML) key(s string) {
	x.WriteString("<key>")
	xml.EscapeText(x, []byte(s))
	x.WriteString("</key>")
}
func (x *kextXML) str(k, v string) {
	x.key(k)
	fmt.Fprintf(x, `<string ID="%d">`, x.next)
	x.next++
	xml.EscapeText(x, []byte(v))
	x.WriteString("</string>")
}
func (x *kextXML) data(k string, v []byte) {
	x.key(k)
	fmt.Fprintf(x, `<data ID="%d">`, x.next)
	x.next++
	enc := base64.NewEncoder(base64.StdEncoding, x)
	enc.Write(v)
	enc.Close()
	x.WriteString("</data>")
}
func (x *kextXML) number(k string, bits int, v uint64) {
	x.key(k)
	fmt.Fprintf(x, `<integer size="%d" ID="%d">%#x</integer>`, bits, x.next, v)
	x.next++
}
