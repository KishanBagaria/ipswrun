package emulator

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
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
	return q, q.keys["OSBundleAllPrelinked"]
}

// OSKext::copyInfo includes the identifier and package type even when
// unrequested. CacheLoadAddress and KextsInKernelText apply only to
// static and KCGEN caches, never MH_FILESET.
func (q prelinkedQuery) answer(kc []byte) (string, error) {
	f, err := macho.NewFile(bytes.NewReader(kc))
	if err != nil {
		return "", err
	}
	if f.FileHeader.Type != 0xc {
		return "", fmt.Errorf("expected a fileset kernelcache")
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
	kernel, err := f.GetFileSetFileByName("com.apple.kernel")
	if err != nil {
		return "", err
	}
	if kernel.UUID() == nil {
		return "", fmt.Errorf("no kernel UUID")
	}
	var out kextXML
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
		if files[id] {
			image, err = f.GetFileSetFileByName(id)
			if err != nil {
				return "", err
			}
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
	if image != nil {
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
		if image != nil {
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
