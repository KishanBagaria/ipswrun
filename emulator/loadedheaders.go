package emulator

import (
	"errors"

	"github.com/blacktop/go-macho"
)

// OSKext::copyInfo returns the unslid mach_header_64 and all its load
// commands. The restore image already holds unslid addresses. Measured
// with the raw kext_request on macOS 27.2.1 (KextManager strips headers).
func imageHeaders(image *macho.File, kc []byte) ([]byte, error) {
	text := image.Segment("__TEXT")
	n := 32 + uint64(image.SizeCommands)
	if text == nil || text.Offset > uint64(len(kc)) || n > uint64(len(kc))-text.Offset || n > text.Filesz {
		return nil, errors.New("incomplete kernel image header")
	}
	b := kc[text.Offset : text.Offset+n]
	if le.Uint32(b) != machHeader64 || uint64(le.Uint32(b[20:]))+32 != n {
		return nil, errors.New("invalid kernel image header")
	}
	return b, nil
}

const kernelHeadersReading = "kernel Mach-O headers, 1"

func kernelHeaders(kc []byte) ([]byte, error) {
	k, err := kernelProgram(kc)
	if err != nil {
		return nil, err
	}
	return imageHeaders(k, kc)
}

// A loaded image query, unlike OSBundleAllPrelinked, must not list every
// driver present on disk. The kernel itself has no bundle or executable path.
// limit(ios-unmeasured): OSKext::copyInfo excludes OSBundleMachOHeaders on shipping embedded kernels in XNU. Kext metadata there has not been measured on hardware.
func (m *Machine) loadedHeaders(q prelinkedQuery, embedded bool) string {
	var out kextXML
	out.dict()
	if len(q.ids) == 0 || q.ids["__kernel__"] {
		out.key("__kernel__")
		out.dict()
		if !embedded {
			header, err := away(m.clock, func() ([]byte, error) {
				return m.cfg.KernelReading(kernelHeadersReading, kernelHeaders)
			})
			if err != nil || len(header) == 0 {
				return ""
			}
			out.data("OSBundleMachOHeaders", header)
		}
		out.str("CFBundleIdentifier", "__kernel__")
		if q.keys["OSBundleUUID"] {
			out.data("OSBundleUUID", m.uuid)
		}
		if q.keys["OSBundleLoadAddress"] {
			addr, _, _, _, ok := m.kernelLayout()
			if !ok {
				return ""
			}
			out.number("OSBundleLoadAddress", 64, addr)
		}
		out.WriteString("</dict>")
	}
	if k := m.kext; k != nil && len(k.loadedOrder) > 1 {
		_, bundles, err := prelinkInfo(k.kcFile, k.kc)
		if err != nil {
			return ""
		}
		for _, raw := range bundles {
			b, _ := raw.(map[string]any)
			id, _ := b["CFBundleIdentifier"].(string)
			image := k.loadedFiles[id]
			if image == nil || id == "com.apple.kernel" || len(q.ids) != 0 && !q.ids[id] {
				continue
			}
			out.key(id)
			out.dict()
			if !embedded {
				headers, err := imageHeaders(image, k.kc)
				if err != nil {
					return ""
				}
				out.data("OSBundleMachOHeaders", headers)
			}
			out.str("CFBundleIdentifier", id)
			if pkg, _ := b["CFBundlePackageType"].(string); pkg != "" {
				out.str("CFBundlePackageType", pkg)
			}
			path, _ := b["_PrelinkBundlePath"].(string)
			if q.keys["OSBundlePath"] && path != "" {
				out.str("OSBundlePath", path)
			}
			if rel, _ := b["_PrelinkExecutableRelativePath"].(string); q.keys["OSBundleExecutablePath"] && path != "" && rel != "" {
				out.str("OSBundleExecutablePath", path+"/"+rel)
			}
			if q.keys["OSBundleUUID"] && image.UUID() != nil {
				out.data("OSBundleUUID", image.UUID().UUID[:])
			}
			if q.keys["OSBundleLoadAddress"] {
				text := image.Segment("__TEXT")
				if text == nil {
					return ""
				}
				out.number("OSBundleLoadAddress", 64, text.Addr)
			}
			out.WriteString("</dict>")
		}
	}
	out.WriteString("</dict>")
	return out.String()
}
