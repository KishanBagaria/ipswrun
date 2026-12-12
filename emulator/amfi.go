package emulator

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// __mac_syscall("AMFI", 102, arg) evaluates a DER-encoded Lightweight Code Requirement (LWCR)
// against a running process identified by its audit_token_t, writing a {uint32 code, char msg[1024]}
// result into the caller's error buffer (measured on macOS 27.2.1 against LightweightCodeRequirements).
//
// Struct layout (64 bytes, arm64):
//
//	[0:32]  audit_token_t (8 x uint32: auid, euid, egid, ruid, rgid, pid, asid, pidversion)
//	[32:40] const void *constraint
//	[40:44] uint32_t constraint_len
//	[48:56] void *err_buf
//	[56:60] uint32_t err_len
const (
	amfiErrBufMin = 0x404 // uint32 code + char[1024] message

	// Measured error codes written to err_buf[0:4] on macOS 27.2.1.
	amfiLWCROk              = 0
	amfiLWCRNotMatched      = 1
	amfiLWCRInvalid         = 2
	amfiLWCRUnsupportedCCat = 3
	amfiLWCRNoProcess       = 4
)

// derDict represents a CoreEntitlements DER dictionary (context tag 0xb0 of 0x30 {key, val} pairs).
type derDict []derKV

type derKV struct {
	key string
	val any
}

func (d derDict) get(key string) (any, bool) {
	for _, kv := range d {
		if kv.key == key {
			return kv.val, true
		}
	}
	return nil, false
}

// derReadTLV reads one DER tag-length-value element from b and returns (tag, content, rest, ok).
func derReadTLV(b []byte) (tag byte, content, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag = b[0]
	l := int(b[1])
	pos := 2
	if l&0x80 != 0 {
		nBytes := l & 0x7f
		if nBytes == 0 || nBytes > 4 || pos+nBytes > len(b) {
			return 0, nil, nil, false
		}
		l = 0
		for range nBytes {
			l = l<<8 | int(b[pos])
			pos++
		}
	}
	if l < 0 || pos+l > len(b) {
		return 0, nil, nil, false
	}
	return tag, b[pos : pos+l], b[pos+l:], true
}

func derParseInt(b []byte) (int64, bool) {
	if len(b) == 0 || len(b) > 8 {
		return 0, false
	}
	var v int64
	if b[0]&0x80 != 0 {
		v = -1
	}
	for _, c := range b {
		v = v<<8 | int64(c)
	}
	return v, true
}

func derParseVal(b []byte) (val any, rest []byte, ok bool) {
	tag, content, rest, ok := derReadTLV(b)
	if !ok {
		return nil, nil, false
	}
	switch tag {
	case 0x01: // BOOLEAN
		if len(content) != 1 {
			return nil, nil, false
		}
		return content[0] != 0, rest, true
	case 0x02: // INTEGER
		n, ok := derParseInt(content)
		return n, rest, ok
	case 0x04: // OCTET STRING
		return append([]byte(nil), content...), rest, true
	case 0x0c: // UTF8String
		return string(content), rest, true
	case 0x30: // SEQUENCE (array)
		var arr []any
		cur := content
		for len(cur) > 0 {
			elem, next, ok := derParseVal(cur)
			if !ok {
				return nil, nil, false
			}
			arr = append(arr, elem)
			cur = next
		}
		return arr, rest, true
	case 0xb0: // CONTEXT [16] CONSTRUCTED (CoreEntitlements dictionary)
		d, ok := derParseDict(content)
		return d, rest, ok
	}
	return nil, nil, false
}

func derParseDict(content []byte) (derDict, bool) {
	var d derDict
	cur := content
	for len(cur) > 0 {
		tag, pair, next, ok := derReadTLV(cur)
		if !ok || tag != 0x30 {
			return nil, false
		}
		kTag, kBytes, afterKey, ok := derReadTLV(pair)
		if !ok || kTag != 0x0c {
			return nil, false
		}
		v, trailing, ok := derParseVal(afterKey)
		if !ok || len(trailing) != 0 {
			return nil, false
		}
		d = append(d, derKV{key: string(kBytes), val: v})
		cur = next
	}
	return d, true
}

// parseCEDER parses a CoreEntitlements DER container:
//
//	0x70 (APPLICATION [16] CONSTRUCTED) { 0x02 version, 0xb0 dict }
func parseCEDER(data []byte) (derDict, bool) {
	tag, body, rest, ok := derReadTLV(data)
	if !ok || tag != 0x70 || len(rest) != 0 {
		return nil, false
	}
	vTag, vBytes, afterVer, ok := derReadTLV(body)
	if !ok || vTag != 0x02 {
		return nil, false
	}
	if _, ok := derParseInt(vBytes); !ok {
		return nil, false
	}
	dTag, dBytes, trailing, ok := derReadTLV(afterVer)
	if !ok || dTag != 0xb0 || len(trailing) != 0 {
		return nil, false
	}
	return derParseDict(dBytes)
}

var errLWCRUnknown = errors.New("unknown LWCR constraint")

func (p *Process) amfiEvalLWCR(a []uint64) int64 {
	raw := p.read(a[2], 64)
	pid := le.Uint32(raw[20:24])
	pidver := le.Uint32(raw[28:32])
	constraintPtr := le.Uint64(raw[32:40])
	constraintLen := le.Uint32(raw[40:44])
	errBufPtr := le.Uint64(raw[48:56])
	errBufLen := le.Uint32(raw[56:60])

	writeErr := func(code uint32, msg string) {
		if errBufPtr == 0 || errBufLen < amfiErrBufMin {
			return
		}
		buf := make([]byte, amfiErrBufMin)
		le.PutUint32(buf[0:4], code)
		copy(buf[4:amfiErrBufMin-1], msg)
		p.write(errBufPtr, buf)
	}

	if constraintPtr == 0 || constraintLen == 0 || constraintLen > 1<<20 {
		writeErr(amfiLWCRInvalid, "failed to construct an LWCR from the provided buffer (error: 1)")
		return -eINVAL
	}
	der := p.read(constraintPtr, uint64(constraintLen))
	top, ok := parseCEDER(der)
	if !ok {
		writeErr(amfiLWCRInvalid, "failed to construct an LWCR from the provided buffer (error: 1)")
		return -eINVAL
	}
	if ccatVal, hasCCat := top.get("ccat"); hasCCat {
		if ccat, ok := ccatVal.(int64); !ok {
			writeErr(amfiLWCRInvalid, "failed to construct an LWCR from the provided buffer (error: 1)")
			return -eINVAL
		} else if ccat != 0 {
			writeErr(amfiLWCRUnsupportedCCat, fmt.Sprintf("Constraint categories are not supported when matching against a running process (cc:%d)", ccat))
			return -eINVAL
		}
	}

	// Locate live target process matching (pid, pidversion).
	var target *Process
	for _, proc := range p.m.procs {
		if !proc.exited && proc.pid == pid && proc.version == pidver {
			target = proc
			break
		}
	}
	if target == nil {
		writeErr(amfiLWCRNoProcess, fmt.Sprintf("No process found pid: %d pidversion: %d", pid, pidver))
		return -eSRCH
	}

	reqsVal, hasReqs := top.get("reqs")
	if !hasReqs {
		writeErr(amfiLWCRInvalid, "Requirement not satisfied: The dictionary of dependent operations is empty.")
		return 0
	}
	reqs, ok := reqsVal.(derDict)
	if !ok {
		writeErr(amfiLWCRInvalid, "failed to construct an LWCR from the provided buffer (error: 1)")
		return -eINVAL
	}
	if len(reqs) == 0 {
		writeErr(amfiLWCRInvalid, "Requirement not satisfied: The dictionary of dependent operations is empty.")
		return 0
	}
	p.note("  AMFI 102 reqs: %#v", reqs)

	matched, unknown, err := evalLWCRDict(target, reqs)
	if err != nil {
		if errors.Is(err, errLWCRUnknown) {
			p.unimplemented("AMFI 102 LWCR "+unknown, a)
			return -eNOSYS
		}
		writeErr(amfiLWCRInvalid, err.Error())
		return -eINVAL
	}
	if matched {
		writeErr(amfiLWCROk, "")
		return 0
	}
	writeErr(amfiLWCRNotMatched, "Requirement not satisfied: Constraint not matched")
	return 0
}

// validationCategory returns Apple's LWCR validation-category integer for a process:
// 1 = platform binary, 10 = ad-hoc signed, 0 = unsigned / other.
// limit(diverge): AMFI 102 LWCR validation-category only distinguishes platform (1), ad-hoc (10), and unsigned/other (0); measured on macOS 27.2.1 only.
func (p *Process) validationCategory() int64 {
	if p.platform {
		return 1
	}
	if p.signed && p.signedFlags&0x2 != 0 { // CS_ADHOC
		return 10
	}
	return 0
}

// targetEntitlements parses target's entitlements (preferring entitlementsDER, falling back to XML).
func (p *Process) targetEntitlements() derDict {
	d, _ := p.parsedEntitlements()
	return d
}

// An empty dictionary and an unsigned process both have no keys. Keep
// those cases distinct from a signature whose entitlements cannot be read.
func (p *Process) parsedEntitlements() (derDict, bool) {
	if len(p.entitlementsDER) > 0 {
		if d, ok := parseCEDER(p.entitlementsDER); ok {
			return d, true
		}
	}
	if p.entitlements != "" {
		return parseXMLEntitlements(p.entitlements)
	}
	return nil, len(p.entitlementsDER) == 0
}

// parseXMLEntitlements parses an Apple XML entitlements plist into a derDict.
func parseXMLEntitlements(src string) (derDict, bool) {
	dec := xml.NewDecoder(strings.NewReader(src))
	var parseElem func(start xml.StartElement) (any, bool)
	parseElem = func(start xml.StartElement) (any, bool) {
		switch start.Name.Local {
		case "true":
			_ = dec.Skip()
			return true, true
		case "false":
			_ = dec.Skip()
			return false, true
		case "string":
			var s string
			if err := dec.DecodeElement(&s, &start); err != nil {
				return nil, false
			}
			return s, true
		case "integer":
			var s string
			if err := dec.DecodeElement(&s, &start); err != nil {
				return nil, false
			}
			trimmed := strings.TrimSpace(s)
			if n, err := strconv.ParseInt(trimmed, 0, 64); err == nil {
				return n, true
			}
			if u, err := strconv.ParseUint(trimmed, 0, 64); err == nil {
				return u, true
			}
			return nil, false
		case "data":
			var s string
			if err := dec.DecodeElement(&s, &start); err != nil {
				return nil, false
			}
			b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
			if err != nil {
				return nil, false
			}
			return b, true
		case "array":
			var arr []any
			for {
				tok, err := dec.Token()
				if err != nil {
					return nil, false
				}
				switch t := tok.(type) {
				case xml.StartElement:
					v, ok := parseElem(t)
					if !ok {
						return nil, false
					}
					arr = append(arr, v)
				case xml.EndElement:
					return arr, true
				}
			}
		case "dict":
			var d derDict
			var curKey string
			hasKey := false
			for {
				tok, err := dec.Token()
				if err != nil {
					return nil, false
				}
				switch t := tok.(type) {
				case xml.StartElement:
					if t.Name.Local == "key" {
						if err := dec.DecodeElement(&curKey, &t); err != nil {
							return nil, false
						}
						hasKey = true
					} else if hasKey {
						v, ok := parseElem(t)
						if !ok {
							return nil, false
						}
						d = append(d, derKV{key: curKey, val: v})
						hasKey = false
					} else {
						_ = dec.Skip()
					}
				case xml.EndElement:
					return d, true
				}
			}
		default:
			_ = dec.Skip()
			return nil, true
		}
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "dict" {
			v, ok := parseElem(se)
			if !ok {
				return nil, false
			}
			d, _ := v.(derDict)
			return d, true
		}
	}
}

func evalLWCRDict(target *Process, d derDict) (bool, string, error) {
	for _, kv := range d {
		ok, unk, err := evalLWCREntry(target, kv.key, kv.val)
		if err != nil {
			return false, unk, err
		}
		if !ok {
			return false, "", nil
		}
	}
	return true, "", nil
}

func evalLWCREntry(target *Process, key string, val any) (bool, string, error) {
	switch key {
	case "$and":
		sub, ok := val.(derDict)
		if !ok {
			return false, "", errors.New("invalid $and operand")
		}
		return evalLWCRDict(target, sub)
	case "$or":
		sub, ok := val.(derDict)
		if !ok {
			return false, "", errors.New("invalid $or operand")
		}
		for _, kv := range sub {
			m, unk, err := evalLWCREntry(target, kv.key, kv.val)
			if err != nil {
				return false, unk, err
			}
			if m {
				return true, "", nil
			}
		}
		return false, "", nil
	case "$or-array":
		arr, ok := val.([]any)
		if !ok {
			return false, "", errors.New("invalid $or-array operand")
		}
		for _, elem := range arr {
			m, unk, err := evalLWCRArrayElem(target, elem)
			if err != nil {
				return false, unk, err
			}
			if m {
				return true, "", nil
			}
		}
		return false, "", nil
	case "$and-array":
		arr, ok := val.([]any)
		if !ok {
			return false, "", errors.New("invalid $and-array operand")
		}
		for _, elem := range arr {
			m, unk, err := evalLWCRArrayElem(target, elem)
			if err != nil || !m {
				return false, unk, err
			}
		}
		return true, "", nil
	case "$not":
		sub, ok := val.(derDict)
		if !ok {
			return false, "", errors.New("invalid $not operand")
		}
		m, unk, err := evalLWCRDict(target, sub)
		if err != nil {
			return false, unk, err
		}
		return !m, "", nil
	case "$optional":
		sub, ok := val.(derDict)
		if !ok {
			return false, "", errors.New("invalid $optional operand")
		}
		_, unk, err := evalLWCRDict(target, sub)
		if err != nil {
			return false, unk, err
		}
		return true, "", nil
	case "signing-identifier":
		return matchLWCRString(target.identity, val)
	case "team-identifier":
		return matchLWCRString(target.team, val)
	case "validation-category":
		return matchLWCRInt(target.validationCategory(), val)
	case "on-system-volume", "on-authorized-authapfs-volume":
		want, ok := val.(bool)
		if !ok {
			return false, "", errors.New("invalid bool fact " + key)
		}
		onSys := target.platform
		return onSys == want, "", nil
	case "is-init-proc":
		want, ok := val.(bool)
		if !ok {
			return false, "", errors.New("invalid is-init-proc")
		}
		return (target.pid == 1) == want, "", nil
	case "cdhash":
		want, ok := val.([]byte)
		if !ok {
			return false, "", errors.New("invalid cdhash")
		}
		got, err := hex.DecodeString(target.cdhash)
		return err == nil && bytes.Equal(got, want), "", nil
	case "entitlements":
		sub, ok := val.(derDict)
		if !ok {
			return false, "", errors.New("invalid entitlements query")
		}
		return evalLWCREntitlements(target.targetEntitlements(), sub)
	}
	return false, key, errLWCRUnknown
}

func matchLWCRString(got string, cond any) (bool, string, error) {
	switch c := cond.(type) {
	case string:
		return got == c, "", nil
	case derDict:
		for _, kv := range c {
			switch kv.key {
			case "$in":
				arr, ok := kv.val.([]any)
				if !ok {
					return false, "", errors.New("invalid $in operand")
				}
				found := false
				for _, elem := range arr {
					if s, ok := elem.(string); ok && s == got {
						found = true
						break
					}
				}
				if !found {
					return false, "", nil
				}
			case "$prefix":
				s, ok := kv.val.(string)
				if !ok {
					return false, "", errors.New("invalid $prefix operand")
				}
				if !strings.HasPrefix(got, s) {
					return false, "", nil
				}
			case "$suffix":
				s, ok := kv.val.(string)
				if !ok {
					return false, "", errors.New("invalid $suffix operand")
				}
				if !strings.HasSuffix(got, s) {
					return false, "", nil
				}
			case "$optional":
				// Optional string condition: always satisfied even if absent.
			default:
				return false, kv.key, errLWCRUnknown
			}
		}
		return true, "", nil
	}
	return false, "", errors.New("invalid string condition")
}

func matchLWCRInt(got int64, cond any) (bool, string, error) {
	switch c := cond.(type) {
	case int64:
		return got == c, "", nil
	case derDict:
		for _, kv := range c {
			switch kv.key {
			case "$in":
				arr, ok := kv.val.([]any)
				if !ok {
					return false, "", errors.New("invalid int $in operand")
				}
				if !slices.ContainsFunc(arr, func(e any) bool {
					n, ok := e.(int64)
					return ok && n == got
				}) {
					return false, "", nil
				}
			default:
				return false, kv.key, errLWCRUnknown
			}
		}
		return true, "", nil
	}
	return false, "", errors.New("invalid int condition")
}

func evalLWCRArrayElem(target *Process, elem any) (bool, string, error) {
	switch e := elem.(type) {
	case derDict:
		return evalLWCRDict(target, e)
	case []any:
		if len(e) == 2 {
			if k, ok := e[0].(string); ok {
				return evalLWCREntry(target, k, e[1])
			}
		}
	}
	return false, "", errors.New("invalid array constraint element")
}

func evalLWCREntitlements(ents derDict, query derDict) (bool, string, error) {
	for _, kv := range query {
		switch kv.key {
		case "$query":
			ops, ok := kv.val.([]any)
			if !ok {
				return false, "", errors.New("invalid entitlements $query")
			}
			m, unk, err := evalCEQuery(ents, ops)
			if err != nil || !m {
				return false, unk, err
			}
		case "$and":
			sub, ok := kv.val.(derDict)
			if !ok {
				return false, "", errors.New("invalid entitlements $and")
			}
			m, unk, err := evalLWCREntitlements(ents, sub)
			if err != nil || !m {
				return false, unk, err
			}
		case "$or":
			sub, ok := kv.val.(derDict)
			if !ok {
				return false, "", errors.New("invalid entitlements $or")
			}
			matched := false
			for _, branch := range sub {
				m, unk, err := evalLWCREntitlements(ents, derDict{branch})
				if err != nil {
					return false, unk, err
				}
				if m {
					matched = true
					break
				}
			}
			if !matched {
				return false, "", nil
			}
		case "$not":
			sub, ok := kv.val.(derDict)
			if !ok {
				return false, "", errors.New("invalid entitlements $not")
			}
			m, unk, err := evalLWCREntitlements(ents, sub)
			if err != nil {
				return false, unk, err
			}
			if m {
				return false, "", nil
			}
		case "$optional":
			// Optional entitlement branch.
		default:
			actual, present := ents.get(kv.key)
			m, unk, err := matchEntitlementVal(actual, present, kv.val)
			if err != nil || !m {
				return false, unk, err
			}
		}
	}
	return true, "", nil
}

func matchEntitlementVal(actual any, present bool, cond any) (bool, string, error) {
	switch c := cond.(type) {
	case bool:
		if !present {
			return false, "", nil
		}
		b, ok := actual.(bool)
		return ok && b == c, "", nil
	case int64:
		if !present {
			return false, "", nil
		}
		n, ok := actual.(int64)
		return ok && n == c, "", nil
	case string:
		if !present {
			return false, "", nil
		}
		s, ok := actual.(string)
		return ok && s == c, "", nil
	case derDict:
		for _, kv := range c {
			switch kv.key {
			case "$exists":
				want, ok := kv.val.(bool)
				if !ok {
					return false, "", errors.New("invalid $exists")
				}
				if present != want {
					return false, "", nil
				}
			case "$in":
				if !present {
					return false, "", nil
				}
				arr, ok := kv.val.([]any)
				if !ok {
					return false, "", errors.New("invalid entitlement $in")
				}
				if s, ok := actual.(string); ok {
					if !slices.ContainsFunc(arr, func(e any) bool { es, ok := e.(string); return ok && es == s }) {
						return false, "", nil
					}
				} else if a, ok := actual.([]any); ok {
					// Array entitlement: any element in arr matches.
					matched := false
					for _, elem := range a {
						if es, ok := elem.(string); ok && slices.ContainsFunc(arr, func(e any) bool { x, ok := e.(string); return ok && x == es }) {
							matched = true
							break
						}
					}
					if !matched {
						return false, "", nil
					}
				} else {
					return false, "", nil
				}
			case "$prefix":
				if !present {
					return false, "", nil
				}
				s, ok := actual.(string)
				pref, ok2 := kv.val.(string)
				if !ok || !ok2 || !strings.HasPrefix(s, pref) {
					return false, "", nil
				}
			case "$optional":
				if !present {
					continue
				}
				m, unk, err := matchEntitlementVal(actual, present, kv.val)
				if err != nil || !m {
					return false, unk, err
				}
			default:
				return false, kv.key, errLWCRUnknown
			}
		}
		return true, "", nil
	}
	return false, "", errors.New("invalid entitlement condition")
}

// evalCEQuery executes a CoreEntitlements DERQL query (XNU EXTERNAL_HEADERS/CoreEntitlements/Entitlements.h)
// encoded as an array of [opcode, param] pairs against a process's entitlements dictionary.
func evalCEQuery(ents derDict, ops []any) (bool, string, error) {
	return evalCEQueryFrom(ents, ops)
}

func evalCEQueryFrom(cur any, ops []any) (bool, string, error) {
	for i, rawOp := range ops {
		pair, ok := rawOp.([]any)
		if !ok || len(pair) < 1 {
			return false, "", errors.New("invalid CEQuery operation")
		}
		opcode, ok := pair[0].(int64)
		if !ok {
			return false, "", errors.New("invalid CEQuery opcode")
		}
		var param any
		if len(pair) >= 2 {
			param = pair[1]
		}
		switch opcode {
		case 0: // kCEOpNoop
		case 1: // kCEOpSelectKey
			d, ok := cur.(derDict)
			k, ok2 := param.(string)
			if !ok || !ok2 {
				return false, "", nil
			}
			next, found := d.get(k)
			if !found {
				return false, "", nil
			}
			cur = next
		case 2: // kCEOpSelectIndex
			arr, ok := cur.([]any)
			idx, ok2 := param.(int64)
			if !ok || !ok2 || idx < 0 || int(idx) >= len(arr) {
				return false, "", nil
			}
			cur = arr[idx]
		case 3: // kCEOpMatchString
			s, ok := cur.(string)
			want, ok2 := param.(string)
			if !ok || !ok2 || s != want {
				return false, "", nil
			}
		case 4: // kCEOpMatchStringPrefix
			s, ok := cur.(string)
			pref, ok2 := param.(string)
			if !ok || !ok2 || !strings.HasPrefix(s, pref) {
				return false, "", nil
			}
		case 5: // kCEOpMatchBool
			b, ok := cur.(bool)
			want, ok2 := param.(bool)
			if !ok || !ok2 || b != want {
				return false, "", nil
			}
		case 6: // kCEOpStringValueAllowed
			want, ok := param.(string)
			if !ok {
				return false, "", nil
			}
			switch v := cur.(type) {
			case string:
				if v != want {
					return false, "", nil
				}
			case []any:
				if !slices.ContainsFunc(v, func(e any) bool { s, ok := e.(string); return ok && s == want }) {
					return false, "", nil
				}
			default:
				return false, "", nil
			}
		case 7: // kCEOpMatchInteger
			n, ok := cur.(int64)
			want, ok2 := param.(int64)
			if !ok || !ok2 || n != want {
				return false, "", nil
			}
		case 8: // kCEOpStringPrefixValueAllowed
			pref, ok := param.(string)
			if !ok {
				return false, "", nil
			}
			switch v := cur.(type) {
			case string:
				if !strings.HasPrefix(v, pref) {
					return false, "", nil
				}
			case []any:
				if !slices.ContainsFunc(v, func(e any) bool { s, ok := e.(string); return ok && strings.HasPrefix(s, pref) }) {
					return false, "", nil
				}
			default:
				return false, "", nil
			}
		case 9: // kCEOpSelectKeyWithPrefix (try every matching key against the remaining query)
			d, ok := cur.(derDict)
			pref, ok2 := param.(string)
			if !ok || !ok2 {
				return false, "", nil
			}
			for _, kv := range d {
				if strings.HasPrefix(kv.key, pref) {
					m, unk, err := evalCEQueryFrom(kv.val, ops[i+1:])
					if err != nil {
						return false, unk, err
					}
					if m {
						return true, "", nil
					}
				}
			}
			return false, "", nil
		case 10: // kCEOpIntegerValueAllowed
			want, ok := param.(int64)
			if !ok {
				return false, "", nil
			}
			switch v := cur.(type) {
			case int64:
				if v != want {
					return false, "", nil
				}
			case []any:
				if !slices.ContainsFunc(v, func(e any) bool { n, ok := e.(int64); return ok && n == want }) {
					return false, "", nil
				}
			default:
				return false, "", nil
			}
		case 12: // kCEOpMatchData
			b, ok := cur.([]byte)
			want, ok2 := param.([]byte)
			if !ok || !ok2 || !bytes.Equal(b, want) {
				return false, "", nil
			}
		case 13: // kCEOpMatchDataValueAllowed
			want, ok := param.([]byte)
			if !ok {
				return false, "", nil
			}
			switch v := cur.(type) {
			case []byte:
				if !bytes.Equal(v, want) {
					return false, "", nil
				}
			case []any:
				if !slices.ContainsFunc(v, func(e any) bool { b, ok := e.([]byte); return ok && bytes.Equal(b, want) }) {
					return false, "", nil
				}
			default:
				return false, "", nil
			}
		default:
			return false, fmt.Sprintf("CEQuery op %d", opcode), errLWCRUnknown
		}
	}
	return true, "", nil
}
