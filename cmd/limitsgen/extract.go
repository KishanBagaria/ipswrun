package main

import (
	"cmp"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Inventory holds every limit, ABI table, stop site, epistemic caveat, and command-suite
// discrepancy extracted mechanically from the repository.
type Inventory struct {
	BSDKnown          []NamedNum
	BSDImplemented    map[string]bool
	BSDMissing        []NamedNum
	MachKnown         []NamedNum
	MachImplemented   map[string]bool
	MachMissing       []NamedNum
	MIGRoutines       []NamedNum
	ObjectMIG         []ObjectMIGGroup
	LaunchdRoutines   []NamedNum
	SysctlKeys        []string
	StopSites         []StopSite
	StructuredLimits  []Caveat
	Caveats           []Caveat
	CommandsTotal     int
	CommandsKnownDiff []KnownCommand
}

type NamedNum struct {
	Num  int64
	Name string
}

type ObjectMIGGroup struct {
	Object string
	File   string
	IDs    []int64
}

type StopSite struct {
	File    string
	Line    int
	Func    string
	Kind    string // "unimplemented", "stopKind", "unsupported"
	Message string
}

type Caveat struct {
	File     string
	Line     int
	Category string // structured kind, or "source-only", "sip-off", "ios-unmeasured", "unmeasured", "untested"
	Text     string
}

type KnownCommand struct {
	List    string
	Outcome string
	Why     string
	Command string
}

var (
	structuredTagRe = regexp.MustCompile(`(?i)\blimit\(([a-z0-9:_-]+)\)\s*:\s*(.+)`)
	stopOnlyRe      = regexp.MustCompile(`(?i)\b(what was not measured stops|was not measured stops|not measured and stops|stops as unmeasured|stops the run|stop if a watch|stops a call|are the calls that stop)\b`)
)

// Extract walks the repository at root and extracts all mechanical limit facts.
func Extract(root string) (*Inventory, error) {
	inv := &Inventory{
		BSDImplemented:  map[string]bool{},
		MachImplemented: map[string]bool{},
	}

	bsdNames := map[int64]string{}
	machNames := map[int64]string{}
	sysctlSet := map[string]bool{}
	migSeen := map[int64]string{}
	objectMIGMap := map[string]*ObjectMIGGroup{}

	// First pass: parse all non-test Go files under apfsdisk/, cmd/, dyldcache/, emulator/, rangefs/.
	type parsedFile struct {
		rel  string
		file *ast.File
		pkg  string
	}
	var parsed []parsedFile
	fset := token.NewFileSet()

	scanDirs := []string{"apfsdisk", "cmd", "dyldcache", "emulator", "rangefs"}
	for _, dir := range scanDirs {
		base := filepath.Join(root, dir)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" || d.Name() == "limitsgen" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
			if err != nil {
				return fmt.Errorf("parse %s: %w", rel, err)
			}
			parsed = append(parsed, parsedFile{rel: rel, file: f, pkg: dir})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	// Collect emulator package-level integer constants to resolve constant references in
	// object MIG switches (the only consumer).
	emulatorConsts := map[string]int64{}
	for _, pf := range parsed {
		if pf.pkg == "emulator" {
			collectIntConsts(pf.file, emulatorConsts)
		}
	}

	// Detect message-forwarding stop wrapper methods/functions in emulator/ whose body
	// directly invokes unimplemented(...) or stopKind(StopUnimplemented, ...) (e.g.,
	// udpStops, icmpStops, controlStops, avpAES.unhandled, avpGIC.unhandled).
	wrapperDefs := map[string]bool{}     // funcName(fn) -> true (skip counting body itself)
	wrapperByName := map[string]string{} // method name -> kind
	for _, pf := range parsed {
		if pf.pkg != "emulator" {
			continue
		}
		for _, decl := range pf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if kind, ok := stopWrapperKind(fn, nil); ok {
				wrapperDefs[funcName(fn)] = true
				wrapperByName[fn.Name.Name] = kind
			}
		}
	}
	// Second pass: catch thin wrappers that forward to another wrapper (e.g. virtioPCI.stop -> pcieHost.stop).
	for _, pf := range parsed {
		if pf.pkg != "emulator" {
			continue
		}
		for _, decl := range pf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || wrapperDefs[funcName(fn)] {
				continue
			}
			if kind, ok := stopWrapperKind(fn, wrapperByName); ok {
				wrapperDefs[funcName(fn)] = true
				wrapperByName[fn.Name.Name] = kind
			}
		}
	}

	for _, pf := range parsed {
		switch pf.rel {
		case "emulator/names.go":
			forCompositeLit(pf.file, "bsdNames", func(cl *ast.CompositeLit) { readIntStringComposite(cl, bsdNames) })
		case "emulator/bsd.go":
			forCompositeLit(pf.file, "bsdHandlers", func(cl *ast.CompositeLit) { readStringMapKeys(cl, inv.BSDImplemented) })
			forCompositeLit(pf.file, "trivial", func(cl *ast.CompositeLit) { readStringMapKeys(cl, inv.BSDImplemented) })
			extractSysctlKeys(pf.file, sysctlSet)
		case "emulator/mach.go":
			forCompositeLit(pf.file, "machNames", func(cl *ast.CompositeLit) { readIntStringComposite(cl, machNames) })
			forCompositeLit(pf.file, "machHandlers", func(cl *ast.CompositeLit) { readStringMapKeys(cl, inv.MachImplemented) })
			extractMIGRoutines(pf.file, fset, migSeen)
		case "emulator/launchd.go":
			inv.LaunchdRoutines = extractLaunchdRoutines(pf.file)
		}

		if pf.pkg == "emulator" {
			extractObjectMIG(pf.file, pf.rel, emulatorConsts, objectMIGMap)
		}

		extractStopSites(pf.file, fset, pf.rel, pf.pkg, wrapperDefs, wrapperByName, &inv.StopSites)
		extractCaveats(pf.file, fset, pf.rel, &inv.StructuredLimits, &inv.Caveats)
	}

	// Indirect syscall(num, ...) is dispatched specially in Process.bsd before table lookup.
	inv.BSDImplemented["syscall"] = true

	// Build sorted BSD lists (matching bsd(): _nocancel aliases dispatch to base handler).
	for num, name := range bsdNames {
		inv.BSDKnown = append(inv.BSDKnown, NamedNum{Num: num, Name: name})
		base := strings.ReplaceAll(name, "_nocancel", "")
		if !inv.BSDImplemented[base] {
			inv.BSDMissing = append(inv.BSDMissing, NamedNum{Num: num, Name: name})
		}
	}
	slices.SortFunc(inv.BSDKnown, compareNamedNum)
	slices.SortFunc(inv.BSDMissing, compareNamedNum)

	// Build sorted Mach trap lists.
	for num, name := range machNames {
		inv.MachKnown = append(inv.MachKnown, NamedNum{Num: num, Name: name})
		if !inv.MachImplemented[name] {
			inv.MachMissing = append(inv.MachMissing, NamedNum{Num: num, Name: name})
		}
	}
	slices.SortFunc(inv.MachKnown, compareNamedNum)
	slices.SortFunc(inv.MachMissing, compareNamedNum)

	for num, name := range migSeen {
		inv.MIGRoutines = append(inv.MIGRoutines, NamedNum{Num: num, Name: name})
	}
	slices.SortFunc(inv.MIGRoutines, compareNamedNum)

	for _, g := range objectMIGMap {
		slices.Sort(g.IDs)
		g.IDs = slices.Compact(g.IDs)
		if len(g.IDs) > 0 {
			inv.ObjectMIG = append(inv.ObjectMIG, *g)
		}
	}
	slices.SortFunc(inv.ObjectMIG, func(a, b ObjectMIGGroup) int {
		return cmp.Compare(a.Object, b.Object)
	})

	slices.SortFunc(inv.LaunchdRoutines, compareNamedNum)

	for k := range sysctlSet {
		inv.SysctlKeys = append(inv.SysctlKeys, k)
	}
	slices.Sort(inv.SysctlKeys)
	// StopSites, StructuredLimits and Caveats are already in file/line order: directories
	// are scanned alphabetically, WalkDir is lexical, and the AST is visited in source order.

	if err := extractCommandsSuite(root, inv); err != nil {
		return nil, err
	}

	return inv, nil
}

func compareNamedNum(a, b NamedNum) int {
	return cmp.Or(cmp.Compare(a.Num, b.Num), cmp.Compare(a.Name, b.Name))
}

func collectIntConsts(file *ast.File, out map[string]int64) {
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				if v, ok := evalIntExpr(vs.Values[i], out); ok {
					out[name.Name] = v
				}
			}
		}
	}
}

func evalIntExpr(expr ast.Expr, consts map[string]int64) (int64, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind == token.INT {
			v := constant.MakeFromLiteral(e.Value, token.INT, 0)
			if n, ok := constant.Int64Val(v); ok {
				return n, true
			}
		}
	case *ast.UnaryExpr:
		if e.Op == token.SUB {
			if n, ok := evalIntExpr(e.X, consts); ok {
				return -n, true
			}
		}
	case *ast.Ident:
		if n, ok := consts[e.Name]; ok {
			return n, true
		}
	case *ast.ParenExpr:
		return evalIntExpr(e.X, consts)
	}
	return 0, false
}

// forCompositeLit calls fn with every composite literal assigned to the identifier target,
// whether in a var/const declaration or an assignment statement.
func forCompositeLit(file *ast.File, target string, fn func(*ast.CompositeLit)) {
	visit := func(names []ast.Expr, values []ast.Expr) {
		for i, lhs := range names {
			if id, ok := lhs.(*ast.Ident); ok && id.Name == target && i < len(values) {
				if cl, ok := values[i].(*ast.CompositeLit); ok {
					fn(cl)
				}
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ValueSpec:
			names := make([]ast.Expr, len(x.Names))
			for i, id := range x.Names {
				names[i] = id
			}
			visit(names, x.Values)
		case *ast.AssignStmt:
			visit(x.Lhs, x.Rhs)
		}
		return true
	})
}

func readIntStringComposite(cl *ast.CompositeLit, out map[int64]string) {
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		k, ok := evalIntExpr(kv.Key, nil)
		if !ok {
			continue
		}
		v, ok := stringLitVal(kv.Value)
		if !ok {
			continue
		}
		out[k] = v
	}
}

func readStringMapKeys(cl *ast.CompositeLit, out map[string]bool) {
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if s, ok := stringLitVal(kv.Key); ok {
			out[s] = true
		}
	}
}

func extractMIGRoutines(file *ast.File, fset *token.FileSet, out map[int64]string) {
	// Map line -> trailing comment so anonymous entries keep their MIG routine name.
	lineComment := map[int]string{}
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			line := fset.Position(c.Pos()).Line
			txt := strings.TrimSpace(strings.TrimPrefix(c.Text, "//"))
			if idx := strings.IndexAny(txt, ":,"); idx > 0 {
				txt = strings.TrimSpace(txt[:idx])
			}
			lineComment[line] = txt
		}
	}
	forCompositeLit(file, "migRoutines", func(cl *ast.CompositeLit) {
		for _, elt := range cl.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			num, ok := evalIntExpr(kv.Key, nil)
			if !ok {
				continue
			}
			name := ""
			if ident, ok := kv.Value.(*ast.Ident); ok && ident.Name != "ok" {
				name = ident.Name
			} else if c := lineComment[fset.Position(kv.Pos()).Line]; c != "" {
				name = c
			}
			out[num] = name
		}
	})
}

func extractLaunchdRoutines(file *ast.File) []NamedNum {
	consts := map[string]int64{}
	collectIntConsts(file, consts)
	var out []NamedNum
	for name, num := range consts {
		if strings.HasPrefix(name, "routine") {
			out = append(out, NamedNum{Num: num, Name: name})
		}
	}
	return out
}

func extractObjectMIG(file *ast.File, rel string, consts map[string]int64, groups map[string]*ObjectMIGGroup) {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv == nil || len(fn.Recv.List) == 0 || fn.Body == nil {
			continue
		}
		if fn.Name.Name != "request" && fn.Name.Name != "read" {
			continue
		}
		// Match request(p *Process, id uint32, body []byte) (migReply, bool)
		if fn.Type.Params == nil || len(fn.Type.Params.List) < 2 {
			continue
		}
		recv := recvTypeName(fn.Recv.List[0].Type)
		if recv == "" || recv == "avpUtilStorage" {
			continue
		}
		var ids []int64
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			sw, ok := n.(*ast.SwitchStmt)
			if !ok || sw.Tag == nil {
				return true
			}
			tagID, ok := sw.Tag.(*ast.Ident)
			if !ok || tagID.Name != "id" {
				return true
			}
			for _, stmt := range sw.Body.List {
				cc, ok := stmt.(*ast.CaseClause)
				if !ok {
					continue
				}
				for _, expr := range cc.List {
					if v, ok := evalIntExpr(expr, consts); ok {
						ids = append(ids, v)
					}
				}
			}
			return true
		})
		if len(ids) == 0 {
			continue
		}
		g := groups[recv]
		if g == nil {
			g = &ObjectMIGGroup{Object: recv, File: rel}
			groups[recv] = g
		}
		g.IDs = append(g.IDs, ids...)
	}
}

func extractSysctlKeys(file *ast.File, out map[string]bool) {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "sysctlValue" || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				for i, lhs := range x.Lhs {
					// p.sysctls = map[string]any{...}
					if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "sysctls" && i < len(x.Rhs) {
						if cl, ok := x.Rhs[i].(*ast.CompositeLit); ok {
							readStringMapKeys(cl, out)
						}
					}
					// p.sysctls["foo"] = ...
					if idx, ok := lhs.(*ast.IndexExpr); ok {
						if sel, ok := idx.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "sysctls" {
							if s, ok := stringLitVal(idx.Index); ok {
								out[s] = true
							}
						}
					}
				}
			case *ast.BinaryExpr:
				// name == "kern.version" etc.
				if x.Op == token.EQL {
					if id, ok := x.X.(*ast.Ident); ok && id.Name == "name" {
						if s, ok := stringLitVal(x.Y); ok && strings.Contains(s, ".") {
							out[s] = true
						}
					}
				}
			case *ast.RangeStmt:
				// kern.sysv.* map literal
				if cl, ok := x.X.(*ast.CompositeLit); ok {
					keys := map[string]bool{}
					readStringMapKeys(cl, keys)
					if keys["shmmax"] {
						for k := range keys {
							out["kern.sysv."+k] = true
						}
					}
				}
			}
			return true
		})
	}
}

// funcName is "Recv.Name" for methods and "Name" for functions.
func funcName(fn *ast.FuncDecl) string {
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		if r := recvTypeName(fn.Recv.List[0].Type); r != "" {
			return r + "." + fn.Name.Name
		}
	}
	return fn.Name.Name
}

// stopWrapperKind reports whether fn is a short, branch-free helper that forwards a
// string message directly to unimplemented(...) or stopKind(StopUnimplemented, ...).
// Fixed-message interface methods like eventSock.bind or fseDeviceFD.write are
// intentionally NOT treated as wrappers.
func stopWrapperKind(fn *ast.FuncDecl, existing map[string]string) (string, bool) {
	if fn.Body == nil || len(fn.Body.List) == 0 || len(fn.Body.List) > 4 {
		return "", false
	}
	if fn.Name.Name == "unimplemented" || fn.Name.Name == "stopKind" {
		return "", false
	}
	if fn.Type.Params == nil || !slices.ContainsFunc(fn.Type.Params.List, func(f *ast.Field) bool {
		id, ok := f.Type.(*ast.Ident)
		return ok && id.Name == "string"
	}) {
		return "", false
	}
	kind := ""
	hasBranch := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.IfStmt, *ast.SwitchStmt, *ast.ForStmt, *ast.RangeStmt:
			hasBranch = true
			return false
		case *ast.CallExpr:
			if isUnimplementedCall(x) {
				kind = "unimplemented"
			} else if isStopKindUnimplemented(x) {
				kind = "stopKind"
			} else if existing != nil {
				if k := wrapperStopCall(x, existing); k != "" {
					kind = k
				}
			}
		}
		return true
	})
	if kind == "" || hasBranch {
		return "", false
	}
	return kind, true
}

func extractStopSites(file *ast.File, fset *token.FileSet, rel, pkg string, wrapperDefs map[string]bool, wrapperByName map[string]string, out *[]StopSite) {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		fnName := funcName(fn)
		// Skip the implementation of unimplemented/stopKind/wrapper definitions themselves.
		if fn.Name.Name == "unimplemented" || fn.Name.Name == "stopKind" || wrapperDefs[fnName] {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			var msg string
			kind := wrapperStopCall(call, wrapperByName)
			switch {
			case isUnimplementedCall(call):
				kind, msg = "unimplemented", summarizeArg(call, 0)
			case isStopKindUnimplemented(call):
				kind, msg = "stopKind", summarizeArg(call, 1)
			case kind != "":
				var parts []string
				for _, arg := range call.Args {
					if s := summarizeExpr(arg); s != "" && !strings.HasPrefix(s, "<") {
						parts = append(parts, s)
					}
				}
				msg = strings.Join(parts, ": ")
			case (pkg == "rangefs" || pkg == "dyldcache") && isUnsupportedErrCall(call):
				kind, msg = "unsupported", summarizeArg(call, 0)
			default:
				return true
			}
			*out = append(*out, StopSite{
				File:    rel,
				Line:    fset.Position(call.Pos()).Line,
				Func:    fnName,
				Kind:    kind,
				Message: msg,
			})
			return true
		})
	}
}

// summarizeArg summarizes call.Args[i], or "" if the call has fewer arguments.
func summarizeArg(call *ast.CallExpr, i int) string {
	if i < len(call.Args) {
		return summarizeExpr(call.Args[i])
	}
	return ""
}

func isUnimplementedCall(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "unimplemented"
}

func isStopKindUnimplemented(call *ast.CallExpr) bool {
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Name != "stopKind" || len(call.Args) < 2 {
		return false
	}
	arg0, ok := call.Args[0].(*ast.Ident)
	return ok && arg0.Name == "StopUnimplemented"
}

// wrapperStopCall returns the stop kind if call is a method call to a known stop wrapper.
// If a file defines a string-taking `stop(...)` helper (e.g. a device model's stop), avoid
// matching unrelated non-unimplemented `stop` methods on `p`, `uc`, or `usage`.
func wrapperStopCall(call *ast.CallExpr, wrapperByName map[string]string) string {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	kind := wrapperByName[sel.Sel.Name]
	if kind == "" {
		return ""
	}
	if sel.Sel.Name == "stop" {
		// String-taking stop wrappers always take at least a format/message argument; skip
		// 0-arg stop() methods (uc.stop, vnodeTeller.stop) and Process/usage stop methods.
		if len(call.Args) == 0 {
			return ""
		}
		if id, ok := sel.X.(*ast.Ident); ok && (id.Name == "p" || id.Name == "uc") {
			return ""
		}
		if s2, ok := sel.X.(*ast.SelectorExpr); ok && (s2.Sel.Name == "uc" || s2.Sel.Name == "p" || s2.Sel.Name == "usage") {
			return ""
		}
	}
	return kind
}

func isUnsupportedErrCall(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || len(call.Args) == 0 {
		return false
	}
	pkgID, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	if (pkgID.Name == "fmt" && sel.Sel.Name == "Errorf") || (pkgID.Name == "errors" && sel.Sel.Name == "New") {
		s, ok := stringLitVal(call.Args[0])
		if ok && (strings.Contains(strings.ToLower(s), "unsupported") || strings.Contains(strings.ToLower(s), "not supported")) {
			return true
		}
	}
	return false
}

func extractCaveats(file *ast.File, fset *token.FileSet, rel string, structured *[]Caveat, caveats *[]Caveat) {
	for _, cg := range file.Comments {
		text := strings.TrimSpace(cg.Text())
		if text == "" {
			continue
		}
		line := fset.Position(cg.Pos()).Line

		// First check for explicit structured annotations: `limit(<kind>): <note>`
		foundStructured := false
		for _, rawLine := range strings.Split(text, "\n") {
			if m := structuredTagRe.FindStringSubmatch(rawLine); m != nil {
				*structured = append(*structured, Caveat{
					File:     rel,
					Line:     line,
					Category: strings.ToLower(m[1]),
					Text:     strings.TrimSpace(m[2]),
				})
				foundStructured = true
			}
		}
		if foundStructured {
			continue
		}

		// Natural-language epistemic caveats already written in source comments.
		joined := strings.Join(strings.Fields(text), " ")
		lower := strings.ToLower(joined)

		hasUnmeasured := containsAny(lower, unmeasuredCues)
		hasFromSource := containsAny(lower, fromSourceCues) ||
			(strings.Contains(lower, "from xnu") &&
				!strings.Contains(lower, "constants from xnu") &&
				!strings.Contains(lower, "sizeof(") &&
				(!strings.Contains(lower, "measured") || hasUnmeasured))
		hasSIPOff := containsAny(lower, sipOffCues)
		hasUntested := strings.Contains(lower, "untested")

		if !hasUnmeasured && !hasFromSource && !hasSIPOff && !hasUntested {
			continue
		}
		// Skip comments that purely document a hard-stop guard (already in StopSites),
		// unless they also carry a source-only / SIP-off / iOS / untested caveat.
		if stopOnlyRe.MatchString(joined) &&
			!hasFromSource && !hasSIPOff && !hasUntested &&
			!strings.Contains(lower, "on ios") && !strings.Contains(lower, "iphone") {
			continue
		}

		var cat string
		switch {
		case hasSIPOff:
			cat = "sip-off"
		case hasFromSource:
			cat = "source-only"
		// Every remaining comment is unmeasured or untested, so only the iOS cue decides this.
		case strings.Contains(lower, "ios") || strings.Contains(lower, "iphone"):
			cat = "ios-unmeasured"
		case hasUntested:
			cat = "untested"
		default:
			cat = "unmeasured"
		}
		excerpt := extractCaveatSentences(joined)
		if len(excerpt) < 20 {
			continue // skip terse inline fragments like "// what was not measured"
		}
		*caveats = append(*caveats, Caveat{
			File:     rel,
			Line:     line,
			Category: cat,
			Text:     truncateText(excerpt, 240),
		})
	}
}

// Phrases that mark a comment as an epistemic caveat. caveatCues is every cue, used to
// pick the sentences of a long comment that carry one.
var (
	unmeasuredCues = []string{"unmeasured", "not measured"}
	fromSourceCues = []string{"from source", "from the source", "from the kernel's source"}
	sipOffCues     = []string{"sip off", "sip-off"}
	caveatCues     = slices.Concat(unmeasuredCues, fromSourceCues, sipOffCues, []string{"from xnu", "untested"})
)

func containsAny(s string, subs []string) bool {
	return slices.ContainsFunc(subs, func(sub string) bool { return strings.Contains(s, sub) })
}

func truncateText(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	cut := s[:maxLen]
	if sp := strings.LastIndexByte(cut, ' '); sp > maxLen/2 {
		cut = cut[:sp]
	}
	return cut + "…"
}

// extractCaveatSentences picks the sentence(s) in a multi-sentence comment group that actually
// carry the epistemic cue, instead of starting from an unrelated introductory sentence.
func extractCaveatSentences(joined string) string {
	if len(joined) <= 240 {
		return joined
	}
	// Split roughly on sentence boundaries (". ").
	parts := strings.Split(joined, ". ")
	var kept []string
	for i, part := range parts {
		if containsAny(strings.ToLower(part), caveatCues) {
			p := strings.TrimSpace(part)
			if i < len(parts)-1 && !strings.HasSuffix(p, ".") {
				p += "."
			}
			kept = append(kept, p)
		}
	}
	if len(kept) == 0 {
		return joined
	}
	return strings.Join(kept, " ")
}

func extractCommandsSuite(root string, inv *Inventory) error {
	dir := filepath.Join(root, "tests", "commands")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".list") {
			continue
		}
		lines, err := readDataLines(filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}
		inv.CommandsTotal += len(lines)
	}

	lines, err := readDataLines(filepath.Join(dir, "known.tsv"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, line := range lines {
		parts := strings.SplitN(line, "\t", 4)
		if len(parts) < 4 {
			continue
		}
		inv.CommandsKnownDiff = append(inv.CommandsKnownDiff, KnownCommand{
			List:    parts[0],
			Outcome: parts[1],
			Why:     parts[2],
			Command: parts[3],
		})
	}
	return nil
}

// readDataLines returns the trimmed lines of path that are neither blank nor # comments.
func readDataLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out, nil
}

func recvTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return recvTypeName(t.X)
	case *ast.Ident:
		return t.Name
	}
	return ""
}

func stringLitVal(expr ast.Expr) (string, bool) {
	bl, ok := expr.(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(bl.Value)
	if err != nil {
		return "", false
	}
	return s, true
}

func summarizeExpr(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if s, ok := stringLitVal(e); ok {
			return s
		}
		return e.Value
	case *ast.CallExpr:
		// fmt.Sprintf("...", ...) -> keep the format string
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "fmt" && sel.Sel.Name == "Sprintf" && len(e.Args) > 0 {
				return summarizeExpr(e.Args[0])
			}
		}
		return "<call>"
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			return summarizeExpr(e.X) + summarizeExpr(e.Y)
		}
		return "<expr>"
	case *ast.Ident:
		return "<" + e.Name + ">"
	case *ast.SelectorExpr:
		return "<" + e.Sel.Name + ">"
	default:
		return "<expr>"
	}
}
