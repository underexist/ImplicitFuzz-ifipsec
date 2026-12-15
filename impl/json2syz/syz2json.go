package json2syz

import (
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"unicode"

	"github.com/google/syzkaller/prog"
)

// Export turns a deserialized syzkaller program into json2syz JSON.
// Pad, reserved, checksum, and length fields are omitted so Compile fills them.
// Pointer addresses are not emitted. Resource results become ret/rN and $rN.
func Export(p *prog.Prog) ([]byte, error) {
	ids := resultIDs(p)
	ex := &exporter{target: p.Target, ids: ids}
	out := make([]outCall, 0, len(p.Calls))
	for _, call := range p.Calls {
		item := outCall{Call: call.Meta.Name}
		if id, ok := ids[call.Ret]; ok {
			item.Ret = id
		}
		args := map[string]json.RawMessage{}
		for i, field := range call.Meta.Args {
			if i >= len(call.Args) {
				break
			}
			raw, keep := ex.fieldValue(field, call.Args[i], prog.DirIn)
			if keep {
				args[field.Name] = raw
			}
		}
		if len(args) > 0 {
			item.Args = args
		}
		out = append(out, item)
	}
	return json.MarshalIndent(out, "", "  ")
}

type outCall struct {
	Call string                     `json:"call"`
	Ret  string                     `json:"ret,omitempty"`
	Args map[string]json.RawMessage `json:"args,omitempty"`
}

type exporter struct {
	target *prog.Target
	ids    map[*prog.ResultArg]string
}

func resultIDs(p *prog.Prog) map[*prog.ResultArg]string {
	used := map[*prog.ResultArg]bool{}
	for _, call := range p.Calls {
		walkArg(call.Args, func(arg prog.Arg) {
			if res, ok := arg.(*prog.ResultArg); ok && res.Res != nil {
				used[res.Res] = true
			}
		})
	}
	ids := map[*prog.ResultArg]string{}
	n := 0
	assign := func(arg *prog.ResultArg) {
		if arg == nil || !used[arg] || ids[arg] != "" {
			return
		}
		ids[arg] = "r" + strconv.Itoa(n)
		n++
	}
	for _, call := range p.Calls {
		assign(call.Ret)
		walkArg(call.Args, func(arg prog.Arg) {
			if res, ok := arg.(*prog.ResultArg); ok && res.Res == nil {
				assign(res)
			}
		})
	}
	return ids
}

func walkArg(args []prog.Arg, fn func(prog.Arg)) {
	var rec func(prog.Arg)
	rec = func(arg prog.Arg) {
		if arg == nil {
			return
		}
		fn(arg)
		switch a := arg.(type) {
		case *prog.PointerArg:
			if a.Res != nil {
				rec(a.Res)
			}
		case *prog.GroupArg:
			for _, inner := range a.Inner {
				rec(inner)
			}
		case *prog.UnionArg:
			rec(a.Option)
		}
	}
	for _, arg := range args {
		rec(arg)
	}
}

func skipField(name string, typ prog.Type) bool {
	if prog.IsPad(typ) {
		return true
	}
	switch typ.(type) {
	case *prog.LenType, *prog.CsumType:
		return true
	}
	low := strings.ToLower(name)
	return strings.Contains(low, "pad") || strings.Contains(low, "resv") || strings.Contains(low, "reserved")
}

func (ex *exporter) fieldValue(field prog.Field, arg prog.Arg, dir prog.Dir) (json.RawMessage, bool) {
	if skipField(field.Name, field.Type) {
		return nil, false
	}
	if producer, ok := arg.(*prog.ResultArg); ok && ex.ids[producer] != "" {
		return ex.raw(arg)
	}
	if arg != nil && arg.Dir() == prog.DirOut {
		return nil, false
	}
	if field.Dir(dir) == prog.DirOut {
		return nil, false
	}
	if arg != nil && !shapeOK(field.Type, arg) {
		return nil, false
	}
	if c, ok := arg.(*prog.ConstArg); ok && !scalarOK(field.Type, c.Val) {
		return nil, false
	}
	return ex.raw(arg)
}

func shapeOK(typ prog.Type, arg prog.Arg) bool {
	switch typ.(type) {
	case *prog.PtrType:
		ptr, ok := arg.(*prog.PointerArg)
		if !ok {
			return false
		}
		if ptr.Res == nil {
			return true
		}
		return shapeOK(typ.(*prog.PtrType).Elem, ptr.Res)
	case *prog.StructType:
		_, ok := arg.Type().(*prog.StructType)
		return ok
	case *prog.ArrayType:
		_, ok := arg.Type().(*prog.ArrayType)
		return ok
	case *prog.UnionType:
		_, ok := arg.Type().(*prog.UnionType)
		return ok
	default:
		return true
	}
}

func scalarOK(typ prog.Type, val uint64) bool {
	it, ok := typ.(*prog.IntType)
	if !ok {
		return true
	}
	if it.Kind != prog.IntRange && it.RangeBegin == 0 && it.RangeEnd == 0 {
		return true
	}
	return val >= it.RangeBegin && val <= it.RangeEnd
}

func (ex *exporter) raw(arg prog.Arg) (json.RawMessage, bool) {
	if arg == nil {
		return []byte("null"), true
	}
	if arg.Dir() == prog.DirOut {
		switch a := arg.(type) {
		case *prog.ResultArg:
			if ex.ids[a] == "" {
				return nil, false
			}
		case *prog.GroupArg, *prog.PointerArg:
		default:
			return nil, false
		}
	}
	switch a := arg.(type) {
	case *prog.ConstArg:
		return json.RawMessage(strconv.FormatUint(a.Val, 10)), true
	case *prog.ResultArg:
		if a.Res != nil {
			id := ex.ids[a.Res]
			if id == "" {
				return nil, false
			}
			text, _ := json.Marshal("$" + id)
			return text, true
		}
		if id := ex.ids[a]; id != "" {
			text, _ := json.Marshal(map[string]string{"ret": id})
			return text, true
		}
		return json.RawMessage(strconv.FormatUint(a.Val, 10)), true
	case *prog.PointerArg:
		if _, vma := a.Type().(*prog.VmaType); vma {
			if a.IsSpecial() {
				return []byte("null"), true
			}
			pages := uint64(1)
			if ex.target.PageSize > 0 && a.VmaSize >= ex.target.PageSize {
				pages = a.VmaSize / ex.target.PageSize
			}
			return json.RawMessage(strconv.FormatUint(pages, 10)), true
		}
		if a.Res == nil {
			return []byte("null"), true
		}
		return ex.raw(a.Res)
	case *prog.DataArg:
		return bufferJSON(a), true
	case *prog.GroupArg:
		return ex.groupJSON(a)
	case *prog.UnionArg:
		return ex.unionJSON(a)
	default:
		return nil, false
	}
}

func bufferJSON(arg *prog.DataArg) json.RawMessage {
	data := arg.Data()
	kind := prog.BufferBlobRand
	if bt, ok := arg.Type().(*prog.BufferType); ok {
		kind = bt.Kind
	}
	if kind == prog.BufferString || kind == prog.BufferFilename || kind == prog.BufferGlob || kind == prog.BufferText || printable(data) {
		payload := data
		if kind != prog.BufferString && kind != prog.BufferFilename && kind != prog.BufferGlob && kind != prog.BufferText {
			payload = trimTrailingZeros(data)
		}
		text, err := json.Marshal(string(payload))
		if err == nil {
			return text
		}
	}
	text, _ := json.Marshal(map[string]string{"hex": hex.EncodeToString(data)})
	return text
}

func printable(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	for _, b := range data {
		if b == 0 {
			continue
		}
		if b < 0x20 || b >= 0x7f {
			r := rune(b)
			if !unicode.IsPrint(r) {
				return false
			}
		}
	}
	return true
}

func trimTrailingZeros(data []byte) []byte {
	i := len(data)
	for i > 0 && data[i-1] == 0 {
		i--
	}
	return data[:i]
}

func (ex *exporter) groupJSON(arg *prog.GroupArg) (json.RawMessage, bool) {
	switch typ := arg.Type().(type) {
	case *prog.StructType:
		obj := map[string]json.RawMessage{}
		for i, field := range typ.Fields {
			if i >= len(arg.Inner) {
				break
			}
			raw, keep := ex.fieldValue(field, arg.Inner[i], arg.Dir())
			if keep {
				obj[field.Name] = raw
			}
		}
		text, err := json.Marshal(obj)
		if err != nil {
			return nil, false
		}
		return text, true
	case *prog.ArrayType:
		items := make([]json.RawMessage, 0, len(arg.Inner))
		for _, inner := range arg.Inner {
			raw, keep := ex.raw(inner)
			if !keep {
				raw = []byte("null")
			}
			items = append(items, raw)
		}
		text, err := json.Marshal(items)
		if err != nil {
			return nil, false
		}
		return text, true
	default:
		return nil, false
	}
}

func (ex *exporter) unionJSON(arg *prog.UnionArg) (json.RawMessage, bool) {
	typ, ok := arg.Type().(*prog.UnionType)
	if !ok || arg.Index < 0 || arg.Index >= len(typ.Fields) {
		return nil, false
	}
	field := typ.Fields[arg.Index]
	raw, keep := ex.fieldValue(field, arg.Option, arg.Dir())
	if !keep {
		raw = []byte("null")
	}
	text, err := json.Marshal(map[string]json.RawMessage{field.Name: raw})
	if err != nil {
		return nil, false
	}
	return text, true
}

// DiffKinds compares two programs and returns value mismatches by syzkaller type.
// Length, checksum, pad, and pointer addresses are ignored.
func DiffKinds(orig, next *prog.Prog) map[string]int {
	diff := map[string]int{}
	n := len(orig.Calls)
	if len(next.Calls) < n {
		n = len(next.Calls)
	}
	if len(orig.Calls) != len(next.Calls) {
		diff["call_count"] = abs(len(orig.Calls) - len(next.Calls))
	}
	for i := 0; i < n; i++ {
		if orig.Calls[i].Meta.Name != next.Calls[i].Meta.Name {
			diff["call_name"]++
			continue
		}
		diffArgs(orig.Calls[i].Args, next.Calls[i].Args, diff)
	}
	return diff
}

func diffArgs(a, b []prog.Arg, diff map[string]int) {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	if len(a) != len(b) {
		diff["arg_count"] += abs(len(a) - len(b))
	}
	for i := 0; i < n; i++ {
		diffArg(a[i], b[i], diff)
	}
}

func diffArg(a, b prog.Arg, diff map[string]int) {
	if a == nil || b == nil {
		if a != b {
			diff["missing"]++
		}
		return
	}
	if a.Type().Name() != b.Type().Name() {
		diff[typeKind(a.Type())]++
		return
	}
	switch aa := a.(type) {
	case *prog.ConstArg:
		if skipValue(a.Type()) {
			return
		}
		bb := b.(*prog.ConstArg)
		if aa.Val != bb.Val {
			diff[typeKind(a.Type())]++
		}
	case *prog.ResultArg:
		bb := b.(*prog.ResultArg)
		if (aa.Res == nil) != (bb.Res == nil) || (aa.Res == nil && aa.Val != bb.Val) {
			diff["resource"]++
		}
	case *prog.DataArg:
		if a.Dir() == prog.DirOut || b.Dir() == prog.DirOut {
			return
		}
		if string(trimTrailingZeros(aa.Data())) != string(trimTrailingZeros(b.(*prog.DataArg).Data())) {
			diff["buffer"]++
		}
	case *prog.PointerArg:
		bb := b.(*prog.PointerArg)
		if _, vma := aa.Type().(*prog.VmaType); vma {
			if aa.IsSpecial() != bb.IsSpecial() {
				diff["vma"]++
			}
			return
		}
		if (aa.Res == nil) != (bb.Res == nil) {
			diff["ptr"]++
			return
		}
		if aa.Res != nil && bb.Res != nil {
			diffArg(aa.Res, bb.Res, diff)
		}
	case *prog.GroupArg:
		diffArgs(aa.Inner, b.(*prog.GroupArg).Inner, diff)
	case *prog.UnionArg:
		bb := b.(*prog.UnionArg)
		if aa.Index != bb.Index {
			diff["union"]++
			return
		}
		diffArg(aa.Option, bb.Option, diff)
	}
}

func skipValue(typ prog.Type) bool {
	if prog.IsPad(typ) {
		return true
	}
	switch typ.(type) {
	case *prog.LenType, *prog.CsumType:
		return true
	default:
		return false
	}
}

func typeKind(typ prog.Type) string {
	switch typ.(type) {
	case *prog.ResourceType:
		return "resource"
	case *prog.ConstType:
		return "const"
	case *prog.FlagsType:
		return "flags"
	case *prog.IntType:
		return "int"
	case *prog.LenType:
		return "len"
	case *prog.ProcType:
		return "proc"
	case *prog.CsumType:
		return "csum"
	case *prog.PtrType:
		return "ptr"
	case *prog.VmaType:
		return "vma"
	case *prog.StructType:
		return "struct"
	case *prog.UnionType:
		return "union"
	case *prog.ArrayType:
		return "array"
	case *prog.BufferType:
		return "buffer"
	default:
		return "other"
	}
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
