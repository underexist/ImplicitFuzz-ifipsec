package json2syz

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

// Error is a field-level encoding or Strict-parse failure.
type Error struct {
	Call    string `json:"call,omitempty"`
	Field   string `json:"field,omitempty"`
	Message string `json:"error"`
}

func (e *Error) Error() string {
	if e.Field != "" {
		return e.Call + "." + e.Field + ": " + e.Message
	}
	if e.Call != "" {
		return e.Call + ": " + e.Message
	}
	return e.Message
}

// Call is one simplified JSON syscall.
type Call struct {
	Call string                     `json:"call"`
	Ret  string                     `json:"ret,omitempty"`
	Args map[string]json.RawMessage `json:"args"`
}

// Compile turns a JSON array into a Strict-valid syzkaller program.
var compileCoercions = map[string]struct{}{}

func resetCoercions() {
	compileCoercions = map[string]struct{}{}
}

func noteCoercion(name string) {
	compileCoercions[name] = struct{}{}
}

func Coercions() []string {
	names := make([]string, 0, len(compileCoercions))
	for name := range compileCoercions {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// retOrder lists result names in definition order, for res_rebind.
var retOrder []string

func Compile(data []byte) (text []byte, err error) {
	resetCoercions()
	retOrder = nil
	defer func() {
		if r := recover(); r != nil {
			text, err = nil, &Error{Message: fmt.Sprintf("internal: %v", r)}
		}
	}()
	// Models often copy a C \x00 escape. JSON only accepts \u0000.
	data = bytes.ReplaceAll(data, []byte(`\x00`), []byte(`\u0000`))
	target, err := prog.GetTarget("linux", "amd64")
	if err != nil {
		return nil, &Error{Message: err.Error()}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var calls []Call
	if err := dec.Decode(&calls); err != nil {
		return nil, &Error{Message: "json: " + err.Error()}
	}
	builder := prog.MakeProgGen(target)
	rets := map[string]*prog.ResultArg{}
	enabled := loadEnabled()
	for _, spec := range calls {
		if spec.Args == nil {
			spec.Args = map[string]json.RawMessage{}
		}
		meta := target.SyscallMap[spec.Call]
		if meta == nil {
			meta = resolveVariant(target, spec, enabled)
			if meta == nil {
				return nil, &Error{Call: spec.Call, Message: "unknown syscall variant"}
			}
			noteCoercion("variant_fix")
			spec.Call = meta.Name
		}
		spec.Args = aliasArgs(meta, spec.Args)
		args := make([]prog.Arg, len(meta.Args))
		for i, field := range meta.Args {
			raw, ok := spec.Args[field.Name]
			var arg prog.Arg
			var encErr error
			if !ok || isNull(raw) && field.Type.Optional() {
				arg = field.Type.DefaultArg(field.Dir(prog.DirIn))
			} else {
				arg, encErr = encode(target, field.Type, field.Dir(prog.DirIn), raw, field.Name, rets)
			}
			if encErr != nil {
				if fe, ok := encErr.(*Error); ok {
					fe.Call = spec.Call
					return nil, fe
				}
				return nil, &Error{Call: spec.Call, Field: field.Name, Message: encErr.Error()}
			}
			args[i] = arg
		}
		for name := range spec.Args {
			known := false
			for _, field := range meta.Args {
				if field.Name == name {
					known = true
					break
				}
			}
			if !known {
				return nil, &Error{Call: spec.Call, Field: name, Message: "unknown argument"}
			}
		}
		for _, arg := range args {
			assignAddrs(builder, arg)
		}
		call := prog.MakeCall(meta, args)
		if err := builder.Append(call); err != nil {
			return nil, &Error{Call: spec.Call, Message: err.Error()}
		}
		if spec.Ret != "" {
			if _, ok := rets[spec.Ret]; ok {
				noteCoercion("ret_shadow") // later references bind to the newest definition
			}
			if call.Ret != nil {
				rets[spec.Ret] = call.Ret
				retOrder = append(retOrder, spec.Ret)
			}
		}
	}
	p, err := builder.Finalize()
	if err != nil {
		return nil, &Error{Message: err.Error()}
	}
	text = p.Serialize(prog.Verbose)
	if _, err := target.Deserialize(text, prog.Strict); err != nil {
		return nil, &Error{Message: "strict: " + err.Error() + "\n" + resourceHint(rets)}
	}
	return text, nil
}

func isNull(raw json.RawMessage) bool {
	return len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null"
}

func encode(target *prog.Target, typ prog.Type, dir prog.Dir, raw json.RawMessage, path string, rets map[string]*prog.ResultArg) (prog.Arg, error) {
	if isNull(raw) {
		if typ.Optional() {
			if ptr, ok := typ.(*prog.PtrType); ok {
				return prog.MakeSpecialPointerArg(ptr, dir, 0), nil
			}
		}
		return typ.DefaultArg(dir), nil
	}
	if lit, ok := syzLiteral(raw); ok {
		switch t := typ.(type) {
		case *prog.VmaType:
			noteCoercion("syz_literal")
			return prog.MakeVmaPointerArg(t, dir, 0, 1), nil
		case *prog.PtrType:
			noteCoercion("syz_literal")
			if m := createdRe.FindStringSubmatch(lit); m != nil {
				raw, _ = json.Marshal(map[string]string{"ret": m[1]})
				inner, err := encode(target, t.Elem, t.ElemDir, raw, path, rets)
				if err != nil {
					return nil, err
				}
				return prog.MakePointerArg(t, dir, 0, inner), nil
			}
			return typ.DefaultArg(dir), nil
		}
	}
	switch t := typ.(type) {
	case *prog.ResourceType:
		return encodeResource(t, dir, raw, path, rets)
	case *prog.ConstType:
		return encodeConst(t, dir, raw, path, target)
	case *prog.FlagsType:
		raw = flattenFlagList(raw)
		val, err := scalar(target, raw, path)
		if err != nil {
			if isZeroLiteral(raw) && len(t.Vals) > 0 {
				val = 0
			} else {
				return nil, err
			}
		}
		chosen := val
		if !flagAllowed(t, val) && val == 0 && len(t.Vals) > 0 {
			chosen = t.Vals[0]
		}
		if chosen != val || (err != nil && isZeroLiteral(raw)) {
			noteCoercion("flags_fallback")
		}
		return prog.MakeConstArg(t, dir, chosen), nil
	case *prog.IntType:
		val, err := scalar(target, raw, path)
		if err != nil {
			return nil, err
		}
		// A range like int32[-1:3] is stored as [2^64-1, 3]; compare it as signed.
		signed := t.RangeBegin > t.RangeEnd
		below := val < t.RangeBegin
		above := val > t.RangeEnd
		if signed {
			below, above = int64(val) < int64(t.RangeBegin), int64(val) > int64(t.RangeEnd)
		}
		if t.Kind == prog.IntRange {
			orig := val
			if below {
				val = t.RangeBegin
			} else if above {
				val = t.RangeEnd
			}
			if val != orig {
				noteCoercion("int_clamp")
			}
		} else if t.RangeBegin != 0 || t.RangeEnd != 0 {
			if below || above {
				return nil, &Error{Field: path, Message: fmt.Sprintf("value %d outside [%d,%d]", val, t.RangeBegin, t.RangeEnd)}
			}
		}
		return prog.MakeConstArg(t, dir, val), nil
	case *prog.ProcType:
		val, err := scalar(target, raw, path)
		if err != nil {
			return nil, err
		}
		next := normalizeProc(t, val)
		if next != val {
			noteCoercion("proc_mod")
		}
		return prog.MakeConstArg(t, dir, next), nil
	case *prog.LenType, *prog.CsumType:
		val, err := scalar(target, raw, path)
		if err != nil {
			return nil, err
		}
		return prog.MakeConstArg(t, dir, val), nil
	case *prog.PtrType:
		inner, err := encode(target, t.Elem, t.ElemDir, raw, path, rets)
		if err != nil {
			return nil, err
		}
		return prog.MakePointerArg(t, dir, 0, inner), nil
	case *prog.VmaType:
		pages, err := scalar(target, raw, path)
		if err != nil {
			return nil, err
		}
		if pages == 0 {
			pages = 1
		}
		if pages >= 1<<24 { // an address such as 0x7f0000004000, not a size
			noteCoercion("vma_addr")
			pages = 4096
		} else if pages > 64*4096 {
			noteCoercion("vma_clamp")
			pages = 64 * 4096
		}
		return prog.MakeVmaPointerArg(t, dir, 0, pages), nil
	case *prog.StructType:
		return encodeStruct(target, t, dir, raw, path, rets)
	case *prog.UnionType:
		return encodeUnion(target, t, dir, raw, path, rets)
	case *prog.ArrayType:
		return encodeArray(target, t, dir, raw, path, rets)
	case *prog.BufferType:
		return encodeBuffer(t, dir, raw, path)
	default:
		return nil, &Error{Field: path, Message: "unsupported type " + typ.Name()}
	}
}

func encodeResource(t *prog.ResourceType, dir prog.Dir, raw json.RawMessage, path string, rets map[string]*prog.ResultArg) (prog.Arg, error) {
	var created map[string]string
	if err := json.Unmarshal(raw, &created); err == nil && created["ret"] != "" && len(created) == 1 {
		name := created["ret"]
		if _, ok := rets[name]; ok {
			return nil, &Error{Field: path, Message: "duplicate result name " + name}
		}
		arg := prog.MakeResultArg(t, dir, nil, 0)
		rets[name] = arg
		retOrder = append(retOrder, name)
		return arg, nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		key := strings.TrimPrefix(text, "$")
		if key != "" {
			if ref := rets[key]; ref != nil {
				return prog.MakeResultArg(t, dir, ref, 0), nil
			}
			if ref := rebind(t, rets); ref != nil && (strings.HasPrefix(text, "$") || isResultName(text)) {
				noteCoercion("res_rebind")
				return prog.MakeResultArg(t, dir, ref, 0), nil
			}
			if v, err := strconv.ParseUint(strings.TrimSpace(text), 0, 64); err == nil {
				noteCoercion("res_numeric_text")
				return prog.MakeResultArg(t, dir, nil, v), nil
			}
			if strings.HasPrefix(text, "$") || isResultName(text) {
				return nil, &Error{Field: path, Message: "unknown result " + text + "; " + resourceHint(rets)}
			}
		}
		return nil, &Error{Field: path, Message: "resource must be $name or integer; " + resourceHint(rets)}
	}
	val, err := scalar(nil, raw, path)
	if err != nil {
		return nil, err
	}
	return prog.MakeResultArg(t, dir, nil, val), nil
}

func encodeConst(t *prog.ConstType, dir prog.Dir, raw json.RawMessage, path string, target *prog.Target) (prog.Arg, error) {
	val, err := scalar(target, raw, path)
	if err != nil {
		return nil, err
	}
	if val != t.Val {
		noteCoercion("const_fix")
	}
	return prog.MakeConstArg(t, dir, t.Val), nil
}

func encodeStruct(target *prog.Target, t *prog.StructType, dir prog.Dir, raw json.RawMessage, path string, rets map[string]*prog.ResultArg) (prog.Arg, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, &Error{Field: path, Message: "struct wants an object"}
	}
	known := map[string]prog.Field{}
	for _, field := range t.Fields {
		known[field.Name] = field
	}
	obj = aliasStructFields(obj, known)
	for name := range obj {
		if _, ok := known[name]; !ok {
			names := make([]string, 0, len(t.Fields))
			for _, field := range t.Fields {
				names = append(names, field.Name)
			}
			shown := names
			if len(shown) > 40 {
				shown = append(append([]string{}, shown[:40]...), "...")
			}
			return nil, &Error{Field: join(path, name), Message: "unknown field; 合法字段: " + strings.Join(shown, ", ")}
		}
	}
	inner := make([]prog.Arg, len(t.Fields))
	for i, field := range t.Fields {
		child := join(path, field.Name)
		rawField, ok := obj[field.Name]
		if !ok || isNull(rawField) {
			inner[i] = field.Type.DefaultArg(field.Dir(dir))
			continue
		}
		arg, err := encode(target, field.Type, field.Dir(dir), rawField, child, rets)
		if err != nil {
			return nil, err
		}
		inner[i] = arg
	}
	return prog.MakeGroupArg(t, dir, inner), nil
}

func encodeUnion(target *prog.Target, t *prog.UnionType, dir prog.Dir, raw json.RawMessage, path string, rets map[string]*prog.ResultArg) (prog.Arg, error) {
	name, value, err := unionChoice(raw)
	if err == nil && unionIndex(t, name) < 0 {
		// {"opt": v, "other": ...} with exactly one key naming an option.
		var obj map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) == nil && len(obj) == 1 {
			if alt := optionByCase(t, name); alt != "" {
				noteCoercion("union_case")
				name = alt
			}
		}
	}
	if err != nil {
		if arg, ok := inferUnion(target, t, dir, raw, path, rets); ok {
			return arg, nil
		}
		return nil, &Error{Field: path, Message: err.Error()}
	}
	for i, field := range t.Fields {
		if field.Name != name {
			continue
		}
		child := join(path, name)
		var opt prog.Arg
		if value == nil {
			opt = field.Type.DefaultArg(field.Dir(dir))
		} else {
			opt, err = encode(target, field.Type, field.Dir(dir), value, child, rets)
			if err != nil {
				return nil, err
			}
		}
		return prog.MakeUnionArg(t, dir, opt, i), nil
	}
	options := make([]string, 0, len(t.Fields))
	for _, field := range t.Fields {
		options = append(options, field.Name)
	}
	shown := options
	if len(shown) > 40 {
		shown = append(append([]string{}, shown[:40]...), "...")
	}
	return nil, &Error{Field: path, Message: "unknown union option " + name + "; option_names: " + strings.Join(shown, ", ")}
}

func unionChoice(raw json.RawMessage) (string, json.RawMessage, error) {
	var name string
	if err := json.Unmarshal(raw, &name); err == nil && name != "" && !strings.HasPrefix(name, "$") {
		return name, nil, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || len(obj) != 1 {
		return "", nil, fmt.Errorf("union wants one option name")
	}
	for key, val := range obj {
		return key, val, nil
	}
	return "", nil, fmt.Errorf("union wants one option name")
}

func encodeArray(target *prog.Target, t *prog.ArrayType, dir prog.Dir, raw json.RawMessage, path string, rets map[string]*prog.ResultArg) (prog.Arg, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil || !jsonList(raw) {
		wrapped, ok := wrapArray(t, raw)
		if !ok {
			return nil, &Error{Field: path, Message: "array wants a list"}
		}
		noteCoercion("array_wrap")
		items = wrapped
	}
	if t.Kind == prog.ArrayRangeLen && t.RangeBegin == t.RangeEnd && uint64(len(items)) != t.RangeBegin {
		return nil, &Error{Field: path, Message: fmt.Sprintf("array length %d, want %d", len(items), t.RangeBegin)}
	}
	if t.Kind == prog.ArrayRangeLen && t.RangeBegin != t.RangeEnd {
		n := uint64(len(items))
		if n < t.RangeBegin || n > t.RangeEnd {
			return nil, &Error{Field: path, Message: fmt.Sprintf("array length %d outside [%d,%d]", len(items), t.RangeBegin, t.RangeEnd)}
		}
	}
	if len(items) > 64 && !(t.Kind == prog.ArrayRangeLen && t.RangeBegin == t.RangeEnd) {
		return nil, &Error{Field: path, Message: fmt.Sprintf("array length %d exceeds 64", len(items))}
	}
	inner := make([]prog.Arg, len(items))
	for i, item := range items {
		arg, err := encode(target, t.Elem, dir, item, fmt.Sprintf("%s[%d]", path, i), rets)
		if err != nil {
			return nil, err
		}
		inner[i] = arg
	}
	return prog.MakeGroupArg(t, dir, inner), nil
}

func encodeBuffer(t *prog.BufferType, dir prog.Dir, raw json.RawMessage, path string) (prog.Arg, error) {
	if dir == prog.DirOut {
		// Varlen buffers, including array[int8] lowered to a buffer, have no static size.
		size := t.TypeSize
		if t.Varlen() || size == 0 {
			size = 64
		}
		return prog.MakeOutDataArg(t, dir, size), nil
	}
	data, err := bufferBytes(raw)
	if err != nil {
		return nil, &Error{Field: path, Message: err.Error()}
	}
	if t.Kind == prog.BufferString && len(t.Values) > 0 {
		data = pickString(t, data)
	}
	if t.Kind == prog.BufferCompressed && !zlibOK(data) {
		noteCoercion("zlib_wrap")
		data = zlibWrap(data)
	}
	if !t.Varlen() {
		if uint64(len(data)) > t.Size() {
			noteCoercion("buf_trunc")
			data = data[:t.Size()]
		}
		padded := make([]byte, t.Size())
		copy(padded, data)
		data = padded
	}
	return prog.MakeDataArg(t, dir, data), nil
}

func bufferBytes(raw json.RawMessage) ([]byte, error) {
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return []byte(text), nil
	}
	var obj map[string]string
	if err := json.Unmarshal(raw, &obj); err == nil {
		if h, ok := obj["hex"]; ok {
			if len(h)%2 == 1 {
				h = "0" + h
			}
			b, err := hex.DecodeString(h)
			if err != nil {
				return nil, err
			}
			return b, nil
		}
	}
	if isZeroLiteral(raw) || strings.TrimSpace(string(raw)) == "{}" {
		noteCoercion("buf_zero")
		return nil, nil
	}
	var nums []uint64
	if err := json.Unmarshal(raw, &nums); err == nil {
		out := make([]byte, len(nums))
		for i, n := range nums {
			if n > 255 {
				return nil, fmt.Errorf("byte %d out of range", n)
			}
			out[i] = byte(n)
		}
		return out, nil
	}
	return nil, fmt.Errorf("buffer wants a string, hex object, or byte list")
}

func scalar(target *prog.Target, raw json.RawMessage, path string) (uint64, error) {
	var num json.Number
	if err := json.Unmarshal(raw, &num); err == nil && num != "" {
		if v, err := strconv.ParseUint(num.String(), 0, 64); err == nil {
			return v, nil
		}
		v, err := strconv.ParseInt(num.String(), 0, 64)
		if err != nil {
			return 0, &Error{Field: path, Message: "bad integer " + num.String()}
		}
		// Syzkaller stores negative constants as the 64-bit two's complement.
		return uint64(v), nil
	}
	var flag bool
	if err := json.Unmarshal(raw, &flag); err == nil {
		noteCoercion("bool_int")
		if flag {
			return 1, nil
		}
		return 0, nil
	}
	if strings.TrimSpace(string(raw)) == "[]" {
		noteCoercion("empty_list_int")
		return 0, nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return 0, &Error{Field: path, Message: "want integer or constant name"}
	}
	if v, err := strconv.ParseUint(strings.TrimSpace(text), 0, 64); err == nil {
		return v, nil
	}
	if target == nil {
		return 0, &Error{Field: path, Message: "want integer"}
	}
	var acc uint64
	for _, part := range strings.Split(text, "|") {
		name := strings.TrimSpace(part)
		val, ok := target.ConstMap[name]
		if !ok {
			return 0, &Error{Field: path, Message: "unknown constant " + name}
		}
		acc |= val
	}
	return acc, nil
}

func assignAddrs(b *prog.Builder, arg prog.Arg) {
	switch a := arg.(type) {
	case *prog.PointerArg:
		if a.Res != nil {
			assignAddrs(b, a.Res)
			if !a.IsSpecial() && a.Address == 0 {
				size := a.Res.Size()
				if size == 0 {
					size = 1
				}
				align := a.Res.Type().Alignment()
				if align == 0 {
					align = 1
				}
				a.Address = b.Allocate(size, align)
			}
		} else if a.VmaSize > 0 && a.Address == 0 {
			pages := a.VmaSize / 4096
			if pages == 0 {
				pages = 1
			}
			a.Address = b.AllocateVMA(pages)
			a.VmaSize = pages * 4096
		}
	case *prog.GroupArg:
		for _, inner := range a.Inner {
			assignAddrs(b, inner)
		}
	case *prog.UnionArg:
		if a.Option != nil {
			assignAddrs(b, a.Option)
		}
	}
}

func jsonList(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '['
}

func isResultName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if i == 0 && !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_') {
			return false
		}
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
			return false
		}
	}
	return true
}

func join(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "." + name
}

func normalizeProc(t *prog.ProcType, val uint64) uint64 {
	if t.ValuesPerProc == 0 {
		return 0
	}
	if val >= t.ValuesPerProc && val >= t.ValuesStart {
		idx := (val - t.ValuesStart) / t.ValuesPerProc
		if t.ValuesStart+idx*t.ValuesPerProc == val && idx < t.ValuesPerProc {
			return idx
		}
		return val % t.ValuesPerProc
	}
	if val >= t.ValuesPerProc {
		return val % t.ValuesPerProc
	}
	return val
}

func flagAllowed(t *prog.FlagsType, val uint64) bool {
	for _, item := range t.Vals {
		if item == val {
			return true
		}
	}
	return false
}

func flattenFlagList(raw json.RawMessage) json.RawMessage {
	var items []string
	if err := json.Unmarshal(raw, &items); err != nil || len(items) == 0 {
		return raw
	}
	joined, err := json.Marshal(strings.Join(items, "|"))
	if err != nil {
		return raw
	}
	return joined
}

var structAliases = map[string][]string{
	"msg_iov":        {"vec", "iov"},
	"msg_control":    {"ctrl"},
	"msg_flags":      {"flags", "f"},
	"msg_name":       {"addr"},
	"msg_iovlen":     {"vlen"},
	"msg_controllen": {"ctrllen"},
	"msg_namelen":    {"addrlen"},
	"shmflg":         {"flags", "flag"},
	"msgflg":         {"flags", "flag"},
	"semflg":         {"flags", "flag"},
	"sin_port":       {"port"},
	"sin_addr":       {"addr"},
}

func aliasStructFields(obj map[string]json.RawMessage, known map[string]prog.Field) map[string]json.RawMessage {
	cleaned := map[string]json.RawMessage{}
	for name, raw := range obj {
		if _, ok := known[name]; ok {
			cleaned[name] = raw
			continue
		}
		mapped := ""
		if alts, ok := structAliases[name]; ok {
			for _, alt := range alts {
				if _, exists := known[alt]; exists {
					mapped = alt
					break
				}
			}
		}
		if mapped == "" {
			for _, prefix := range []string{"msg_", "sin_", "nlmsg_"} {
				if strings.HasPrefix(name, prefix) {
					rest := strings.TrimPrefix(name, prefix)
					if _, exists := known[rest]; exists {
						mapped = rest
						break
					}
				}
			}
		}
		if mapped != "" {
			noteCoercion("posix_alias")
			if _, exists := cleaned[mapped]; !exists {
				cleaned[mapped] = raw
			}
			continue
		}
		if ignorableField(raw) {
			noteCoercion("zero_field_drop")
			continue
		}
		cleaned[name] = raw
	}
	return cleaned
}

func ignorableField(raw json.RawMessage) bool {
	text := strings.TrimSpace(string(raw))
	return text == "0" || text == "null" || text == `""` || text == "[]" || text == "{}"
}

func isZeroLiteral(raw json.RawMessage) bool {
	text := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	return text == "0" || text == "0x0" || text == "0X0"
}

func resourceHint(rets map[string]*prog.ResultArg) string {
	if len(rets) == 0 {
		return "必须先插入创建该资源的前置 syscall"
	}
	parts := make([]string, 0, len(rets))
	for name, arg := range rets {
		parts = append(parts, fmt.Sprintf("$%s:%s", name, arg.Type().Name()))
	}
	sort.Strings(parts)
	return "可用资源: " + strings.Join(parts, ", ")
}

func zlibOK(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	reader, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return false
	}
	_, copyErr := io.Copy(io.Discard, reader)
	closeErr := reader.Close()
	return copyErr == nil && closeErr == nil
}

func zlibWrap(data []byte) []byte {
	var buf bytes.Buffer
	writer := zlib.NewWriter(&buf)
	_, _ = writer.Write(data)
	_ = writer.Close()
	return buf.Bytes()
}

// ---- deterministic fallback rules (json2syz_v4) ----

var createdRe = regexp.MustCompile(`<(r[0-9]+)=>`)

// syzLiteral reports a string that is syz text rather than JSON: "&(0x..)=...", "<r0=>0x0", "nil", "$rN".
func syzLiteral(raw json.RawMessage) (string, bool) {
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return "", false
	}
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "&(") || strings.HasPrefix(text, "<r") || text == "nil" || text == "AUTO" {
		return text, true
	}
	if strings.HasPrefix(text, "$r") && isResultName(text[1:]) {
		return text, true
	}
	return "", false
}

// loadEnabled reads JSON2SYZ_ENABLED (JSON list of call names). nil means every call of the target.
func loadEnabled() map[string]bool {
	path := os.Getenv("JSON2SYZ_ENABLED")
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var names []string
	if json.Unmarshal(data, &names) != nil {
		return nil
	}
	out := make(map[string]bool, len(names))
	for _, name := range names {
		out[name] = true
	}
	return out
}

// resolveVariant maps an unknown variant name to an enabled one of the same base call:
// first by equal const arguments (ioctl cmd, setsockopt level/optname), then by edit distance <= 3.
func resolveVariant(target *prog.Target, spec Call, enabled map[string]bool) *prog.Syscall {
	base, _, _ := strings.Cut(spec.Call, "$")
	var best *prog.Syscall
	bestScore, tie := 0, false
	var near *prog.Syscall
	nearDist, nearTie := 4, false
	for _, meta := range target.Syscalls {
		if meta.CallName != base || meta.Attrs.Disabled || enabled != nil && !enabled[meta.Name] {
			continue
		}
		score, conflict := 0, false
		for _, field := range meta.Args {
			ct, ok := field.Type.(*prog.ConstType)
			raw, given := spec.Args[field.Name]
			if !ok || !given {
				continue
			}
			if val, err := scalar(target, raw, field.Name); err == nil && val == ct.Val {
				score++
			} else {
				conflict = true
			}
		}
		if !conflict && score > 0 {
			if score > bestScore {
				best, bestScore, tie = meta, score, false
			} else if score == bestScore {
				tie = true
			}
		}
		if d := editDistance(meta.Name, spec.Call); d < nearDist {
			near, nearDist, nearTie = meta, d, false
		} else if d == nearDist {
			nearTie = true
		}
	}
	if best != nil && !tie {
		return best
	}
	if near != nil && !nearTie {
		return near
	}
	return nil
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// aliasArgs renames unknown top-level argument keys: case-insensitive match, then the only
// unfilled argument when exactly one key is unknown. Zero-valued unknown keys are dropped.
func aliasArgs(meta *prog.Syscall, args map[string]json.RawMessage) map[string]json.RawMessage {
	known := map[string]bool{}
	for _, field := range meta.Args {
		known[field.Name] = true
	}
	var unknown []string
	for name := range args {
		if !known[name] {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) == 0 {
		return args
	}
	sort.Strings(unknown)
	out := map[string]json.RawMessage{}
	for name, raw := range args {
		if known[name] {
			out[name] = raw
		}
	}
	var rest []string
	for _, name := range unknown {
		mapped := ""
		for _, field := range meta.Args {
			if strings.EqualFold(field.Name, name) && out[field.Name] == nil {
				mapped = field.Name
			}
		}
		if mapped == "" {
			for _, alt := range structAliases[name] {
				if known[alt] && out[alt] == nil {
					mapped = alt
					break
				}
			}
		}
		if mapped != "" {
			noteCoercion("arg_alias")
			out[mapped] = args[name]
			continue
		}
		rest = append(rest, name)
	}
	var free []string
	for _, field := range meta.Args {
		if _, ok := out[field.Name]; !ok {
			free = append(free, field.Name)
		}
	}
	if len(rest) == 1 && len(free) == 1 {
		noteCoercion("arg_alias")
		out[free[0]] = args[rest[0]]
		return out
	}
	for _, name := range rest {
		if ignorableField(args[name]) {
			noteCoercion("zero_field_drop")
			continue
		}
		out[name] = args[name] // reported as unknown argument
	}
	return out
}

func unionIndex(t *prog.UnionType, name string) int {
	for i, field := range t.Fields {
		if field.Name == name {
			return i
		}
	}
	return -1
}

func optionByCase(t *prog.UnionType, name string) string {
	found := ""
	for _, field := range t.Fields {
		if strings.EqualFold(field.Name, name) {
			if found != "" {
				return ""
			}
			found = field.Name
		}
	}
	return found
}

// inferUnion handles a union given without an option name: zero/null picks the default option;
// an object picks the only option whose struct accepts it; anything else tries each option once.
func inferUnion(target *prog.Target, t *prog.UnionType, dir prog.Dir, raw json.RawMessage, path string, rets map[string]*prog.ResultArg) (prog.Arg, bool) {
	if isNull(raw) || isZeroLiteral(raw) {
		noteCoercion("union_default")
		return t.DefaultArg(dir), true
	}
	// Only struct-shaped input is matched: scalars fit almost every option and would pick one blindly.
	if trimmed := bytes.TrimSpace(raw); len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var keys map[string]json.RawMessage
	_ = json.Unmarshal(raw, &keys)
	order := retOrder
	saved := map[string]struct{}{}
	for k := range compileCoercions {
		saved[k] = struct{}{}
	}
	choice, best := -1, -1
	for i, field := range t.Fields {
		st, ok := field.Type.(*prog.StructType)
		if !ok {
			continue
		}
		probe := map[string]*prog.ResultArg{}
		for k, v := range rets {
			probe[k] = v
		}
		_, err := encode(target, field.Type, field.Dir(dir), raw, join(path, field.Name), probe)
		retOrder = order
		if err != nil {
			continue
		}
		// Prefer the option that names the most given keys exactly, then the one with fewest fields.
		exact := 0
		for _, f := range st.Fields {
			if _, ok := keys[f.Name]; ok {
				exact++
			}
		}
		score := exact*1000 - len(st.Fields)
		if score > best {
			choice, best = i, score
		}
	}
	compileCoercions = saved
	if choice < 0 {
		return nil, false
	}
	field := t.Fields[choice]
	opt, err := encode(target, field.Type, field.Dir(dir), raw, join(path, field.Name), rets)
	if err != nil {
		return nil, false
	}
	noteCoercion("union_infer")
	return prog.MakeUnionArg(t, dir, opt, choice), true
}

// wrapArray turns an object into a list: {"A": x, "B": y} for an array of unions becomes
// [{"A": x}, {"B": y}]; any other single value becomes [value].
func wrapArray(t *prog.ArrayType, raw json.RawMessage) ([]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false
	}
	if _, isUnion := t.Elem.(*prog.UnionType); isUnion && trimmed[0] == '{' {
		var obj map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) != nil {
			return nil, false
		}
		keys := make([]string, 0, len(obj))
		for key := range obj {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		items := make([]json.RawMessage, 0, len(keys))
		for _, key := range keys {
			item, _ := json.Marshal(map[string]json.RawMessage{key: obj[key]})
			items = append(items, item)
		}
		return items, true
	}
	if string(trimmed) == `""` || isZeroLiteral(raw) {
		return nil, true
	}
	return []json.RawMessage{raw}, true
}

// rebind returns the most recent result whose resource kind is compatible with t, if exactly one kind fits.
func rebind(t *prog.ResourceType, rets map[string]*prog.ResultArg) *prog.ResultArg {
	for i := len(retOrder) - 1; i >= 0; i-- {
		ref := rets[retOrder[i]]
		if ref == nil {
			continue
		}
		src, ok := ref.Type().(*prog.ResourceType)
		if !ok || len(src.Desc.Kind) < len(t.Desc.Kind) {
			continue
		}
		match := true
		for j, kind := range t.Desc.Kind {
			if src.Desc.Kind[j] != kind {
				match = false
				break
			}
		}
		if match {
			return ref
		}
	}
	return nil
}

// pickString keeps a listed string value; otherwise it uses the listed value that shares the
// longest prefix with the given bytes (Values[0] when none does).
func pickString(t *prog.BufferType, data []byte) []byte {
	for _, v := range t.Values {
		if string(data) == v {
			return data
		}
	}
	trimmed := strings.TrimRight(string(data), "\x00")
	for _, v := range t.Values {
		if strings.TrimRight(v, "\x00") == trimmed {
			noteCoercion("string_enum")
			return []byte(v)
		}
	}
	bestValue, bestLen := t.Values[0], -1
	for _, v := range t.Values {
		n := 0
		for n < len(v) && n < len(trimmed) && v[n] == trimmed[n] {
			n++
		}
		if n > bestLen {
			bestValue, bestLen = v, n
		}
	}
	noteCoercion("string_enum")
	return []byte(bestValue)
}
