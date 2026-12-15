package json2syz

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/google/syzkaller/prog"
)

// Schema is the compact declaration fed to a later seed generator.
type Schema struct {
	Requested string        `json:"requested,omitempty"`
	Call      string        `json:"call,omitempty"`
	Return    string        `json:"return,omitempty"`
	Matches   *[]string     `json:"matches,omitempty"`
	Args      []SchemaField `json:"args,omitempty"`
}

// SchemaField describes one argument or nested field.
type SchemaField struct {
	Name        string        `json:"name"`
	Kind        string        `json:"kind"`
	Type        string        `json:"type,omitempty"`
	Optional    bool          `json:"optional,omitempty"`
	Pad         bool          `json:"pad,omitempty"`
	Dir         string        `json:"dir,omitempty"`
	Consts      []string      `json:"consts,omitempty"`
	Values      []string      `json:"values,omitempty"`
	Range       []uint64      `json:"range,omitempty"`
	OptionNames []string      `json:"option_names,omitempty"`
	Ref         string        `json:"ref,omitempty"`
	Note        string        `json:"note,omitempty"`
	Fields      []SchemaField `json:"fields,omitempty"`
	Options     []SchemaField `json:"options,omitempty"`
	Elem        *SchemaField  `json:"elem,omitempty"`
}

// DumpSchemas returns one schema per resolved syscall. A name that is not in
// SyscallMap is expanded by prefix to real variants. Nothing is reported with
// an unknown-variant error; a name with no match yields an empty match list.
func DumpSchemas(names []string) ([]Schema, error) {
	target, err := prog.GetTarget("linux", "amd64")
	if err != nil {
		return nil, &Error{Message: err.Error()}
	}
	out := make([]Schema, 0, len(names))
	for _, name := range names {
		metas := resolveSyscalls(target, name)
		if len(metas) == 0 {
			empty := []string{}
			out = append(out, Schema{Requested: name, Matches: &empty})
			continue
		}
		for _, meta := range metas {
			out = append(out, describeSyscall(target, meta))
		}
	}
	return out, nil
}

func resolveSyscalls(target *prog.Target, name string) []*prog.Syscall {
	if meta := target.SyscallMap[name]; meta != nil {
		return []*prog.Syscall{meta}
	}
	var found []*prog.Syscall
	for _, meta := range target.Syscalls {
		if strings.HasPrefix(meta.Name, name) {
			found = append(found, meta)
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Name < found[j].Name })
	return found
}

func describeSyscall(target *prog.Target, meta *prog.Syscall) Schema {
	args := make([]SchemaField, len(meta.Args))
	for i, field := range meta.Args {
		args[i] = fitField(describeField(target, field.Name, field.Type, field.Dir(prog.DirIn), 0))
	}
	ret := ""
	if meta.Ret != nil {
		ret = meta.Ret.Name()
	}
	return Schema{Call: meta.Name, Return: ret, Args: args}
}

func describeField(target *prog.Target, name string, typ prog.Type, dir prog.Dir, depth int) SchemaField {
	field := SchemaField{
		Name:     name,
		Kind:     kindOf(typ),
		Type:     typ.Name(),
		Optional: typ.Optional(),
		Pad:      prog.IsPad(typ),
		Dir:      dir.String(),
	}
	if depth >= 6 {
		field.Note = "更深层由编码器按默认值填充"
		return field
	}
	switch t := typ.(type) {
	case *prog.ResourceType:
		field.Ref = "$rN"
		field.Note = "使用 $rN，引用前面某个调用的 ret"
	case *prog.FlagsType:
		field.Consts = flagList(target, t.Name())
	case *prog.ConstType:
		field.Consts = []string{fmt.Sprintf("%d", t.Val)}
		field.Note = "固定值；省略时编码器填入该值"
	case *prog.IntType:
		if t.Kind == prog.IntRange || t.RangeBegin != 0 || t.RangeEnd != 0 {
			field.Range = []uint64{t.RangeBegin, t.RangeEnd}
		}
	case *prog.ProcType:
		if t.ValuesPerProc > 0 {
			field.Range = []uint64{t.ValuesStart, t.ValuesStart + t.ValuesPerProc - 1}
		}
	case *prog.PtrType:
		inner := describeField(target, "", t.Elem, t.ElemDir, depth+1)
		field.Elem = &inner
	case *prog.StructType:
		field.Fields = describeFields(target, t.Fields, dir, depth+1)
	case *prog.UnionType:
		field.OptionNames = make([]string, len(t.Fields))
		for i, opt := range t.Fields {
			field.OptionNames[i] = opt.Name
		}
		field.Options = describeFields(target, t.Fields, dir, depth+1)
	case *prog.ArrayType:
		inner := describeField(target, "", t.Elem, dir, depth+1)
		field.Elem = &inner
		if t.Kind == prog.ArrayRangeLen {
			field.Range = []uint64{t.RangeBegin, t.RangeEnd}
		}
	case *prog.BufferType:
		if t.Kind == prog.BufferCompressed || strings.Contains(strings.ToLower(t.Name()), "compressed") {
			field.Note = "编码器填默认镜像"
			return field
		}
		if len(t.Values) > 0 {
			field.Values = displayValues(t.Values)
			field.Note = "必须是其中之一"
		}
	}
	return field
}

func describeFields(target *prog.Target, fields []prog.Field, dir prog.Dir, depth int) []SchemaField {
	out := make([]SchemaField, len(fields))
	for i, field := range fields {
		out[i] = describeField(target, field.Name, field.Type, field.Dir(dir), depth)
	}
	return out
}

func displayValues(vals []string) []string {
	shown := make([]string, 0, len(vals))
	for _, val := range vals {
		if len(val) > 80 {
			continue
		}
		shown = append(shown, val)
		if len(shown) == 48 {
			break
		}
	}
	if len(shown) == 0 {
		for _, val := range vals {
			shown = append(shown, val)
			if len(shown) == 8 {
				break
			}
		}
	}
	return shown
}

func fitField(field SchemaField) SchemaField {
	if fieldJSONSize(field) <= 6000 {
		return field
	}
	return shallowField(field)
}

func shallowField(field SchemaField) SchemaField {
	names := field.OptionNames
	if len(names) > 80 {
		names = names[:80]
		if field.Note == "" {
			field.Note = "union 选项较多，这里列出前 80 个"
		}
	}
	field.OptionNames = names
	field.Fields = nil
	field.Options = nil
	field.Elem = nil
	if field.Note == "" {
		field.Note = "嵌套字段由编码器按默认值填充"
	}
	return field
}

func fieldJSONSize(field SchemaField) int {
	buf, err := json.Marshal(field)
	if err != nil {
		return 0
	}
	return len(buf)
}

func kindOf(typ prog.Type) string {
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

func flagList(target *prog.Target, typeName string) []string {
	for _, flags := range target.Flags {
		if flags.Name == typeName {
			if len(flags.Values) > 24 {
				return flags.Values[:24]
			}
			return flags.Values
		}
	}
	return nil
}
