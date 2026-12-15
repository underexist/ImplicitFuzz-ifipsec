package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

type variant struct {
	ID     int               `json:"ID"`
	NR     uint64            `json:"NR"`
	Name   string            `json:"Name"`
	Args   map[string]string `json:"Args"`
	Return any               `json:"Return"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: syz-describe export|check\n")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "export":
		export(os.Args[2:])
	case "check":
		check()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %s\n", os.Args[1])
		os.Exit(2)
	}
}

func export(args []string) {
	disabledPath, outPath := "", ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-disabled":
			i++
			disabledPath = args[i]
		case "-o":
			i++
			outPath = args[i]
		default:
			fmt.Fprintf(os.Stderr, "unknown arg %s\n", args[i])
			os.Exit(2)
		}
	}
	disabled := map[string]bool{}
	if disabledPath != "" {
		text, err := os.ReadFile(disabledPath)
		if err != nil {
			panic(err)
		}
		for _, line := range strings.Split(string(text), "\n") {
			name := strings.TrimSpace(line)
			if name != "" {
				disabled[name] = true
			}
		}
	}
	target, err := prog.GetTarget("linux", "amd64")
	if err != nil {
		panic(err)
	}
	grouped := map[string][]variant{}
	enabled := 0
	for _, call := range target.Syscalls {
		if call.Attrs.Disabled || disabled[call.Name] {
			continue
		}
		enabled++
		item := variant{
			ID:   call.ID,
			NR:   call.NR,
			Name: call.Name,
			Args: map[string]string{},
		}
		if call.Ret != nil {
			item.Return = call.Ret.String()
		}
		for _, field := range call.Args {
			item.Args[field.Name] = field.Type.String()
		}
		grouped[call.CallName] = append(grouped[call.CallName], item)
	}
	raw, err := json.MarshalIndent(grouped, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(outPath, raw, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("enabled=%d groups=%d\n", enabled, len(grouped))
}

func check() {
	data, err := os.ReadFile("/dev/stdin")
	if err != nil {
		data, err = ioReadAll()
		if err != nil {
			panic(err)
		}
	}
	target, err := prog.GetTarget("linux", "amd64")
	if err != nil {
		panic(err)
	}
	if p, err := target.Deserialize(data, prog.Strict); err == nil {
		fmt.Printf("strict ok calls=%d\n", len(p.Calls))
		return
	} else {
		fmt.Printf("strict fail: %v\n", err)
	}
	if p, err := target.Deserialize(data, prog.NonStrict); err == nil {
		fmt.Printf("nonstrict ok calls=%d\n", len(p.Calls))
		return
	} else {
		fmt.Printf("nonstrict fail: %v\n", err)
		os.Exit(1)
	}
}

func ioReadAll() ([]byte, error) {
	return os.ReadFile("/dev/stdin")
}
