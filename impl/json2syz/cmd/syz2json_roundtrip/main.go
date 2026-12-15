package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"

	"json2syz"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: syz2json_roundtrip PROG_DIR")
		os.Exit(1)
	}
	target, err := prog.GetTarget("linux", "amd64")
	if err != nil {
		fatal(err)
	}
	entries, err := os.ReadDir(os.Args[1])
	if err != nil {
		fatal(err)
	}
	var all []sample
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(os.Args[1], entry.Name()))
		if err != nil || len(data) == 0 || len(data) > 256*1024 {
			continue
		}
		p, err := target.Deserialize(data, prog.NonStrict)
		if err != nil || len(p.Calls) == 0 {
			continue
		}
		all = append(all, sample{name: entry.Name(), prog: p, bucket: bucket(p), size: len(data)})
	}
	chosen := pick(all)
	if len(chosen) < 20 {
		fatal(fmt.Errorf("only %d usable programs", len(chosen)))
	}
	strictOK := 0
	structuralOK := 0
	kindTotals := map[string]int{}
	rows := make([]map[string]any, 0, len(chosen))
	buckets := map[string]int{}
	for _, item := range chosen {
		buckets[item.bucket]++
		exported, err := json2syz.Export(item.prog)
		row := map[string]any{
			"file":   item.name,
			"bucket": item.bucket,
			"calls":  callNames(item.prog),
		}
		if err != nil {
			row["error"] = err.Error()
			rows = append(rows, row)
			continue
		}
		text, err := json2syz.Compile(exported)
		if err != nil {
			row["error"] = err.Error()
			rows = append(rows, row)
			continue
		}
		strictOK++
		next, err := target.Deserialize(text, prog.Strict)
		if err != nil {
			row["error"] = "strict reload: " + err.Error()
			rows = append(rows, row)
			continue
		}
		diff := json2syz.DiffKinds(item.prog, next)
		if len(diff) == 0 {
			structuralOK++
		}
		for kind, n := range diff {
			kindTotals[kind] += n
		}
		row["strict"] = true
		row["diff"] = diff
		rows = append(rows, row)
	}
	report := map[string]any{
		"sampled":       len(chosen),
		"buckets":       buckets,
		"strict_pass":   strictOK,
		"strict_rate":   float64(strictOK) / float64(len(chosen)),
		"structural_ok": structuralOK,
		"diff_kinds":    kindTotals,
		"rows":          rows,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		fatal(err)
	}
	if strictOK*100/len(chosen) < 80 {
		os.Exit(1)
	}
}

func callNames(p *prog.Prog) []string {
	out := make([]string, len(p.Calls))
	for i, call := range p.Calls {
		out[i] = call.Meta.Name
	}
	return out
}

func bucket(p *prog.Prog) string {
	score := map[string]int{}
	for _, call := range p.Calls {
		name := call.Meta.Name
		switch {
		case strings.Contains(name, "io_uring"):
			score["io_uring"] += 3
		case strings.Contains(name, "ipc") || strings.HasPrefix(name, "mq_") || strings.Contains(name, "shm") || strings.Contains(name, "sem") || strings.Contains(name, "msg"):
			score["ipc"] += 3
		case strings.Contains(name, "socket") || strings.Contains(name, "send") || strings.Contains(name, "bind") || strings.Contains(name, "connect") || strings.Contains(name, "netlink") || strings.Contains(name, "setsockopt") || strings.Contains(name, "accept") || strings.Contains(name, "recv"):
			score["net"] += 2
		case strings.Contains(name, "bpf") || strings.Contains(name, "key") || strings.Contains(name, "module") || strings.Contains(name, "perf") || strings.Contains(name, "ptrace") || strings.Contains(name, "add_key") || name == "ioctl":
			score["kernel"] += 2
		case strings.Contains(name, "open") || strings.Contains(name, "mount") || strings.Contains(name, "write") || strings.Contains(name, "read") || strings.Contains(name, "mmap") || strings.Contains(name, "stat"):
			score["fs"] += 1
		}
	}
	best, n := "other", 0
	for name, value := range score {
		if value > n {
			best, n = name, value
		}
	}
	return best
}

type sample struct {
	name   string
	prog   *prog.Prog
	bucket string
	size   int
}

func pick(all []sample) []sample {
	by := map[string][]sample{}
	for _, item := range all {
		by[item.bucket] = append(by[item.bucket], item)
	}
	var chosen []sample
	seen := map[string]bool{}
	for _, name := range []string{"net", "io_uring", "fs", "ipc", "kernel"} {
		got := 0
		for _, item := range by[name] {
			if seen[item.name] || got >= 4 {
				continue
			}
			seen[item.name] = true
			chosen = append(chosen, item)
			got++
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].size < all[j].size })
	for _, item := range all {
		if len(chosen) >= 24 {
			break
		}
		if seen[item.name] {
			continue
		}
		seen[item.name] = true
		chosen = append(chosen, item)
	}
	return chosen
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
