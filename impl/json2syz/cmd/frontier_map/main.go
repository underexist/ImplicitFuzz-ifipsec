package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

type frontier struct {
	Rank     int    `json:"rank"`
	Function string `json:"function"`
	File     string `json:"file"`
}

// Path fragments and the syscall names or prefixes that implement them.
var pathHints = []struct {
	contains string
	names    []string
	pseudo   bool
}{
	{"net/ipv4/tcp", []string{"socket$inet_tcp", "bind$inet", "listen", "accept$inet_tcp", "connect$inet", "setsockopt$inet_tcp_int"}, false},
	{"fs/ext4/", []string{"syz_mount_image$ext4"}, true},
	{"io_uring/", []string{"syz_io_uring_setup", "syz_io_uring_submit", "io_uring_enter", "io_uring_register"}, false},
	{"kernel/exit.c", []string{"exit", "exit_group"}, false},
	{"kernel/audit.c", []string{"socket$nl_audit"}, false},
	{"net/ethtool/", []string{"ioctl$sock_ifreq"}, false},
	{"net/packet/", []string{"socket$packet", "sendto$packet"}, false},
	{"fs/binfmt_elf.c", []string{"execve", "execveat"}, false},
	{"drivers/md/", []string{"openat$md", "ioctl$RUN_ARRAY"}, false},
	{"kernel/power/", []string{"ioctl$SNAPSHOT"}, false},
	{"kernel/module/", []string{"init_module", "finit_module"}, false},
	{"mm/gup.c", []string{"process_vm_readv", "process_vm_writev"}, false},
	{"net/core/rtnetlink.c", []string{"sendmsg$nl_route"}, false},
}

func main() {
	if len(os.Args) < 2 {
		fatal(fmt.Errorf("usage: frontier_map top20_frontiers.json"))
	}
	path := os.Args[1]
	data, err := os.ReadFile(path)
	if err != nil {
		fatal(err)
	}
	var rows []frontier
	if err := json.Unmarshal(data, &rows); err != nil {
		fatal(err)
	}
	target, err := prog.GetTarget("linux", "amd64")
	if err != nil {
		fatal(err)
	}
	plain, pseudo, none := 0, 0, 0
	for _, row := range rows {
		names, forced := match(target, row)
		kind := "none"
		hasPlain, hasPseudo := false, false
		for _, name := range names {
			if strings.HasPrefix(name, "syz_") {
				hasPseudo = true
			} else {
				hasPlain = true
			}
		}
		switch {
		case forced && hasPseudo:
			kind = "pseudo"
			pseudo++
		case hasPlain:
			kind = "plain"
			plain++
		case hasPseudo:
			kind = "pseudo"
			pseudo++
		default:
			none++
		}
		fmt.Printf("%2d %-8s %-28s %s\n", row.Rank, kind, row.Function, strings.Join(names, ", "))
	}
	fmt.Printf("plain=%d pseudo=%d none=%d total=%d\n", plain, pseudo, none, len(rows))
}

func match(target *prog.Target, row frontier) ([]string, bool) {
	var patterns []string
	forced := false
	for _, hint := range pathHints {
		fileHit := strings.Contains(row.File, hint.contains)
		fnHit := hint.contains == "kernel/cgroup" && strings.Contains(row.Function, "cpuset")
		if fileHit || fnHit {
			patterns = append(patterns, hint.names...)
			forced = forced || hint.pseudo
		}
	}
	if strings.Contains(row.Function, "cpuset") {
		patterns = append(patterns, "openat$cgroup", "write$cgroup")
	}
	seen := map[string]bool{}
	var out []string
	for _, pattern := range patterns {
		for _, name := range expand(target, pattern) {
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	if len(out) > 6 {
		out = out[:6]
	}
	return out, forced
}

func expand(target *prog.Target, pattern string) []string {
	var out []string
	for name := range target.SyscallMap {
		if name == pattern || strings.HasPrefix(name, pattern+"$") || strings.HasPrefix(name, pattern+"_") ||
			(strings.Contains(pattern, "$") && strings.HasPrefix(name, pattern)) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
