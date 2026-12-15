package main

import (
	"fmt"
	"io"
	"os"

	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"

	"json2syz"
)

func main() {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	target, err := prog.GetTarget("linux", "amd64")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	p, err := target.Deserialize(data, prog.NonStrict)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	text, err := json2syz.Export(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Stdout.Write(text)
	os.Stdout.Write([]byte("\n"))
}
