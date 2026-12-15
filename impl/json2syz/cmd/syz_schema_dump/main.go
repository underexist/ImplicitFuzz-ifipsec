package main

import (
	"encoding/json"
	"os"

	"json2syz"
)

func main() {
	if len(os.Args) < 2 {
		fmtError("usage: syz_schema_dump syscall [syscall...]")
		os.Exit(2)
	}
	schemas, err := json2syz.DumpSchemas(os.Args[1:])
	if err != nil {
		if fe, ok := err.(*json2syz.Error); ok {
			enc := json.NewEncoder(os.Stderr)
			_ = enc.Encode(fe)
		} else {
			fmtError(err.Error())
		}
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(schemas)
}

func fmtError(msg string) {
	fmt := json.NewEncoder(os.Stderr)
	_ = fmt.Encode(json2syz.Error{Message: msg})
}
