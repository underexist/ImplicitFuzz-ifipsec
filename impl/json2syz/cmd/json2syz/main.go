package main

import (
	"encoding/json"
	"fmt"
	"os"

	"json2syz"
)

func main() {
	var data []byte
	var err error
	if len(os.Args) > 1 {
		data, err = os.ReadFile(os.Args[1])
	} else {
		data, err = os.ReadFile("/dev/stdin")
	}
	if err != nil {
		fail(json2syz.Error{Message: err.Error()})
	}
	text, err := json2syz.Compile(data)
	if err != nil {
		if fe, ok := err.(*json2syz.Error); ok {
			fail(*fe)
		}
		fail(json2syz.Error{Message: err.Error()})
	}
	_ = json.NewEncoder(os.Stderr).Encode(map[string]any{
		"ok":                true,
		"coercion_applied":  len(json2syz.Coercions()) > 0,
		"coercions":         json2syz.Coercions(),
	})
	os.Stdout.Write(text)
}

func fail(err json2syz.Error) {
	enc := json.NewEncoder(os.Stderr)
	_ = enc.Encode(err)
	fmt.Fprintln(os.Stderr)
	os.Exit(1)
}
