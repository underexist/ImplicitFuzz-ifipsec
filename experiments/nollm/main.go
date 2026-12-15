// Batch syzkaller mutations of one strict program.
//
//	nollmmutate -n 3 -seed 1 < anchor.syz
//
// Prints n programs separated by a line containing only "---".
package main

import (
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"

	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

func main() {
	n := flag.Int("n", 1, "number of mutants")
	seed := flag.Int64("seed", 1, "rng seed")
	flag.Parse()
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fatal(err)
	}
	target, err := prog.GetTarget("linux", "amd64")
	if err != nil {
		fatal(err)
	}
	p, err := target.Deserialize(raw, prog.NonStrict)
	if err != nil {
		fatal(err)
	}
	ct := target.DefaultChoiceTable()
	for i := 0; i < *n; i++ {
		np := p.Clone()
		np.Mutate(rand.NewSource(*seed+int64(i)*0x9e3779b1), prog.RecommendedCalls, ct, nil, nil)
		if i > 0 {
			fmt.Println("---")
		}
		os.Stdout.Write(np.Serialize())
		if len(np.Serialize()) == 0 || np.Serialize()[len(np.Serialize())-1] != '\n' {
			fmt.Println()
		}
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
