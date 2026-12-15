package corpus

import (
	"context"
	"math/rand"
	"testing"
	"time"

	"github.com/google/syzkaller/pkg/signal"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/sys/targets"
)

func TestBoostShareAndSampling(t *testing.T) {
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64)
	if err != nil {
		t.Fatal(err)
	}
	rs := rand.NewSource(0)
	r := rand.New(rs)
	corpus := NewCorpus(context.Background())
	corpus.EnableBoost()
	var boosted *prog.Prog
	for i := 0; i < 200; i++ {
		p := target.Generate(rs, 5, target.DefaultChoiceTable())
		inp := NewInput{Prog: p, Call: 0, Signal: signal.FromRaw([]uint64{uint64(i)}, 0), Boost: i == 7}
		corpus.Save(inp)
		if i == 7 {
			boosted = p
		}
	}
	if st := corpus.BoostStats(); st.Items != 1 || st.Saved != 1 || st.Share != 0 {
		t.Fatalf("before injection: %+v", st)
	}
	now := time.Now()
	if got := corpus.boostShare(now); got != 0 {
		t.Fatalf("share without injection %v", got)
	}
	corpus.MarkBoostInjection(now)
	for _, c := range []struct {
		after time.Duration
		want  float64
	}{{0, 0.25}, {BoostDecay / 2, 0.125}, {BoostDecay, 0}, {2 * BoostDecay, 0}} {
		if got := corpus.boostShare(now.Add(c.after)); got < c.want-1e-3 || got > c.want+1e-3 {
			t.Fatalf("share at +%v = %v, want %v", c.after, got, c.want)
		}
	}
	hits := 0
	const n = 20000
	for i := 0; i < n; i++ {
		if corpus.ChooseProgram(r) == boosted {
			hits++
		}
	}
	// ~25% from the boost area plus 1/200 of the remaining 75% from the main list.
	if frac := float64(hits) / n; frac < 0.22 || frac > 0.28 {
		t.Fatalf("boosted picked %.3f of the time", frac)
	}
	corpus.Minimize(false)
	if st := corpus.BoostStats(); st.Items != 1 {
		t.Fatalf("after minimize: %+v", st)
	}
	// re-saving the same program must not add it to the area twice
	corpus.Save(NewInput{Prog: boosted, Call: 0, Signal: signal.FromRaw([]uint64{7}, 0), Boost: true})
	if st := corpus.BoostStats(); st.Items != 1 || st.Saved != 1 {
		t.Fatalf("after re-save: %+v", st)
	}
}

func TestBoostDisabled(t *testing.T) {
	corpus := NewCorpus(context.Background())
	corpus.MarkBoostInjection(time.Now())
	if st := corpus.BoostStats(); st.Enabled || corpus.boostShare(time.Now()) != 0 {
		t.Fatalf("disabled boost reports %+v", st)
	}
}
