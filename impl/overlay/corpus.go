// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Package corpus manages syzkaller test program corpora, signal tracking, and corpus minimization.
package corpus

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/syzkaller/pkg/cover"
	"github.com/google/syzkaller/pkg/hash"
	"github.com/google/syzkaller/pkg/signal"
	"github.com/google/syzkaller/pkg/stat"
	"github.com/google/syzkaller/prog"
)

// Corpus object represents a set of syzkaller-found programs that
// cover the kernel up to the currently reached frontiers.
type Corpus struct {
	ctx      context.Context
	mu       sync.RWMutex
	progsMap map[string]*Item
	signal   signal.Signal // total signal of all items
	cover    cover.Cover   // total coverage of all items
	updates  chan<- NewItemEvent

	*ProgramsList
	StatProgs  *stat.Val
	StatSignal *stat.Val
	StatCover  *stat.Val

	focusAreas []*focusAreaState

	// LLM boost (-boost): a dynamic focus area with the corpus items that came from
	// enriched (LLM) candidates. ChooseProgram samples it with share boostShare(t),
	// which restarts at BoostShare on every enrich injection and decays linearly to 0
	// over BoostDecay. Mutation descendants are not tracked.
	boost      *focusAreaState
	boostAt    atomic.Int64 // unix nanos of the latest injection, 0 = none
	boostPicks atomic.Int64
	boostSaved atomic.Int64
}

const (
	BoostShare = 0.25
	BoostDecay = 45 * time.Minute
)

type focusAreaState struct {
	FocusArea
	*ProgramsList
}

type FocusArea struct {
	Name     string // can be empty
	CoverPCs map[uint64]struct{}
	Weight   float64
}

func (fa *FocusArea) inAreaPCs(cover []uint64) int {
	var count int
	for _, pc := range cover {
		if _, ok := fa.CoverPCs[pc]; ok {
			count++
		}
	}
	return count
}

func NewCorpus(ctx context.Context) *Corpus {
	return NewMonitoredCorpus(ctx, nil)
}

func NewMonitoredCorpus(ctx context.Context, updates chan<- NewItemEvent) *Corpus {
	return NewFocusedCorpus(ctx, updates, nil)
}

func NewFocusedCorpus(ctx context.Context, updates chan<- NewItemEvent, areas []FocusArea) *Corpus {
	corpus := &Corpus{
		ctx:          ctx,
		progsMap:     make(map[string]*Item),
		updates:      updates,
		ProgramsList: &ProgramsList{},
	}
	corpus.StatProgs = stat.New("corpus", "Number of test programs in the corpus", stat.Console,
		stat.Link("/corpus"), stat.Graph("corpus"), stat.LenOf(&corpus.progsMap, &corpus.mu))
	corpus.StatSignal = stat.New("signal", "Fuzzing signal in the corpus",
		stat.LenOf(&corpus.signal, &corpus.mu))
	corpus.StatCover = stat.New("coverage", "Source coverage in the corpus", stat.Console,
		stat.Link("/cover"), stat.Prometheus("syz_corpus_cover"), stat.LenOf(&corpus.cover, &corpus.mu))
	for _, area := range areas {
		obj := &ProgramsList{}
		if len(area.CoverPCs) == 0 {
			obj = corpus.ProgramsList
		} else if len(areas) > 1 && area.Name != "" {
			// Only show extra statistics if there's more than one area.
			stat.New("corpus ["+area.Name+"]",
				fmt.Sprintf("Corpus programs of the focus area %q", area.Name),
				stat.Console, stat.Graph("corpus"),
				stat.LenOf(&obj.progs, &corpus.mu))
		}
		corpus.focusAreas = append(corpus.focusAreas, &focusAreaState{
			FocusArea:    area,
			ProgramsList: obj,
		})
	}
	return corpus
}

// ItemUpdate represents an update to a corpus item.
// A single program may be relevant for multiple syscalls, resulting in multiple
// ItemUpdate entities.
type ItemUpdate struct {
	Call     int
	RawCover []uint64
}

// Item objects are to be treated as immutable, otherwise it's just
// too hard to synchonize accesses to them across the whole project.
// When Corpus updates one of its items, it saves a copy of it.
type Item struct {
	Sig     string
	Call    int
	Prog    *prog.Prog
	HasAny  bool // whether the prog contains squashed arguments
	Signal  signal.Signal
	Cover   []uint64
	Updates []ItemUpdate

	areas map[*focusAreaState]struct{}
	boost bool
}

func (item Item) StringCall() string {
	return item.Prog.CallName(item.Call)
}

type NewInput struct {
	Prog     *prog.Prog
	Call     int
	Signal   signal.Signal
	Cover    []uint64
	RawCover []uint64
	Boost    bool // came from an enriched candidate (-boost)
}

type NewItemEvent struct {
	Sig      string
	Exists   bool
	ProgData []byte
	NewCover []uint64
}

func (corpus *Corpus) Save(inp NewInput) {
	progData := inp.Prog.Serialize()
	sig := hash.String(progData)

	corpus.mu.Lock()
	defer corpus.mu.Unlock()

	update := ItemUpdate{
		Call:     inp.Call,
		RawCover: inp.RawCover,
	}
	exists := false
	if old, ok := corpus.progsMap[sig]; ok {
		exists = true
		newSignal := old.Signal.Copy()
		newSignal.Merge(inp.Signal)
		var newCover cover.Cover
		newCover.Merge(old.Cover)
		newCover.Merge(inp.Cover)
		newItem := &Item{
			Sig:     sig,
			Prog:    old.Prog,
			Call:    old.Call,
			HasAny:  old.HasAny,
			Signal:  newSignal,
			Cover:   newCover.Serialize(),
			Updates: slices.Clone(old.Updates),
			areas:   maps.Clone(old.areas),
			boost:   old.boost,
		}
		const maxUpdates = 32
		if len(newItem.Updates) < maxUpdates {
			newItem.Updates = append(newItem.Updates, update)
		}
		corpus.progsMap[sig] = newItem
		corpus.applyFocusAreas(newItem)
		corpus.applyBoost(newItem, inp.Boost)
	} else {
		item := &Item{
			Sig:     sig,
			Call:    inp.Call,
			Prog:    inp.Prog,
			HasAny:  inp.Prog.ContainsAny(),
			Signal:  inp.Signal,
			Cover:   inp.Cover,
			Updates: []ItemUpdate{update},
		}
		corpus.progsMap[sig] = item
		corpus.applyFocusAreas(item)
		corpus.saveProgram(inp.Prog, len(inp.Signal))
		corpus.applyBoost(item, inp.Boost)
	}
	corpus.signal.Merge(inp.Signal)
	newCover := corpus.cover.MergeDiff(inp.Cover)
	if corpus.updates != nil {
		select {
		case <-corpus.ctx.Done():
		case corpus.updates <- NewItemEvent{
			Sig:      sig,
			Exists:   exists,
			ProgData: progData,
			NewCover: newCover,
		}:
		}
	}
}

func (corpus *Corpus) applyFocusAreas(item *Item) {
	for _, area := range corpus.focusAreas {
		if len(area.CoverPCs) == 0 {
			// Already handled via corpus.ProgramsList.
			continue
		}
		if _, ok := item.areas[area]; ok {
			continue
		}
		prio := area.inAreaPCs(item.Cover)
		if prio == 0 {
			continue
		}
		area.saveProgram(item.Prog, prio)
		if item.areas == nil {
			item.areas = make(map[*focusAreaState]struct{})
		}
		item.areas[area] = struct{}{}
	}
}

// EnableBoost creates the empty boost area. Call before any Save.
func (corpus *Corpus) EnableBoost() {
	corpus.mu.Lock()
	defer corpus.mu.Unlock()
	corpus.boost = &focusAreaState{
		FocusArea:    FocusArea{Name: "llm_boost", Weight: BoostShare},
		ProgramsList: &ProgramsList{},
	}
}

// MarkBoostInjection restarts the boost share at BoostShare.
func (corpus *Corpus) MarkBoostInjection(now time.Time) {
	corpus.boostAt.Store(now.UnixNano())
}

func (corpus *Corpus) applyBoost(item *Item, boost bool) {
	if corpus.boost == nil || !boost || item.boost {
		return
	}
	item.boost = true
	corpus.boost.saveProgram(item.Prog, len(item.Signal))
	corpus.boostSaved.Add(1)
}

func (corpus *Corpus) boostShare(now time.Time) float64 {
	at := corpus.boostAt.Load()
	if corpus.boost == nil || at == 0 {
		return 0
	}
	left := 1 - float64(now.UnixNano()-at)/float64(BoostDecay)
	if left <= 0 {
		return 0
	}
	return BoostShare * min(left, 1)
}

type BoostStats struct {
	Enabled bool    `json:"enabled"`
	Items   int     `json:"items"`
	Saved   int64   `json:"saved"`
	Picks   int64   `json:"picks"`
	Share   float64 `json:"share"`
	AgeS    float64 `json:"age_s"`
}

func (corpus *Corpus) BoostStats() BoostStats {
	corpus.mu.RLock()
	defer corpus.mu.RUnlock()
	if corpus.boost == nil {
		return BoostStats{}
	}
	now := time.Now()
	age := -1.0
	if at := corpus.boostAt.Load(); at != 0 {
		age = float64(now.UnixNano()-at) / 1e9
	}
	return BoostStats{Enabled: true, Items: len(corpus.boost.progs), Saved: corpus.boostSaved.Load(),
		Picks: corpus.boostPicks.Load(), Share: corpus.boostShare(now), AgeS: age}
}

func (corpus *Corpus) Signal() signal.Signal {
	corpus.mu.RLock()
	defer corpus.mu.RUnlock()
	return corpus.signal.Copy()
}

func (corpus *Corpus) Items() []*Item {
	corpus.mu.RLock()
	defer corpus.mu.RUnlock()
	ret := make([]*Item, 0, len(corpus.progsMap))
	for _, item := range corpus.progsMap {
		ret = append(ret, item)
	}
	return ret
}

func (corpus *Corpus) Item(sig string) *Item {
	corpus.mu.RLock()
	defer corpus.mu.RUnlock()
	return corpus.progsMap[sig]
}

type CallCov struct {
	Count int
	Cover cover.Cover
}

func (corpus *Corpus) CallCover() map[string]*CallCov {
	corpus.mu.RLock()
	defer corpus.mu.RUnlock()
	calls := make(map[string]*CallCov)
	for _, inp := range corpus.progsMap {
		call := inp.StringCall()
		if calls[call] == nil {
			calls[call] = new(CallCov)
		}
		cc := calls[call]
		cc.Count++
		cc.Cover.Merge(inp.Cover)
	}
	return calls
}

func (corpus *Corpus) ProgsPerArea() map[string]int {
	corpus.mu.RLock()
	defer corpus.mu.RUnlock()
	ret := map[string]int{}
	for _, item := range corpus.focusAreas {
		ret[item.Name] = len(item.progs)
	}
	return ret
}

func (corpus *Corpus) Cover() []uint64 {
	corpus.mu.RLock()
	defer corpus.mu.RUnlock()
	return corpus.cover.Serialize()
}
