package manage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// RulesetRefresher is the P5 periodic builtin rule-set refresh
// (5gpn-next's "startup check, then every 10 minutes按 Due() 检查").
//
// The gateway startup path (cmd/5gpn-go refreshBuiltinSets) only
// refreshes once in the background; this loop keeps the lists fresh
// for the life of the process:
//
//   - first Check runs immediately, then every PollInterval
//     (default 10 minutes) each set is re-checked only when
//     ruleset.Due says it is due (24h interval, 1h retry after a
//     failure);
//   - only a real byte change (Fetcher.FetchChanged) reloads the
//     engine, via OnChanged — an identical download or a failed
//     download falling back to cache never triggers a reload;
//   - consecutive download failures >= 3 notify once per set via
//     Notify (Bot alert), and a later success sends a recovery
//     notice. The old cache stays in use throughout (fail-safe).
//
// A nil Fetcher makes Check a no-op returning an empty load.
type RulesetRefresher struct {
	Fetcher *ruleset.Fetcher
	// Sets overrides the sources; nil means the Loyalsoldier
	// defaults.
	Sets []ruleset.BuiltinSet
	// PollInterval defaults to 10 minutes.
	PollInterval time.Duration
	// OnChanged runs when at least one set's bytes really changed,
	// with the re-parsed load (only when it is Ready — a changed
	// but unparseable download never replaces good sets).
	OnChanged func(load *ruleset.BuiltinLoad)
	// Notify sends alert / recovery notices (Bot). Nil silences
	// them (Logf still records).
	Notify func(msg string)
	// Logf records routine refresh notes; nil discards them.
	Logf func(format string, args ...any)

	now     func() time.Time
	alerted map[string]bool
}

// NewRulesetRefresher builds a refresher over f.
func NewRulesetRefresher(f *ruleset.Fetcher) *RulesetRefresher {
	return &RulesetRefresher{Fetcher: f, alerted: map[string]bool{}}
}

// FailureAlertAfter is how many consecutive download failures of
// one set trigger a Bot alert.
const FailureAlertAfter = 3

func (r *RulesetRefresher) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	}
}

func (r *RulesetRefresher) sets() []ruleset.BuiltinSet {
	if len(r.Sets) > 0 {
		return r.Sets
	}
	return ruleset.DefaultBuiltinSets()
}

func (r *RulesetRefresher) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// Check runs one refresh pass and returns the cached load (the
// sets currently in effect after this pass).
func (r *RulesetRefresher) Check(ctx context.Context) *ruleset.BuiltinLoad {
	if r.alerted == nil {
		r.alerted = map[string]bool{}
	}
	sets := r.sets()
	if r.Fetcher == nil {
		return &ruleset.BuiltinLoad{Sets: map[string]*ruleset.Set{}, Stale: map[string]error{}, Failed: map[string]error{}}
	}
	now := r.clock()
	statuses := r.Fetcher.Statuses()
	var changed []string
	for _, bs := range sets {
		if !ruleset.Due(bs.IntervalHours, statuses[bs.Name], now) {
			continue
		}
		_, ch, err := r.Fetcher.FetchChanged(ctx, bs.Name, bs.URL)
		if err != nil {
			var stale *ruleset.StaleError
			if errors.As(err, &stale) {
				r.logf("builtin rule set %s refresh failed, kept cached list: %v", bs.Name, err)
			} else {
				r.logf("builtin rule set %s refresh failed (no cache): %v", bs.Name, err)
			}
			continue
		}
		if ch {
			changed = append(changed, bs.Name)
		}
	}
	load := ruleset.LoadBuiltinSetsCachedFrom(r.Fetcher, sets)
	load.Changed = changed
	if len(changed) > 0 && load.Ready() && r.OnChanged != nil {
		r.OnChanged(load)
	}
	// Failure / recovery alerts, from the Fetcher's consecutive
	// failure counts.
	after := r.Fetcher.Statuses()
	for _, bs := range sets {
		st := after[bs.Name]
		switch {
		case st.Fails >= FailureAlertAfter && !r.alerted[bs.Name]:
			r.alerted[bs.Name] = true
			if r.Notify != nil {
				r.Notify(fmt.Sprintf("⚠️ 规则集 <b>%s</b> 连续 %d 次下载失败，仍在使用缓存版本：%s", bs.Name, st.Fails, st.LastError))
			}
		case st.Fails == 0 && r.alerted[bs.Name]:
			delete(r.alerted, bs.Name)
			if r.Notify != nil {
				r.Notify(fmt.Sprintf("✅ 规则集 <b>%s</b> 下载已恢复", bs.Name))
			}
		}
	}
	return load
}

// Run checks immediately, then every PollInterval, until ctx ends.
func (r *RulesetRefresher) Run(ctx context.Context) {
	interval := r.PollInterval
	if interval <= 0 {
		interval = 10 * time.Minute
	}
	r.Check(ctx)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.Check(ctx)
		}
	}
}
