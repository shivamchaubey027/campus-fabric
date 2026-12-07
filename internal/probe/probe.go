// Package probe proves the policy with real packets. Every test host tries to reach every other test host
// on every port the policy talks about, and each result is compared with what the intent says should happen.
package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/shivamchaubey027/campus-fabric/internal/intent"
	"github.com/shivamchaubey027/campus-fabric/internal/plan"
)

// Case is one cell of the matrix: can Src reach Dst on Port?
type Case struct {
	Src, Dst *plan.Host
	Port     intent.Port
	Expect   bool // true: the intent allows this flow, so it must be answered
}

// Cases lists every (source host, destination host, port) the lab can test, in a fixed order.
func Cases(p *plan.Plan) []Case {
	ports := p.Intent.ProbePorts()
	var out []Case
	for _, s := range p.Hosts {
		for _, d := range p.Hosts {
			if s == d {
				continue
			}
			for _, pt := range ports {
				out = append(out, Case{Src: s, Dst: d, Port: pt, Expect: Expected(p, s, d, pt)})
			}
		}
	}
	return out
}

// Expected is what the intent says about one flow.
func Expected(p *plan.Plan, src, dst *plan.Host, pt intent.Port) bool {
	if src.Zone == intent.InternetZone {
		return false // nothing may start from outside the campus
	}
	if src.Segment != nil && src.Segment == dst.Segment {
		return true // same segment: no router in between, so nothing can filter it (not even quarantine)
	}
	if p.Intent.Quarantined(src.Addr.Addr()) || p.Intent.Quarantined(dst.Addr.Addr()) {
		return false // contained host: nothing in, nothing out
	}
	return p.Intent.Allowed(src.Zone, dst.Zone, pt)
}

// Result is what actually happened for one Case.
type Result struct {
	Case
	Outcome string // answered | refused | timeout | error
	By      string // hostname of whoever answered
	MS      float64
	Err     string
}

// Reached means the packet got to a host: "refused" still proves no firewall dropped it.
func (r Result) Reached() bool { return r.Outcome == "answered" || r.Outcome == "refused" }

// OK means the network did what the intent says. An answer from the wrong host is never OK.
func (r Result) OK() bool {
	if r.Expect {
		return r.Outcome == "answered" && r.By == r.Dst.Name
	}
	return !r.Reached()
}

// Prober sends one probe. Docker is the real one; tests use a fake.
type Prober interface {
	Probe(ctx context.Context, c Case) Result
}

// Docker runs `responder probe` inside the source host's container.
type Docker struct {
	Prefix string // container name prefix, e.g. "cf-"
}

func (d Docker) Probe(ctx context.Context, c Case) Result {
	r := Result{Case: c}
	cmd := exec.CommandContext(ctx, "docker", "exec", d.Prefix+c.Src.Name,
		"responder", "probe", c.Port.Proto, c.Dst.Addr.Addr().String(), strconv.Itoa(c.Port.Num))
	out, err := cmd.Output() // exit status 1 only means "not answered"; the JSON line says why
	var j struct {
		Result string  `json:"result"`
		By     string  `json:"by"`
		MS     float64 `json:"ms"`
		Err    string  `json:"err"`
	}
	if jerr := json.Unmarshal(bytes.TrimSpace(out), &j); jerr != nil || j.Result == "" {
		r.Outcome = "error"
		r.Err = "docker exec failed: " + describe(err)
		return r
	}
	r.Outcome, r.By, r.MS, r.Err = j.Result, j.By, j.MS, j.Err
	return r
}

func describe(err error) string {
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		return strings.TrimSpace(string(ee.Stderr))
	}
	if err != nil {
		return err.Error()
	}
	return "no JSON output"
}

// Run probes every case with a pool of workers and returns the results in the same order as cases.
func Run(ctx context.Context, pr Prober, cases []Case, workers int, progress func(done, total int)) []Result {
	if workers < 1 {
		workers = 1
	}
	res := make([]Result, len(cases))
	next := make(chan int)
	var done atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				res[i] = pr.Probe(ctx, cases[i])
				if progress != nil {
					progress(int(done.Add(1)), len(cases))
				}
			}
		}()
	}
	for i := range cases {
		if ctx.Err() != nil {
			break
		}
		next <- i
	}
	close(next)
	wg.Wait()
	return res
}

// Summary counts how many cells matched the intent.
type Summary struct {
	Total, OK  int
	Mismatches []Result
}

func Summarize(rs []Result) Summary {
	s := Summary{Total: len(rs)}
	for _, r := range rs {
		if r.OK() {
			s.OK++
		} else {
			s.Mismatches = append(s.Mismatches, r)
		}
	}
	return s
}

// Explain says in one line why a mismatch is a mismatch.
func Explain(r Result) string {
	flow := fmt.Sprintf("%s (%s) -> %s (%s) %s", r.Src.Name, r.Src.Zone, r.Dst.Name, r.Dst.Zone, r.Port)
	switch {
	case r.Expect && r.Outcome == "answered":
		return fmt.Sprintf("%s: answered by %q, expected %q", flow, r.By, r.Dst.Name)
	case r.Expect:
		return fmt.Sprintf("%s: intent ALLOWS it, but got %s %s", flow, r.Outcome, r.Err)
	default:
		return fmt.Sprintf("%s: intent DENIES it, but it was %s (by %s)", flow, r.Outcome, r.By)
	}
}
