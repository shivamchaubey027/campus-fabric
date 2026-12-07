package probe

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/shivamchaubey027/campus-fabric/internal/intent"
	"github.com/shivamchaubey027/campus-fabric/internal/plan"
)

func loadPlan(t *testing.T) *plan.Plan {
	t.Helper()
	in, err := intent.Load("../../intent/campus.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := plan.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func host(t *testing.T, p *plan.Plan, name string) *plan.Host {
	t.Helper()
	for _, h := range p.Hosts {
		if h.Name == name {
			return h
		}
	}
	t.Fatalf("no host %s", name)
	return nil
}

func port(t *testing.T, s string) intent.Port {
	t.Helper()
	pt, err := intent.ParsePort(s)
	if err != nil {
		t.Fatal(err)
	}
	return pt
}

func TestExpectedFollowsThePolicy(t *testing.T) {
	p := loadPlan(t)
	cases := []struct {
		src, dst, port string
		want           bool
		why            string
	}{
		{"hostel-iot", "admin-servers", "tcp/8883", true, "policy 6: iot -> servers on MQTT"},
		{"hostel-iot", "admin-servers", "tcp/22", false, "iot may only use 8883"},
		{"hostel-iot", "web", "tcp/443", false, "iot never reaches the internet"},
		{"eng-students", "web", "udp/53", true, "policy 1: students -> internet DNS"},
		{"eng-students", "admin-servers", "tcp/443", true, "policy 2: student portal"},
		{"eng-students", "hostel-students", "tcp/443", false, "no students -> students rule"},
		{"eng-staff", "admin-staff", "tcp/9999", true, "policy 5: staff -> staff any"},
		{"eng-staff", "web", "tcp/9999", true, "policy 3: staff -> internet any"},
		{"admin-servers", "web", "tcp/443", false, "servers start nothing"},
		{"web", "eng-students", "tcp/80", false, "nothing starts from the internet"},
	}
	for _, c := range cases {
		got := Expected(p, host(t, p, c.src), host(t, p, c.dst), port(t, c.port))
		if got != c.want {
			t.Errorf("%s -> %s %s: got %v, want %v (%s)", c.src, c.dst, c.port, got, c.want, c.why)
		}
	}
}

func TestCasesCoverEveryPair(t *testing.T) {
	p := loadPlan(t)
	n, ports := len(p.Hosts), len(p.Intent.ProbePorts())
	if got, want := len(Cases(p)), n*(n-1)*ports; got != want {
		t.Fatalf("got %d cases, want %d (%d hosts, %d ports)", got, want, n, ports)
	}
}

// fake answers exactly as the intent says, except for the flows listed in break.
type fake struct{ broken map[string]string } // "src>dst>port" -> outcome or "wronghost"

func (f fake) Probe(_ context.Context, c Case) Result {
	r := Result{Case: c, Outcome: "timeout"}
	if c.Expect {
		r.Outcome, r.By = "answered", c.Dst.Name
	}
	switch f.broken[c.Src.Name+">"+c.Dst.Name+">"+c.Port.String()] {
	case "answered":
		r.Outcome, r.By = "answered", c.Dst.Name
	case "timeout":
		r.Outcome, r.By = "timeout", ""
	case "wronghost":
		r.Outcome, r.By = "answered", "somebody-else"
	}
	return r
}

func TestRunFindsEveryMismatch(t *testing.T) {
	p := loadPlan(t)
	cases := Cases(p)

	clean := Summarize(Run(context.Background(), fake{}, cases, 8, nil))
	if clean.OK != clean.Total || len(clean.Mismatches) != 0 {
		t.Fatalf("a network that obeys the intent should match every cell, got %d/%d", clean.OK, clean.Total)
	}

	broken := fake{broken: map[string]string{
		"hostel-iot>web>tcp/443":             "answered",  // a hole in the firewall
		"eng-students>admin-servers>tcp/443": "timeout",   // a rule that doesn't work
		"eng-staff>admin-staff>tcp/22":       "wronghost", // traffic delivered to the wrong place
	}}
	rs := Run(context.Background(), broken, cases, 8, nil)
	s := Summarize(rs)
	if len(s.Mismatches) != 3 {
		t.Fatalf("want 3 mismatches, got %d", len(s.Mismatches))
	}
	for i, r := range rs { // order must match the input
		if r.Src != cases[i].Src || r.Dst != cases[i].Dst || r.Port != cases[i].Port {
			t.Fatalf("result %d is out of order", i)
		}
	}
	var buf bytes.Buffer
	WriteMatrix(&buf, rs, p.Intent.ProbePorts())
	if strings.Count(buf.String(), symWrong) != 3+1 { // three cells plus the legend
		t.Errorf("matrix should mark exactly 3 cells:\n%s", buf.String())
	}
}

// A quarantined host is expected to reach nothing and be reached by nothing, and nobody else changes.
func TestQuarantineExpectations(t *testing.T) {
	p := loadPlan(t)
	iot, srv, stu := host(t, p, "hostel-iot"), host(t, p, "admin-servers"), host(t, p, "hostel-students")
	mqtt, https := port(t, "tcp/8883"), port(t, "tcp/443")
	if !Expected(p, iot, srv, mqtt) {
		t.Fatal("before quarantine iot -> servers mqtt is allowed")
	}
	p.Intent.Quarantine = []netip.Prefix{netip.PrefixFrom(iot.Addr.Addr(), 32)}
	if Expected(p, iot, srv, mqtt) {
		t.Fatal("quarantined iot must not reach servers")
	}
	if !Expected(p, stu, srv, https) {
		t.Fatal("quarantine of iot must not change students -> servers")
	}
}
