// Package detect turns raw security events (firewall drops, IDS alerts) into a few alerts a person can act on.
//
// The pipeline is the one every SIEM runs: collect → normalise (one Event shape, whatever the source) →
// store → apply rules → alert. Rules here:
//
//   - internal-scan: one source hits N distinct denied host:port pairs within W seconds. On a default-deny
//     network every deny is unusual, so many denies from one host in a short time is reconnaissance.
//   - routing-protocol-on-user-port: an OSPF packet arrives at a router from a user segment (rogue router).
//   - quarantine-violation: a contained host is still sending.
//   - ids:<sid>: anything the IDS flags is passed through as an alert.
//
// Every rule alerts once per source per cooldown, not once per packet: one attack, one alert.
package detect

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Event is one normalised security event.
type Event struct {
	Time   time.Time `json:"time"`
	Sensor string    `json:"sensor"` // router or IDS that saw it
	Source string    `json:"source"` // firewall | ids
	Rule   string    `json:"rule"`   // firewall log prefix (cf-deny...) or IDS signature
	SID    int       `json:"sid,omitempty"`
	Src    string    `json:"src"`
	Dst    string    `json:"dst"`
	Proto  string    `json:"proto"`
	SPort  int       `json:"sport,omitempty"`
	DPort  int       `json:"dport,omitempty"`
	In     string    `json:"in,omitempty"`
	Sev    int       `json:"severity,omitempty"` // IDS: 1 high .. 3 low
}

// Alert is what a person on call sees.
type Alert struct {
	Time      time.Time `json:"time"` // when the rule fired (detection time)
	Rule      string    `json:"rule"`
	Severity  string    `json:"severity"`
	Src       string    `json:"src"`
	FirstSeen time.Time `json:"first_seen"` // first event that counted towards this alert
	Events    int       `json:"events"`
	Targets   int       `json:"targets,omitempty"`
	Sample    []string  `json:"sample,omitempty"`
	Sensors   []string  `json:"sensors"`
	Summary   string    `json:"summary"`
}

// Config holds the rule thresholds; they come from intent/campus.yaml.
type Config struct {
	ScanTargets int
	ScanWindow  time.Duration
	Cooldown    time.Duration
}

type hit struct {
	t      time.Time
	target string
	sensor string
}

// Detector keeps the sliding windows. Not safe for concurrent use: the collector feeds it from one goroutine.
type Detector struct {
	cfg      Config
	scans    map[string][]hit     // src -> denied attempts inside the window
	lastSent map[string]time.Time // rule|src -> last alert, for the cooldown
}

func New(cfg Config) *Detector {
	return &Detector{cfg: cfg, scans: map[string][]hit{}, lastSent: map[string]time.Time{}}
}

// denyRules are the firewall drops that count as "this host tried something it may not do".
var denyRules = map[string]bool{"cf-deny": true, "cf-infra-deny": true, "cf-input-deny": true}

// Observe feeds one event and returns any alerts it completes. now is the detection clock.
func (d *Detector) Observe(e Event, now time.Time) []Alert {
	var out []Alert
	switch {
	case e.Source == "ids":
		sev := map[int]string{1: "high", 2: "medium"}[e.Sev]
		if sev == "" {
			sev = "low"
		}
		out = d.fire(out, now, Alert{
			Rule: fmt.Sprintf("ids:%d", e.SID), Severity: sev, Src: e.Src, FirstSeen: e.Time, Events: 1,
			Sample: []string{target(e)}, Sensors: []string{e.Sensor},
			Summary: fmt.Sprintf("IDS: %s (%s -> %s)", e.Rule, e.Src, target(e)),
		})
	case e.Rule == "cf-quarantine":
		out = d.fire(out, now, Alert{
			Rule: "quarantine-violation", Severity: "low", Src: e.Src, FirstSeen: e.Time, Events: 1,
			Sample: []string{target(e)}, Sensors: []string{e.Sensor},
			Summary: fmt.Sprintf("quarantined %s is still sending (%s -> %s)", e.Src, e.Src, target(e)),
		})
	case e.Rule == "cf-input-deny" && e.Proto == "ospf":
		out = d.fire(out, now, Alert{
			Rule: "routing-protocol-on-user-port", Severity: "high", Src: e.Src, FirstSeen: e.Time, Events: 1,
			Sample: []string{e.Dst}, Sensors: []string{e.Sensor},
			Summary: fmt.Sprintf("OSPF from user segment: %s is trying to talk to router %s (%s). Rogue router?", e.Src, e.Sensor, e.In),
		})
	}
	if denyRules[e.Rule] {
		if a, ok := d.scan(e, now); ok {
			out = d.fire(out, now, a)
		}
	}
	return out
}

func target(e Event) string {
	if e.DPort > 0 {
		return fmt.Sprintf("%s:%s/%d", e.Dst, e.Proto, e.DPort)
	}
	return fmt.Sprintf("%s:%s", e.Dst, e.Proto)
}

// scan slides the window for e.Src and reports a scan once it holds enough distinct targets.
func (d *Detector) scan(e Event, now time.Time) (Alert, bool) {
	cut := e.Time.Add(-d.cfg.ScanWindow)
	hs := d.scans[e.Src][:0:0]
	for _, h := range d.scans[e.Src] {
		if h.t.After(cut) {
			hs = append(hs, h)
		}
	}
	hs = append(hs, hit{t: e.Time, target: target(e), sensor: e.Sensor})
	d.scans[e.Src] = hs

	distinct := map[string]bool{}
	sensors := map[string]bool{}
	var sample []string
	first := hs[0].t
	for _, h := range hs {
		if !distinct[h.target] {
			distinct[h.target] = true
			if len(sample) < 5 {
				sample = append(sample, h.target)
			}
		}
		sensors[h.sensor] = true
		if h.t.Before(first) {
			first = h.t
		}
	}
	if len(distinct) < d.cfg.ScanTargets {
		return Alert{}, false
	}
	return Alert{
		Rule: "internal-scan", Severity: "high", Src: e.Src, FirstSeen: first, Events: len(hs),
		Targets: len(distinct), Sample: sample, Sensors: keys(sensors),
		Summary: fmt.Sprintf("port scan: %s hit %d denied host:port targets in %s",
			e.Src, len(distinct), e.Time.Sub(first).Round(time.Millisecond)),
	}, true
}

// fire applies the cooldown: one alert per rule and source per cooldown period.
func (d *Detector) fire(out []Alert, now time.Time, a Alert) []Alert {
	k := a.Rule + "|" + a.Src
	if last, ok := d.lastSent[k]; ok && now.Sub(last) < d.cfg.Cooldown {
		return out
	}
	d.lastSent[k] = now
	a.Time = now
	return append(out, a)
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var protoNames = map[int]string{1: "icmp", 6: "tcp", 17: "udp", 89: "ospf"}

// ParseFirewall normalises one ulogd JSON record (one firewall drop on one router).
func ParseFirewall(b []byte) (Event, error) {
	var r struct {
		Dvc    string `json:"dvc"`
		Prefix string `json:"oob.prefix"`
		Sec    int64  `json:"oob.time.sec"`
		Usec   int64  `json:"oob.time.usec"`
		Proto  int    `json:"ip.protocol"`
		Src    string `json:"src_ip"`
		Dst    string `json:"dest_ip"`
		SPort  int    `json:"src_port"`
		DPort  int    `json:"dest_port"`
		In     string `json:"oob.in"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return Event{}, err
	}
	if r.Src == "" || r.Prefix == "" {
		return Event{}, fmt.Errorf("not a firewall drop record")
	}
	proto := protoNames[r.Proto]
	if proto == "" {
		proto = fmt.Sprint(r.Proto)
	}
	return Event{
		Time: time.Unix(r.Sec, r.Usec*1000).UTC(), Sensor: r.Dvc, Source: "firewall",
		Rule: strings.TrimSpace(r.Prefix), Src: r.Src, Dst: r.Dst, Proto: proto,
		SPort: r.SPort, DPort: r.DPort, In: r.In,
	}, nil
}

// ParseEVE normalises one Suricata eve.json line; ok is false for anything that is not an alert.
func ParseEVE(b []byte, sensor string) (e Event, ok bool, err error) {
	var r struct {
		Time  string `json:"timestamp"`
		Type  string `json:"event_type"`
		Src   string `json:"src_ip"`
		Dst   string `json:"dest_ip"`
		SPort int    `json:"src_port"`
		DPort int    `json:"dest_port"`
		Proto string `json:"proto"`
		In    string `json:"in_iface"`
		Alert struct {
			SID       int    `json:"signature_id"`
			Signature string `json:"signature"`
			Severity  int    `json:"severity"`
		} `json:"alert"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return Event{}, false, err
	}
	if r.Type != "alert" {
		return Event{}, false, nil
	}
	t, err := time.Parse("2006-01-02T15:04:05.999999-0700", r.Time)
	if err != nil {
		return Event{}, false, err
	}
	return Event{
		Time: t.UTC(), Sensor: sensor, Source: "ids", Rule: r.Alert.Signature, SID: r.Alert.SID,
		Src: r.Src, Dst: r.Dst, Proto: strings.ToLower(r.Proto), SPort: r.SPort, DPort: r.DPort,
		In: r.In, Sev: r.Alert.Severity,
	}, true, nil
}
