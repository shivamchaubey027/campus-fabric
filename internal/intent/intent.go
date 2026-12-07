// Package intent loads and validates campus.yaml, the single source of truth.
package intent

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type Intent struct {
	Campus    Campus     `yaml:"campus"`
	Upstreams []Upstream `yaml:"upstreams"`
	Internet  Internet   `yaml:"internet"`
	Borders   []string   `yaml:"borders"`
	Core      []string   `yaml:"core"`
	Buildings []Building `yaml:"buildings"`
	Policy    []Rule     `yaml:"policy"`
	// Detection turns on the logging and IDS stack; nil means routers only drop, nothing is collected.
	Detection *Detection `yaml:"detection"`
	// Quarantine cuts these campus addresses off from everything a router can filter. It is the containment
	// step of incident response, so it lives here and goes through the same review as any policy change.
	Quarantine []netip.Prefix `yaml:"quarantine"`
}

// Detection: every filtering router ships its firewall drops to one collector on the management network,
// an IDS watches the campus side of chosen borders, and the collector turns events into alerts.
type Detection struct {
	IDS         []string `yaml:"ids"`           // borders that carry a Suricata sensor
	IDSRules    string   `yaml:"ids_rules"`     // rule file, reviewed like code
	ScanTargets int      `yaml:"scan_targets"`  // distinct denied host:port pairs from one source...
	ScanWindowS int      `yaml:"scan_window_s"` // ...within this many seconds = a scan
	CooldownS   int      `yaml:"cooldown_s"`    // one alert per source and rule in this time, not one per packet
}

type Campus struct {
	Name         string       `yaml:"name"`
	ASN          uint32       `yaml:"asn"`
	PublicPrefix netip.Prefix `yaml:"public_prefix"`
	Loopbacks    netip.Prefix `yaml:"loopbacks"`
	Links        netip.Prefix `yaml:"links"`
	BFD          bool         `yaml:"bfd"`
	// OSPFAuth signs every OSPF message on router-to-router links with HMAC-SHA-256, so a device that does
	// not hold the key cannot become a neighbour and inject routes. The key itself never goes in this file.
	OSPFAuth    bool   `yaml:"ospf_auth"`
	OSPFKeyFile string `yaml:"ospf_key_file"` // default secrets/ospf.key, relative to where fabricctl runs
	OSPFKey     string `yaml:"-"`             // filled by Load from OSPFKeyFile; never read from YAML
}

const defaultOSPFKeyFile = "secrets/ospf.key"

type Upstream struct {
	Name      string `yaml:"name"`
	ASN       uint32 `yaml:"asn"`
	Border    string `yaml:"border"`
	LocalPref int    `yaml:"local_pref"`
}

type Internet struct {
	Prefix netip.Prefix   `yaml:"prefix"`
	Hosts  []InternetHost `yaml:"hosts"`
}

type InternetHost struct {
	Name    string     `yaml:"name"`
	IP      netip.Addr `yaml:"ip"`
	Gateway string     `yaml:"gateway"`
}

type Building struct {
	Name     string    `yaml:"name"`
	ID       int       `yaml:"id"`
	Segments []Segment `yaml:"segments"`
}

type Segment struct {
	Name string `yaml:"name"`
	ID   int    `yaml:"id"`
	Zone string `yaml:"zone"`
}

type Rule struct {
	From  string   `yaml:"from"`
	To    string   `yaml:"to"`
	Ports []string `yaml:"ports"`
}

// Port is one service: proto "tcp"/"udp" and a port number, or Any.
type Port struct {
	Proto string
	Num   int
	Any   bool
}

func (p Port) String() string {
	if p.Any {
		return "any"
	}
	return fmt.Sprintf("%s/%d", p.Proto, p.Num)
}

func ParsePort(s string) (Port, error) {
	if s == "any" {
		return Port{Any: true}, nil
	}
	proto, num, ok := strings.Cut(s, "/")
	if !ok || (proto != "tcp" && proto != "udp") {
		return Port{}, fmt.Errorf("port %q: want tcp/N, udp/N or any", s)
	}
	n, err := strconv.Atoi(num)
	if err != nil || n < 1 || n > 65535 {
		return Port{}, fmt.Errorf("port %q: bad number", s)
	}
	return Port{Proto: proto, Num: n}, nil
}

const InternetZone = "internet"

func Load(path string) (*Intent, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var in Intent
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := in.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &in, nil
}

// LoadOSPFKey reads the shared OSPF secret when ospf_auth is on. Only `compile` calls it: the key ends up in
// frr.conf, while plan, probe and the tests never need it (a fresh clone has no secrets/ directory).
// The key is one line of printable text with no spaces (it is written into frr.conf as a single word);
// `openssl rand -hex 32 > secrets/ospf.key` makes one. A relative path is relative to where fabricctl runs.
func (in *Intent) LoadOSPFKey() error {
	if !in.Campus.OSPFAuth {
		return nil
	}
	if in.Campus.OSPFKeyFile == "" {
		in.Campus.OSPFKeyFile = defaultOSPFKeyFile
	}
	b, err := os.ReadFile(in.Campus.OSPFKeyFile)
	if err != nil {
		return fmt.Errorf("ospf_auth is on but the key could not be read: %w", err)
	}
	key := strings.TrimSpace(string(b))
	if len(key) < 16 || strings.ContainsAny(key, " \t\r\n") {
		return fmt.Errorf("ospf key in %s must be one word of at least 16 characters", in.Campus.OSPFKeyFile)
	}
	in.Campus.OSPFKey = key
	return nil
}

// Zones returns every zone named by a segment, plus "internet".
func (in *Intent) Zones() map[string]bool {
	z := map[string]bool{InternetZone: true}
	for _, b := range in.Buildings {
		for _, s := range b.Segments {
			z[s.Zone] = true
		}
	}
	return z
}

func (in *Intent) Validate() error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }

	names := map[string]bool{}
	claim := func(n string) {
		if names[n] {
			add("name %q used twice", n)
		}
		names[n] = true
	}
	for _, n := range in.Borders {
		claim(n)
	}
	for _, n := range in.Core {
		claim(n)
	}
	for _, u := range in.Upstreams {
		claim(u.Name)
		if !contains(in.Borders, u.Border) {
			add("upstream %s: border %q is not in borders", u.Name, u.Border)
		}
	}
	if len(in.Borders) == 0 || len(in.Core) == 0 {
		add("need at least one border and one core router")
	}
	ids := map[int]bool{}
	for _, b := range in.Buildings {
		claim(b.Name)
		if b.ID < 1 || b.ID > 254 || ids[b.ID] {
			add("building %s: id %d must be unique and 1-254", b.Name, b.ID)
		}
		ids[b.ID] = true
		segIDs := map[int]bool{}
		for _, s := range b.Segments {
			if s.ID < 1 || s.ID > 254 || segIDs[s.ID] {
				add("building %s segment %s: id %d must be unique and 1-254", b.Name, s.Name, s.ID)
			}
			segIDs[s.ID] = true
			if s.Zone == "" || s.Zone == InternetZone {
				add("building %s segment %s: zone must be set and not %q", b.Name, s.Name, InternetZone)
			}
		}
	}
	for _, h := range in.Internet.Hosts {
		claim(h.Name)
		if !in.Internet.Prefix.Contains(h.IP) {
			add("internet host %s: %s is outside %s", h.Name, h.IP, in.Internet.Prefix)
		}
	}
	zones := in.Zones()
	for i, r := range in.Policy {
		if !zones[r.From] || !zones[r.To] {
			add("policy rule %d: unknown zone in %s -> %s", i+1, r.From, r.To)
		}
		if r.From == InternetZone {
			add("policy rule %d: inbound from the internet is not supported (campus is behind NAT)", i+1)
		}
		if len(r.Ports) == 0 {
			add("policy rule %d: no ports (write [any] to allow everything)", i+1)
		}
		for _, p := range r.Ports {
			if _, err := ParsePort(p); err != nil {
				add("policy rule %d: %v", i+1, err)
			}
		}
	}
	if d := in.Detection; d != nil {
		for _, b := range d.IDS {
			if !contains(in.Borders, b) {
				add("detection: ids sensor %q is not a border", b)
			}
		}
		if len(d.IDS) > 0 && d.IDSRules == "" {
			add("detection: ids_rules must name the rule file")
		}
		if d.ScanTargets < 2 || d.ScanWindowS < 1 || d.CooldownS < 0 {
			add("detection: scan_targets >= 2, scan_window_s >= 1 and cooldown_s >= 0 are required")
		}
	}
	for _, q := range in.Quarantine {
		if !in.campusSegment(q) {
			add("quarantine %s: not inside any campus segment", q)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("invalid intent:\n  - %s", strings.Join(errs, "\n  - "))
	}
	return nil
}

// campusSegment reports whether q sits inside one of the campus segments (10.<building>.<segment>.0/24).
func (in *Intent) campusSegment(q netip.Prefix) bool {
	for _, b := range in.Buildings {
		for _, s := range b.Segments {
			seg := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(b.ID), byte(s.ID), 0}), 24)
			if seg.Contains(q.Addr()) && q.Bits() >= seg.Bits() {
				return true
			}
		}
	}
	return false
}

// Quarantined reports whether a is cut off by the quarantine list.
func (in *Intent) Quarantined(a netip.Addr) bool {
	for _, q := range in.Quarantine {
		if q.Contains(a) {
			return true
		}
	}
	return false
}

// Allowed reports whether intent permits traffic from zone a to zone b on port p.
func (in *Intent) Allowed(from, to string, p Port) bool {
	for _, r := range in.Policy {
		if r.From != from || r.To != to {
			continue
		}
		for _, s := range r.Ports {
			rp, _ := ParsePort(s)
			if rp.Any || (rp.Proto == p.Proto && rp.Num == p.Num) {
				return true
			}
		}
	}
	return false
}

// ProbePorts is every port named in the policy plus a canary that no rule allows,
// so a "deny" result is a firewall drop and not just a closed port.
func (in *Intent) ProbePorts() []Port {
	seen := map[string]bool{}
	var out []Port
	add := func(p Port) {
		if !seen[p.String()] {
			seen[p.String()] = true
			out = append(out, p)
		}
	}
	for _, r := range in.Policy {
		for _, s := range r.Ports {
			if p, _ := ParsePort(s); !p.Any {
				add(p)
			}
		}
	}
	add(Port{Proto: "tcp", Num: 22})
	add(Port{Proto: "tcp", Num: 9999})
	return out
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
