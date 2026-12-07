// Package plan turns the intent into a concrete network: every router, link, address and interface name.
// It is deterministic: the same intent always gives the same addresses, so a diff of the output is a diff of the network.
package plan

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/shivamchaubey027/campus-fabric/internal/intent"
)

type Role string

const (
	RoleISP      Role = "isp"
	RoleBorder   Role = "border"
	RoleCore     Role = "core"
	RoleBuilding Role = "building"
	RoleHost     Role = "host"
)

type IfKind string

const (
	KindP2P      IfKind = "p2p"      // campus-internal routed link, runs OSPF
	KindExternal IfKind = "external" // border <-> ISP, runs eBGP
	KindSegment  IfKind = "segment"  // building router <-> user segment
	KindInternet IfKind = "internet" // shared LAN in "the internet"
	KindMgmt     IfKind = "mgmt"     // out-of-band management, never routed
)

type Node struct {
	Name     string
	Role     Role
	ASN      uint32
	Loopback netip.Addr
	MgmtIP   netip.Addr
	Ifaces   []*Iface
	Building *intent.Building // building routers only
	Index    int              // position among nodes of the same role
}

type Iface struct {
	Name    string       // name inside the container, e.g. to-core1
	Addr    netip.Prefix // address with the network's prefix length
	Kind    IfKind
	Network *Network
	Peer    string // p2p/external: the router on the other end
	Segment *SegmentPlan
}

type Network struct {
	Name    string
	Prefix  netip.Prefix
	Gateway netip.Addr // Docker's bridge address, never used for routing
	Kind    IfKind
}

type SegmentPlan struct {
	Building string
	Name     string
	Zone     string
	Prefix   netip.Prefix
	RouterIP netip.Addr
	Router   string
}

type Host struct {
	Name    string
	Zone    string
	Addr    netip.Prefix
	Gateway netip.Addr
	Network *Network
	Segment *SegmentPlan // nil for internet hosts
}

type Plan struct {
	Intent   *intent.Intent
	Nodes    []*Node // routers in a stable order
	byName   map[string]*Node
	Networks []*Network
	Segments []*SegmentPlan
	Hosts    []*Host
	Mgmt     *Network
	// CollectorIP is where every router ships its firewall drops: on the management network, which users
	// cannot reach, so a compromised laptop cannot flood or tamper with the log stream.
	CollectorIP netip.Addr
}

func (p *Plan) Node(name string) *Node { return p.byName[name] }

var (
	externalPool = netip.MustParsePrefix("100.64.0.0/16")
	ispLoopbacks = netip.MustParsePrefix("100.127.0.0/24")
	mgmtPrefix   = netip.MustParsePrefix("172.31.0.0/24")
)

func Build(in *intent.Intent) (*Plan, error) {
	if len(in.Borders) > 2 {
		return nil, fmt.Errorf("at most 2 borders: the public prefix is split in halves, one per border")
	}
	p := &Plan{Intent: in, byName: map[string]*Node{}}
	p.Mgmt = &Network{Name: "mgmt", Prefix: mgmtPrefix, Gateway: nth(mgmtPrefix, 1), Kind: KindMgmt}
	p.CollectorIP = nth(mgmtPrefix, 5)

	addNode := func(n *Node) {
		p.Nodes = append(p.Nodes, n)
		p.byName[n.Name] = n
	}
	campusIdx := 0
	nextLoopback := func() netip.Addr {
		campusIdx++
		return nth(in.Campus.Loopbacks, campusIdx)
	}
	for i, u := range in.Upstreams {
		addNode(&Node{Name: u.Name, Role: RoleISP, ASN: u.ASN, Loopback: nth(ispLoopbacks, i+1), Index: i})
	}
	for i, b := range in.Borders {
		addNode(&Node{Name: b, Role: RoleBorder, ASN: in.Campus.ASN, Loopback: nextLoopback(), Index: i})
	}
	for i, c := range in.Core {
		addNode(&Node{Name: c, Role: RoleCore, ASN: in.Campus.ASN, Loopback: nextLoopback(), Index: i})
	}
	for i := range in.Buildings {
		b := &in.Buildings[i]
		addNode(&Node{Name: b.Name, Role: RoleBuilding, ASN: in.Campus.ASN, Loopback: nextLoopback(), Building: b, Index: i})
	}
	for i, n := range p.Nodes {
		n.MgmtIP = nth(mgmtPrefix, 10+i)
	}

	// Point-to-point links, in a fixed order so addresses never move.
	linkNo, poolNo := 0, map[IfKind]int{}
	link := func(a, b string, kind IfKind) error {
		linkNo++
		poolNo[kind]++
		pool := in.Campus.Links
		if kind == KindExternal {
			pool = externalPool
		}
		pfx, err := subnet29(pool, poolNo[kind])
		if err != nil {
			return err
		}
		net := &Network{Name: fmt.Sprintf("l%02d-%s-%s", linkNo, a, b), Prefix: pfx, Gateway: nth(pfx, 1), Kind: kind}
		p.Networks = append(p.Networks, net)
		na, nb := p.byName[a], p.byName[b]
		na.Ifaces = append(na.Ifaces, &Iface{Name: "to-" + b, Addr: netip.PrefixFrom(nth(pfx, 2), 29), Kind: kind, Network: net, Peer: b})
		nb.Ifaces = append(nb.Ifaces, &Iface{Name: "to-" + a, Addr: netip.PrefixFrom(nth(pfx, 3), 29), Kind: kind, Network: net, Peer: a})
		return nil
	}
	var errs []error
	try := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	for _, u := range in.Upstreams {
		try(link(u.Border, u.Name, KindExternal))
	}
	for i := range in.Borders {
		for j := i + 1; j < len(in.Borders); j++ {
			try(link(in.Borders[i], in.Borders[j], KindP2P))
		}
	}
	for _, b := range in.Borders {
		for _, c := range in.Core {
			try(link(b, c, KindP2P))
		}
	}
	for i := range in.Core {
		for j := i + 1; j < len(in.Core); j++ {
			try(link(in.Core[i], in.Core[j], KindP2P))
		}
	}
	for _, b := range in.Buildings {
		for _, c := range in.Core {
			try(link(b.Name, c, KindP2P))
		}
	}
	if len(errs) > 0 {
		return nil, errs[0]
	}

	// The internet: one shared LAN with the ISPs and the internet hosts on it.
	inet := &Network{Name: "internet", Prefix: in.Internet.Prefix, Gateway: nth(in.Internet.Prefix, 1), Kind: KindInternet}
	p.Networks = append(p.Networks, inet)
	for i, u := range in.Upstreams {
		n := p.byName[u.Name]
		n.Ifaces = append(n.Ifaces, &Iface{Name: "inet", Addr: netip.PrefixFrom(nth(in.Internet.Prefix, 2+i), in.Internet.Prefix.Bits()), Kind: KindInternet, Network: inet})
	}
	for _, h := range in.Internet.Hosts {
		gw := p.byName[h.Gateway]
		if gw == nil || gw.Role != RoleISP {
			return nil, fmt.Errorf("internet host %s: gateway %q is not an ISP", h.Name, h.Gateway)
		}
		p.Hosts = append(p.Hosts, &Host{Name: h.Name, Zone: intent.InternetZone, Addr: netip.PrefixFrom(h.IP, in.Internet.Prefix.Bits()), Gateway: ifaceOn(gw, inet).Addr.Addr(), Network: inet})
	}

	// User segments: 10.<building>.<segment>.0/24, router .254, one test host at .10.
	for _, b := range in.Buildings {
		r := p.byName[b.Name]
		for _, s := range b.Segments {
			pfx := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(b.ID), byte(s.ID), 0}), 24)
			seg := &SegmentPlan{Building: b.Name, Name: s.Name, Zone: s.Zone, Prefix: pfx, RouterIP: nth(pfx, 254), Router: b.Name}
			p.Segments = append(p.Segments, seg)
			net := &Network{Name: fmt.Sprintf("seg-%s-%s", b.Name, s.Name), Prefix: pfx, Gateway: nth(pfx, 1), Kind: KindSegment}
			p.Networks = append(p.Networks, net)
			r.Ifaces = append(r.Ifaces, &Iface{Name: "seg-" + s.Name, Addr: netip.PrefixFrom(seg.RouterIP, 24), Kind: KindSegment, Network: net, Segment: seg})
			p.Hosts = append(p.Hosts, &Host{Name: b.Name + "-" + s.Name, Zone: s.Zone, Addr: netip.PrefixFrom(nth(pfx, 10), 24), Gateway: seg.RouterIP, Network: net, Segment: seg})
		}
	}
	for _, n := range p.Nodes {
		for _, f := range n.Ifaces {
			if len(f.Name) > 15 {
				return nil, fmt.Errorf("%s: interface name %q is longer than Linux's 15 characters", n.Name, f.Name)
			}
		}
	}
	sort.SliceStable(p.Segments, func(i, j int) bool { return p.Segments[i].Prefix.Addr().Less(p.Segments[j].Prefix.Addr()) })
	return p, nil
}

// ZoneOf maps an address to its zone: a campus segment's zone, or "internet" for anything else.
func (p *Plan) ZoneOf(a netip.Addr) string {
	for _, s := range p.Segments {
		if s.Prefix.Contains(a) {
			return s.Zone
		}
	}
	return intent.InternetZone
}

func (p *Plan) Upstream(border string) *intent.Upstream {
	for i := range p.Intent.Upstreams {
		if p.Intent.Upstreams[i].Border == border {
			return &p.Intent.Upstreams[i]
		}
	}
	return nil
}

// BorderHalf is the /25 of the public prefix that a border announces and NATs to,
// so return traffic for a flow comes back to the border that holds its NAT state.
func (p *Plan) BorderHalf(n *Node) netip.Prefix {
	pub := p.Intent.Campus.PublicPrefix
	bits := pub.Bits() + 1
	base := pub.Addr().As4()
	size := 1 << (32 - bits)
	off := n.Index * size
	base[3] += byte(off & 0xff)
	base[2] += byte(off >> 8)
	return netip.PrefixFrom(netip.AddrFrom4(base), bits)
}

// NATAddr is the first usable address of the border's half.
func (p *Plan) NATAddr(n *Node) netip.Addr { return p.BorderHalf(n).Addr().Next() }

func ifaceOn(n *Node, net *Network) *Iface {
	for _, f := range n.Ifaces {
		if f.Network == net {
			return f
		}
	}
	return nil
}

func nth(pfx netip.Prefix, n int) netip.Addr {
	a := pfx.Masked().Addr()
	for i := 0; i < n; i++ {
		a = a.Next()
	}
	return a
}

func subnet29(pool netip.Prefix, n int) (netip.Prefix, error) {
	if pool.Bits() > 29 {
		return netip.Prefix{}, fmt.Errorf("pool %s too small", pool)
	}
	if n >= 1<<(29-pool.Bits()) {
		return netip.Prefix{}, fmt.Errorf("pool %s exhausted at link %d", pool, n)
	}
	b := pool.Masked().Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v += uint32(n) * 8
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), 29), nil
}
