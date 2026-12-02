// fabricctl is the campus network's control tool.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"text/tabwriter"

	"github.com/shivamchaubey027/campus-fabric/internal/intent"
	"github.com/shivamchaubey027/campus-fabric/internal/plan"
	"github.com/shivamchaubey027/campus-fabric/internal/render"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	intentPath := fs.String("intent", "intent/campus.yaml", "intent file")
	out := fs.String("out", "lab", "output directory for compile")
	fs.Parse(args)

	in, err := intent.Load(*intentPath)
	check(err)
	p, err := plan.Build(in)
	check(err)

	switch cmd {
	case "compile":
		check(compile(p, *out))
	case "plan":
		printPlan(p)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: fabricctl <command> [-intent intent/campus.yaml]
  compile [-out lab]   write router configs, firewall rules and the compose file
  plan                 print every router, link and address the intent produces`)
	os.Exit(2)
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "fabricctl:", err)
		os.Exit(1)
	}
}

func compile(p *plan.Plan, out string) error {
	files := map[string]string{"compose.yml": render.Compose(p)}
	for _, n := range p.Nodes {
		dir := filepath.Join("routers", n.Name)
		files[filepath.Join(dir, "frr.conf")] = render.FRR(p, n)
		files[filepath.Join(dir, "daemons")] = render.Daemons(n)
		files[filepath.Join(dir, "vtysh.conf")] = "service integrated-vtysh-config\n"
		files[filepath.Join(dir, "links.map")] = render.LinksMap(n)
		files[filepath.Join(dir, "nftables.nft")] = render.NFT(p, n)
	}
	for name, body := range files {
		path := filepath.Join(out, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("compiled %d routers, %d hosts, %d networks into %s/\n", len(p.Nodes), len(p.Hosts), len(p.Networks)+1, out)
	return nil
}

func printPlan(p *plan.Plan) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ROUTER\tROLE\tLOOPBACK\tINTERFACE\tADDRESS\tTO")
	for _, n := range p.Nodes {
		for i, f := range n.Ifaces {
			name, role, lo := "", "", ""
			if i == 0 {
				name, role, lo = n.Name, string(n.Role), n.Loopback.String()
			}
			to := f.Peer
			if f.Segment != nil {
				to = f.Segment.Zone + " zone"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", name, role, lo, f.Name, f.Addr, to)
		}
	}
	tw.Flush()
	fmt.Println()
	tw = tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tZONE\tADDRESS\tGATEWAY")
	for _, h := range p.Hosts {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", h.Name, h.Zone, h.Addr, h.Gateway)
	}
	tw.Flush()
}
