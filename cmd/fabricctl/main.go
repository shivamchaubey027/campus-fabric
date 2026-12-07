// fabricctl is the campus network's control tool.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/shivamchaubey027/campus-fabric/internal/intent"
	"github.com/shivamchaubey027/campus-fabric/internal/plan"
	"github.com/shivamchaubey027/campus-fabric/internal/probe"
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
	workers := fs.Int("workers", 16, "probe: probes running at the same time")
	jsonOut := fs.String("json", "", "probe: also write every result as JSON lines to this file")
	fs.Parse(args)

	in, err := intent.Load(*intentPath)
	check(err)
	p, err := plan.Build(in)
	check(err)

	switch cmd {
	case "compile":
		// Only compile writes the secret into router configs, so only compile needs to read it.
		check(in.LoadOSPFKey())
		check(compile(p, *out))
	case "plan":
		printPlan(p)
	case "probe":
		os.Exit(runProbe(p, *workers, *jsonOut))
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: fabricctl <command> [-intent intent/campus.yaml]
  compile [-out lab]                write router configs, firewall rules and the compose file
  plan                              print every router, link and address the intent produces
  probe [-workers 16] [-json file]  send real packets from every host to every host on every policy
                                    port, compare with the intent; exit 1 if any cell disagrees`)
	os.Exit(2)
}

// runProbe proves the policy on the running lab and returns the exit code.
func runProbe(p *plan.Plan, workers int, jsonOut string) int {
	cases := probe.Cases(p)
	// Preflight: one probe first, so "docker is not reachable" is one clear message, not 252 mismatches.
	if r := (probe.Docker{Prefix: render.Prefix}).Probe(context.Background(), cases[0]); strings.HasPrefix(r.Err, "docker exec failed") {
		fmt.Fprintln(os.Stderr, "fabricctl probe: cannot run probes inside the lab:", strings.TrimPrefix(r.Err, "docker exec failed: "))
		fmt.Fprintln(os.Stderr, "is the lab up (cd lab && docker compose up -d) and can this shell run docker?")
		return 2
	}
	fmt.Fprintf(os.Stderr, "probing %d cells (%d hosts x %d hosts x %d ports) with %d workers...\n",
		len(cases), len(p.Hosts), len(p.Hosts)-1, len(p.Intent.ProbePorts()), workers)
	start := time.Now()
	results := probe.Run(context.Background(), probe.Docker{Prefix: render.Prefix}, cases, workers,
		func(done, total int) {
			if done%25 == 0 || done == total {
				fmt.Fprintf(os.Stderr, "  %d/%d\n", done, total)
			}
		})
	elapsed := time.Since(start)

	probe.WriteMatrix(os.Stdout, results, p.Intent.ProbePorts())
	s := probe.Summarize(results)
	fmt.Printf("\n%d/%d cells match the intent (%d mismatches) in %.1fs\n",
		s.OK, s.Total, len(s.Mismatches), elapsed.Seconds())
	for _, r := range s.Mismatches {
		fmt.Println("  MISMATCH", probe.Explain(r))
	}
	if jsonOut != "" {
		f, err := os.Create(jsonOut)
		check(err)
		check(probe.WriteJSON(f, results))
		check(f.Close())
		fmt.Println("results written to", jsonOut)
	}
	if len(s.Mismatches) > 0 {
		return 1
	}
	return 0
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
		files[filepath.Join(dir, "ulogd.conf")] = render.ULOGD(p, n)
	}
	if d := p.Intent.Detection; d != nil {
		rules, err := os.ReadFile(d.IDSRules)
		if err != nil && len(d.IDS) > 0 {
			return fmt.Errorf("ids rules: %w", err)
		}
		for _, b := range d.IDS {
			files[filepath.Join("ids", b, "suricata.yaml")] = render.Suricata(p, p.Node(b))
			files[filepath.Join("ids", b, "campus.rules")] = string(rules)
		}
		// Created here, owned by whoever runs compile, so the user can read logs and set a maintenance window
		// even though the containers write as root.
		for _, dir := range append([]string{"logs"}, idsLogDirs(d.IDS)...) {
			if err := os.MkdirAll(filepath.Join(out, dir), 0o755); err != nil {
				return err
			}
		}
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

func idsLogDirs(borders []string) []string {
	var out []string
	for _, b := range borders {
		out = append(out, filepath.Join("logs", "ids", b))
	}
	return out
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
