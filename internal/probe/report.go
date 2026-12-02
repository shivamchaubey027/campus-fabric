package probe

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/shivamchaubey027/campus-fabric/internal/intent"
)

// Cell symbols in the printed matrix.
const (
	symAllowed = "✓" // intent allows, and it was answered by the right host
	symDenied  = "·" // intent denies, and it never reached the host
	symWrong   = "✗" // the network disagrees with the intent
)

// WriteMatrix prints one row per (source, destination) pair and one column per port.
func WriteMatrix(w io.Writer, rs []Result, ports []intent.Port) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	head := []string{"FROM", "TO"}
	for _, p := range ports {
		head = append(head, p.String())
	}
	fmt.Fprintln(tw, strings.Join(head, "\t"))
	for i := 0; i < len(rs); i += len(ports) {
		row := rs[i : i+len(ports)]
		cells := []string{
			fmt.Sprintf("%s (%s)", row[0].Src.Name, row[0].Src.Zone),
			fmt.Sprintf("%s (%s)", row[0].Dst.Name, row[0].Dst.Zone),
		}
		for _, r := range row {
			cells = append(cells, symbol(r))
		}
		fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	tw.Flush()
	fmt.Fprintf(w, "\n%s allowed and answered   %s denied and dropped   %s network disagrees with the intent\n",
		symAllowed, symDenied, symWrong)
}

func symbol(r Result) string {
	switch {
	case !r.OK():
		return symWrong
	case r.Expect:
		return symAllowed
	default:
		return symDenied
	}
}

// jsonResult is one line of the machine-readable report.
type jsonResult struct {
	Src     string  `json:"src"`
	SrcZone string  `json:"src_zone"`
	Dst     string  `json:"dst"`
	DstZone string  `json:"dst_zone"`
	DstIP   string  `json:"dst_ip"`
	Port    string  `json:"port"`
	Expect  string  `json:"expect"` // allow | deny
	Outcome string  `json:"outcome"`
	By      string  `json:"by,omitempty"`
	MS      float64 `json:"ms"`
	OK      bool    `json:"ok"`
	Err     string  `json:"err,omitempty"`
}

// WriteJSON writes every result, one JSON object per line.
func WriteJSON(w io.Writer, rs []Result) error {
	enc := json.NewEncoder(w)
	for _, r := range rs {
		exp := "deny"
		if r.Expect {
			exp = "allow"
		}
		if err := enc.Encode(jsonResult{
			Src: r.Src.Name, SrcZone: r.Src.Zone, Dst: r.Dst.Name, DstZone: r.Dst.Zone,
			DstIP: r.Dst.Addr.Addr().String(), Port: r.Port.String(), Expect: exp,
			Outcome: r.Outcome, By: r.By, MS: r.MS, OK: r.OK(), Err: r.Err,
		}); err != nil {
			return err
		}
	}
	return nil
}
