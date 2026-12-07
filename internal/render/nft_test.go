package render

import (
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

// Containment must also cut connections that are already open, so the quarantine drops have to come before
// "ct state established,related accept" in the forward chain.
func TestQuarantineBeforeEstablished(t *testing.T) {
	p := loadPlan(t)
	p.Intent.Quarantine = []netip.Prefix{netip.MustParsePrefix("10.20.40.10/32")}
	nft := NFT(p, p.Node("hostel"))
	fwd := nft[strings.Index(nft, "chain forward"):]
	q, est := strings.Index(fwd, "ip saddr @quarantine"), strings.Index(fwd, "ct state established,related accept")
	if q < 0 || est < 0 || q > est {
		t.Fatalf("quarantine drop (at %d) must precede established accept (at %d):\n%s", q, est, fwd)
	}
}

// With detection on, every drop is logged to the NFLOG group (rate-limited) before it is dropped.
func TestDropsAreLogged(t *testing.T) {
	p := loadPlan(t)
	nft := NFT(p, p.Node("hostel"))
	for _, tag := range []string{"cf-deny", "cf-input-deny", "cf-infra-deny"} {
		if !strings.Contains(nft, `log prefix "`+tag+` " group 1`) {
			t.Errorf("no NFLOG rule for %s", tag)
		}
	}
	if ULOGD(p, p.Node("core1")) != "" {
		t.Error("core routers filter nothing, so they ship nothing")
	}
}
