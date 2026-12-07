package intent

import (
	"net/netip"
	"strings"
	"testing"
)

func TestQuarantineMustBeOnCampus(t *testing.T) {
	in, err := Load("../../intent/campus.yaml")
	if err != nil {
		t.Fatal(err)
	}
	in.Quarantine = []netip.Prefix{netip.MustParsePrefix("8.8.8.8/32")}
	if err := in.Validate(); err == nil || !strings.Contains(err.Error(), "not inside any campus segment") {
		t.Fatalf("want a quarantine error, got %v", err)
	}
	in.Quarantine = []netip.Prefix{netip.MustParsePrefix("10.20.40.10/32")}
	if err := in.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestIDSMustBeABorder(t *testing.T) {
	in, err := Load("../../intent/campus.yaml")
	if err != nil {
		t.Fatal(err)
	}
	in.Detection.IDS = []string{"core1"}
	if err := in.Validate(); err == nil || !strings.Contains(err.Error(), "is not a border") {
		t.Fatalf("want an ids error, got %v", err)
	}
}
