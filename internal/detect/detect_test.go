package detect

import (
	"fmt"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)

func deny(src, dst string, port int, at time.Duration) Event {
	return Event{Time: t0.Add(at), Sensor: "hostel", Source: "firewall", Rule: "cf-deny",
		Src: src, Dst: dst, Proto: "tcp", DPort: port}
}

func cfg() Config {
	return Config{ScanTargets: 10, ScanWindow: 60 * time.Second, Cooldown: 5 * time.Minute}
}

func TestScanFiresOnceAtThreshold(t *testing.T) {
	d := New(cfg())
	var alerts []Alert
	for i := 0; i < 30; i++ {
		e := deny("10.20.40.10", fmt.Sprintf("10.30.30.%d", i), 22, time.Duration(i)*100*time.Millisecond)
		alerts = append(alerts, d.Observe(e, e.Time)...)
	}
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts, want exactly 1 (one attack, one alert)", len(alerts))
	}
	a := alerts[0]
	if a.Rule != "internal-scan" || a.Targets != 10 || a.Src != "10.20.40.10" || !a.FirstSeen.Equal(t0) {
		t.Fatalf("unexpected alert %+v", a)
	}
}

func TestRepeatedTargetIsNotAScan(t *testing.T) {
	d := New(cfg())
	for i := 0; i < 50; i++ { // a broken app retrying one blocked port is noise, not recon
		e := deny("10.20.10.10", "10.30.30.10", 3306, time.Duration(i)*time.Second)
		if a := d.Observe(e, e.Time); len(a) > 0 {
			t.Fatalf("one target retried must not alert, got %+v", a)
		}
	}
}

func TestSlowScanEscapesTheWindow(t *testing.T) {
	d := New(cfg())
	for i := 0; i < 20; i++ { // one target every 7 s: never 10 inside 60 s
		e := deny("10.20.40.10", fmt.Sprintf("10.30.30.%d", i), 22, time.Duration(i)*7*time.Second)
		if a := d.Observe(e, e.Time); len(a) > 0 {
			t.Fatalf("low-and-slow scan should evade this rule (known limit), got %+v", a)
		}
	}
}

func TestCooldownThenAlertAgain(t *testing.T) {
	d := New(cfg())
	n := 0
	for round, start := range []time.Duration{0, time.Minute, 10 * time.Minute} {
		for i := 0; i < 10; i++ {
			e := deny("10.20.40.10", fmt.Sprintf("10.30.%d.%d", round, i), 22, start+time.Duration(i)*time.Millisecond)
			n += len(d.Observe(e, e.Time))
		}
	}
	if n != 2 { // round 2 falls inside the 5 min cooldown of round 1
		t.Fatalf("got %d alerts, want 2", n)
	}
}

func TestOSPFOnUserPort(t *testing.T) {
	d := New(cfg())
	e := Event{Time: t0, Sensor: "hostel", Source: "firewall", Rule: "cf-input-deny", Src: "10.20.10.66",
		Dst: "10.20.10.254", Proto: "ospf", In: "seg-students"}
	a := d.Observe(e, t0)
	if len(a) != 1 || a[0].Rule != "routing-protocol-on-user-port" || a[0].Severity != "high" {
		t.Fatalf("got %+v", a)
	}
}

func TestParseFirewall(t *testing.T) {
	rec := `{"timestamp": "2001-09-09T01:46:40.628225", "dvc": "hostel", "oob.prefix": "cf-deny ", "oob.time.sec": 1000000000, "oob.time.usec": 628225, "ip.protocol": 6, "src_port": 35809, "dest_port": 22, "oob.in": "seg-iot", "oob.out": "to-core1", "src_ip": "10.20.40.10", "dest_ip": "10.30.30.10"}`
	e, err := ParseFirewall([]byte(rec))
	if err != nil {
		t.Fatal(err)
	}
	if e.Rule != "cf-deny" || e.Sensor != "hostel" || e.Proto != "tcp" || e.DPort != 22 || e.In != "seg-iot" ||
		e.Time.UnixMicro() != 1000000000628225 {
		t.Fatalf("got %+v", e)
	}
}

func TestParseEVE(t *testing.T) {
	line := `{"timestamp":"2001-09-09T01:46:40.123456+0000","event_type":"alert","src_ip":"10.20.10.10","src_port":41000,"dest_ip":"198.51.100.10","dest_port":80,"proto":"TCP","in_iface":"to-core1","alert":{"signature_id":9000001,"signature":"CF attack tool","severity":1}}`
	e, ok, err := ParseEVE([]byte(line), "ids-border1")
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if e.SID != 9000001 || e.Proto != "tcp" || e.Sev != 1 || e.Sensor != "ids-border1" {
		t.Fatalf("got %+v", e)
	}
	if _, ok, _ := ParseEVE([]byte(`{"event_type":"stats"}`), "x"); ok {
		t.Fatal("stats records are not alerts")
	}
}
