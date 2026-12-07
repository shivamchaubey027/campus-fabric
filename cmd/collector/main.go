// collector is the lab's small SIEM: it receives firewall drops from every router (UDP, JSON from ulogd),
// tails each IDS sensor's eve.json, stores every event in one place, runs the detection rules and writes alerts.
//
//	$DATA/events.jsonl   every normalised event (the central log store)
//	$DATA/alerts.jsonl   every alert, including ones muted by a maintenance window (for the audit trail)
//	$DATA/maintenance    optional: "<unix expiry> <reason>"; alerts before expiry are marked suppressed
//	$DATA/ids/<border>/eve.json   written by the Suricata sensors, read here
//
// In production this is Wazuh, Elastic or Splunk; the shape of the pipeline is the same.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shivamchaubey027/campus-fabric/internal/detect"
)

func main() {
	listen := env("LISTEN", ":5140")
	data := env("DATA", "/data")
	cfg := detect.Config{
		ScanTargets: atoi(env("SCAN_TARGETS", "10")),
		ScanWindow:  dur(env("SCAN_WINDOW", "60s")),
		Cooldown:    dur(env("COOLDOWN", "300s")),
	}
	log.SetFlags(0)

	events := make(chan detect.Event, 4096)
	go receiveFirewall(listen, events)
	go tailIDS(filepath.Join(data, "ids"), events)

	evf := mustAppend(filepath.Join(data, "events.jsonl"))
	alf := mustAppend(filepath.Join(data, "alerts.jsonl"))
	d := detect.New(cfg)
	log.Printf("collector: firewall events on udp%s, IDS from %s/ids/*/eve.json; scan = %d targets in %s, cooldown %s",
		listen, data, cfg.ScanTargets, cfg.ScanWindow, cfg.Cooldown)

	mw := &window{path: filepath.Join(data, "maintenance")}
	paused := 0
	for e := range events {
		writeJSON(evf, e) // every event is stored, maintenance or not
		if reason, on := mw.open(time.Now()); on {
			// Rules pause while an authorised scan runs (otherwise its denies would also start every
			// source's cooldown and hide a real scan right after it).
			if paused++; paused == 1 {
				log.Printf("%s rules paused: %s", time.Now().UTC().Format("15:04:05.000"), reason)
			}
			continue
		}
		if paused > 0 {
			log.Printf("%s rules resumed (%d events stored while paused)", time.Now().UTC().Format("15:04:05.000"), paused)
			paused = 0
		}
		for _, a := range d.Observe(e, time.Now().UTC()) {
			writeJSON(alf, a)
			log.Printf("%s ALERT [%s] %s | first seen %s | sensors %s",
				a.Time.Format("15:04:05.000"), a.Severity, a.Summary, a.FirstSeen.Format("15:04:05.000"), strings.Join(a.Sensors, ","))
		}
	}
}

// receiveFirewall reads one JSON record per datagram from the routers' ulogd.
func receiveFirewall(addr string, out chan<- detect.Event) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		log.Fatalf("collector: %v", err)
	}
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			log.Printf("collector: read: %v", err)
			continue
		}
		e, err := detect.ParseFirewall(buf[:n])
		if err != nil {
			log.Printf("collector: bad record from %s: %v", from, err)
			continue
		}
		out <- e
	}
}

// tailIDS follows every sensor's eve.json. Files present at start are read from their end (live events only);
// files that appear later are read from the beginning. A file that shrinks was rotated: start again.
func tailIDS(dir string, out chan<- detect.Event) {
	type state struct {
		off  int64
		rest string
	}
	files := map[string]*state{}
	first := true
	for {
		paths, _ := filepath.Glob(filepath.Join(dir, "*", "eve.json"))
		for _, p := range paths {
			st, ok := files[p]
			fi, err := os.Stat(p)
			if err != nil {
				continue
			}
			if !ok {
				st = &state{}
				if first {
					st.off = fi.Size()
				}
				files[p] = st
			}
			if fi.Size() < st.off {
				st.off, st.rest = 0, ""
			}
			if fi.Size() == st.off {
				continue
			}
			f, err := os.Open(p)
			if err != nil {
				continue
			}
			f.Seek(st.off, io.SeekStart)
			b, _ := io.ReadAll(f)
			f.Close()
			st.off += int64(len(b))
			lines := strings.Split(st.rest+string(b), "\n")
			st.rest = lines[len(lines)-1]
			sensor := "ids-" + filepath.Base(filepath.Dir(p))
			for _, l := range lines[:len(lines)-1] {
				if e, ok, err := detect.ParseEVE([]byte(l), sensor); err == nil && ok {
					out <- e
				}
			}
		}
		first = false
		time.Sleep(250 * time.Millisecond)
	}
}

// window is the maintenance window file, re-read at most once a second: "<unix expiry> <reason>".
// The prober is an authorised scanner; a SOC registers such scans instead of waking someone up for them.
type window struct {
	path   string
	readAt time.Time
	until  int64
	reason string
}

func (w *window) open(now time.Time) (string, bool) {
	if now.Sub(w.readAt) > time.Second {
		w.readAt, w.until, w.reason = now, 0, ""
		if b, err := os.ReadFile(w.path); err == nil {
			exp, reason, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
			w.until, _ = strconv.ParseInt(exp, 10, 64)
			w.reason = reason
		}
	}
	return w.reason, now.Unix() < w.until
}

// mustAppend opens an append-only log file. Writes are unbuffered: every line is on disk before the next.
func mustAppend(path string) *os.File {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Fatalf("collector: %v", err)
	}
	return f
}

func writeJSON(w io.Writer, v any) {
	b, _ := json.Marshal(v)
	w.Write(append(b, '\n'))
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		panic(fmt.Sprintf("bad number %q", s))
	}
	return n
}

func dur(s string) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		panic(fmt.Sprintf("bad duration %q", s))
	}
	return d
}
