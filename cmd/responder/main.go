// responder runs on every test host.
//
//	responder serve tcp/80 udp/53 ...         answer on each port with the host's name
//	responder probe tcp|udp <ip> <port>        one connection attempt, JSON result, exit 0 if answered
//	responder stream <ip> <port> <interval> <duration>
//	                                           steady UDP stream; reports loss and the longest outage,
//	                                           which is how failover time is measured
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2:])
	case "probe":
		if len(os.Args) != 5 {
			usage()
		}
		os.Exit(probe(os.Args[2], os.Args[3], os.Args[4]))
	case "stream":
		if len(os.Args) != 6 {
			usage()
		}
		stream(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: responder serve <proto/port>... | probe <tcp|udp> <ip> <port> | stream <ip> <port> <interval> <duration>")
	os.Exit(2)
}

func serve(specs []string) {
	name, _ := os.Hostname()
	for _, s := range specs {
		proto, port, ok := strings.Cut(s, "/")
		if !ok {
			continue
		}
		addr := ":" + port
		switch proto {
		case "tcp":
			ln, err := net.Listen("tcp4", addr)
			if err != nil {
				fmt.Fprintln(os.Stderr, "listen", s, err)
				continue
			}
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						continue
					}
					c.Write([]byte(name + "\n"))
					c.Close()
				}
			}()
		case "udp":
			pc, err := net.ListenPacket("udp4", addr)
			if err != nil {
				fmt.Fprintln(os.Stderr, "listen", s, err)
				continue
			}
			go func() {
				buf := make([]byte, 1500)
				for {
					n, from, err := pc.ReadFrom(buf)
					if err != nil {
						continue
					}
					// Echo the payload (stream sequence numbers) followed by our name.
					pc.WriteTo(append(append([]byte{}, buf[:n]...), []byte(" "+name)...), from)
				}
			}()
		}
	}
	fmt.Println("responder:", name, "serving", strings.Join(specs, " "))
	select {}
}

type result struct {
	Proto  string  `json:"proto"`
	Dst    string  `json:"dst"`
	Port   int     `json:"port"`
	Result string  `json:"result"` // answered | refused | timeout | error
	By     string  `json:"by,omitempty"`
	MS     float64 `json:"ms"`
	Err    string  `json:"err,omitempty"`
}

// probe distinguishes "refused" (reached the host, nothing listening) from "timeout" (dropped on the way),
// because only the second one is the firewall.
func probe(proto, dst, port string) int {
	p, _ := strconv.Atoi(port)
	r := result{Proto: proto, Dst: dst, Port: p}
	start := time.Now()
	target := net.JoinHostPort(dst, port)
	switch proto {
	case "tcp":
		c, err := net.DialTimeout("tcp4", target, 1500*time.Millisecond)
		if err != nil {
			r.Result, r.Err = classify(err), err.Error()
			break
		}
		c.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		c.Close()
		r.Result, r.By = "answered", strings.TrimSpace(string(buf[:n]))
	case "udp":
		c, err := net.Dial("udp4", target)
		if err != nil {
			r.Result, r.Err = "error", err.Error()
			break
		}
		c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		c.Write([]byte("probe"))
		buf := make([]byte, 256)
		n, err := c.Read(buf)
		c.Close()
		if err != nil {
			r.Result, r.Err = classify(err), err.Error()
			break
		}
		r.Result, r.By = "answered", strings.TrimPrefix(string(buf[:n]), "probe ")
	default:
		usage()
	}
	r.MS = float64(time.Since(start).Microseconds()) / 1000
	json.NewEncoder(os.Stdout).Encode(r)
	if r.Result == "answered" {
		return 0
	}
	return 1
}

func classify(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	}
	return "error"
}

type streamReport struct {
	Sent          int     `json:"sent"`
	Received      int     `json:"received"`
	LossPct       float64 `json:"loss_pct"`
	LongestGapMS  float64 `json:"longest_gap_ms"` // longest run of lost packets x interval: the outage a user saw
	GapStartedAt  string  `json:"gap_started_at,omitempty"`
	IntervalMS    float64 `json:"interval_ms"`
	DurationS     float64 `json:"duration_s"`
	ReorderedOrDup int    `json:"reordered_or_dup"`
}

func stream(dst, port, interval, duration string) {
	iv, err1 := time.ParseDuration(interval)
	du, err2 := time.ParseDuration(duration)
	if err1 != nil || err2 != nil || iv <= 0 {
		usage()
	}
	c, err := net.Dial("udp4", net.JoinHostPort(dst, port))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	total := int(du / iv)
	got := make([]bool, total)
	sentAt := make([]time.Time, total)
	var mu sync.Mutex
	dups := 0
	go func() {
		buf := make([]byte, 256)
		for {
			n, err := c.Read(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue // ICMP unreachable during a reroute shows up as a read error; keep listening
			}
			f := strings.Fields(string(buf[:n]))
			if len(f) == 0 {
				continue
			}
			seq, err := strconv.Atoi(f[0])
			if err != nil || seq < 0 || seq >= total {
				continue
			}
			mu.Lock()
			if got[seq] {
				dups++
			}
			got[seq] = true
			mu.Unlock()
		}
	}()
	tick := time.NewTicker(iv)
	for i := 0; i < total; i++ {
		<-tick.C
		sentAt[i] = time.Now()
		c.Write([]byte(strconv.Itoa(i)))
	}
	tick.Stop()
	time.Sleep(time.Second) // late replies
	c.Close()

	mu.Lock()
	defer mu.Unlock()
	rep := streamReport{Sent: total, IntervalMS: float64(iv.Microseconds()) / 1000, DurationS: du.Seconds(), ReorderedOrDup: dups}
	run, best, bestStart := 0, 0, -1
	for i, ok := range got {
		if ok {
			rep.Received++
			run = 0
			continue
		}
		run++
		if run > best {
			best, bestStart = run, i-run+1
		}
	}
	rep.LossPct = 100 * float64(total-rep.Received) / float64(total)
	rep.LongestGapMS = float64(best) * rep.IntervalMS
	if bestStart >= 0 {
		rep.GapStartedAt = sentAt[bestStart].UTC().Format(time.RFC3339Nano)
	}
	json.NewEncoder(os.Stdout).Encode(rep)
}
