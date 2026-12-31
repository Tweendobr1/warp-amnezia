package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

// EndpointResult describes a WARP endpoint that completed a handshake and
// passed a Cloudflare trace request inside the tunnel.
type EndpointResult struct {
	Endpoint    string `json:"endpoint"`
	HandshakeMS int64  `json:"handshake_ms"`
	TraceMS     int64  `json:"trace_ms"`
	Colo        string `json:"colo,omitempty"`
	Loc         string `json:"loc,omitempty"`
	ExitIP      string `json:"exit_ip,omitempty"`
	Warp        string `json:"warp,omitempty"`
}

type ScanResult struct {
	OK        bool             `json:"ok"`
	Stage     string           `json:"stage,omitempty"`
	Error     string           `json:"error,omitempty"`
	Results   []EndpointResult `json:"results,omitempty"`
	Tried     int              `json:"tried"`
	Total     int              `json:"total"`
	ElapsedMS int64            `json:"elapsed_ms"`
}

var primaryPorts = []int{2408, 500, 1701, 4500}

// extendedPorts are additional UDP ports known to be opened by Cloudflare WARP.
var extendedPorts = []int{
	854, 859, 864, 878, 880, 890, 891, 894, 903, 908,
	928, 934, 939, 942, 943, 945, 946, 955, 968, 987,
	988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843,
	2371, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279,
	5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886,
}

// seedIPs are the classic anycast WARP endpoints tried first.
var seedIPs = []string{
	"162.159.192.1",
	"162.159.195.1",
	"188.114.96.1",
	"188.114.97.1",
	"188.114.98.1",
	"188.114.99.1",
}

// knownIPs are additional WARP endpoint addresses seen in the wild.
var knownIPs = []string{
	"162.159.192.11", "162.159.192.14", "162.159.192.21", "162.159.192.24",
	"162.159.192.31", "162.159.192.34", "162.159.192.41", "162.159.192.44",
	"162.159.192.51", "162.159.192.54", "162.159.192.61", "162.159.192.64",
	"162.159.192.71", "162.159.192.74", "162.159.192.81", "162.159.192.84",
	"162.159.192.91", "162.159.192.94", "162.159.192.101", "162.159.192.105",
	"162.159.192.106", "162.159.192.205", "162.159.192.215",
	"162.159.195.2", "162.159.195.6", "162.159.195.7", "162.159.195.11",
	"188.114.96.2", "188.114.97.2", "188.114.98.2", "188.114.99.2",
}

// poolBases are /24 WARP pools used as a wider fallback search.
var poolBases = []string{
	"8.6.112", "8.34.70", "8.34.146", "8.35.211", "8.39.125",
	"8.39.204", "8.39.214", "8.47.69", "162.159.192", "162.159.195",
	"188.114.96", "188.114.97", "188.114.98", "188.114.99",
}

func isIPv4(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Is4()
}

// buildScanCandidates returns an ordered list of endpoint candidates, most
// likely ones first. extraIPs are hosts from the current config / API reply.
func buildScanCandidates(extraIPs []string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(ip string, port int) {
		ep := net.JoinHostPort(ip, strconv.Itoa(port))
		if !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}

	// Tier 0: hosts from the config and the WARP API reply, all primary ports.
	for _, ip := range extraIPs {
		if isIPv4(ip) {
			for _, port := range primaryPorts {
				add(ip, port)
			}
		}
	}
	// Tier 1: classic anycast seed IPs on primary ports.
	for _, ip := range seedIPs {
		for _, port := range primaryPorts {
			add(ip, port)
		}
	}
	// Tier 2: more known endpoints on primary ports.
	for _, ip := range knownIPs {
		for _, port := range primaryPorts {
			add(ip, port)
		}
	}
	// Tier 3: extended WARP ports on the seed IPs (censored networks often
	// block the well-known ports but leave others open).
	for _, ip := range seedIPs {
		for _, port := range extendedPorts {
			add(ip, port)
		}
	}
	// Tier 4: a small sample of every known /24 pool on primary ports.
	for _, base := range poolBases {
		for _, host := range []int{1, 11, 21, 31, 41, 51} {
			ip := fmt.Sprintf("%s.%d", base, host)
			for _, port := range primaryPorts {
				add(ip, port)
			}
		}
	}
	return out
}

type scanTunnel struct {
	dev  *device.Device
	tnet *netstack.Net
}

func (s *scanTunnel) close() {
	if s != nil && s.dev != nil {
		s.dev.Close()
	}
}

func openScanTunnel(c *Conf) (*scanTunnel, error) {
	dnsAddrs := c.DNS
	if len(dnsAddrs) == 0 {
		dnsAddrs = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	tdev, tnet, err := netstack.CreateNetTUN(c.Addresses, dnsAddrs, c.MTU)
	if err != nil {
		return nil, err
	}
	dev := device.NewDevice(tdev, newLiteBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet(buildBaseUAPI(c)); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	return &scanTunnel{dev: dev, tnet: tnet}, nil
}

func probeScanEndpoint(scanCtx context.Context, st *scanTunnel, c *Conf, endpoint string, attempt time.Duration) (EndpointResult, bool) {
	if scanCtx.Err() != nil {
		return EndpointResult{}, false
	}
	hsStart := time.Now()
	if err := st.dev.IpcSet(buildPeerUAPI(c, endpoint, true)); err != nil {
		return EndpointResult{}, false
	}
	attemptCtx, cancel := context.WithTimeout(scanCtx, attempt)
	defer cancel()
	handshake := false
	for {
		if scanCtx.Err() != nil || attemptCtx.Err() != nil {
			break
		}
		if ipc, err := st.dev.IpcGet(); err == nil && hasHandshake(ipc) {
			handshake = true
			break
		}
		select {
		case <-attemptCtx.Done():
		case <-time.After(20 * time.Millisecond):
		}
	}
	if !handshake {
		return EndpointResult{}, false
	}
	hsMS := time.Since(hsStart).Milliseconds()

	traceCtx, tCancel := context.WithTimeout(scanCtx, 3*time.Second)
	defer tCancel()
	t0 := time.Now()
	meta, err := fetchTrace(traceCtx, st.tnet)
	traceMS := time.Since(t0).Milliseconds()
	if err != nil || (meta.Warp != "on" && meta.Warp != "plus") {
		return EndpointResult{}, false
	}
	return EndpointResult{
		Endpoint:    endpoint,
		HandshakeMS: hsMS,
		TraceMS:     traceMS,
		Colo:        meta.Colo,
		Loc:         meta.Loc,
		ExitIP:      meta.IP,
		Warp:        meta.Warp,
	}, true
}

type scanAccumulator struct {
	mu      sync.Mutex
	results []EndpointResult
	tried   int
	openErr error
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	attempt := fs.Duration("attempt", 1600*time.Millisecond, "per-endpoint attempt timeout")
	timeout := fs.Duration("timeout", 12*time.Second, "total scan timeout")
	workers := fs.Int("workers", 24, "number of parallel probes")
	want := fs.Int("want", 4, "stop after this many working endpoints")
	if err := fs.Parse(args); err != nil {
		emit(ScanResult{Stage: "args", Error: err.Error()})
		return 2
	}
	if fs.NArg() != 1 {
		emit(ScanResult{Stage: "args", Error: "expected config path"})
		return 2
	}
	if *attempt < 500*time.Millisecond {
		*attempt = 500 * time.Millisecond
	}
	if *attempt > 5*time.Second {
		*attempt = 5 * time.Second
	}
	if *timeout < 2*time.Second {
		*timeout = 2 * time.Second
	}
	if *timeout > 90*time.Second {
		*timeout = 90 * time.Second
	}
	if *workers < 1 {
		*workers = 1
	}
	if *workers > 48 {
		*workers = 48
	}
	if *want < 1 {
		*want = 1
	}

	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		emit(ScanResult{Stage: "read", Error: err.Error()})
		return 1
	}
	conf, err := parseConf(string(raw))
	if err != nil {
		emit(ScanResult{Stage: "parse", Error: err.Error()})
		return 1
	}

	var extra []string
	for _, p := range conf.Peers {
		if host, _, err := net.SplitHostPort(p.EndpointAddr); err == nil {
			extra = append(extra, host)
		}
	}
	if host := apiEndpointHostFromFile(); host != "" {
		extra = append(extra, host)
	}
	candidates := buildScanCandidates(extra)

	start := time.Now()
	scanCtx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	acc := &scanAccumulator{}
	jobs := make(chan string)
	var wg sync.WaitGroup

	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := openScanTunnel(conf)
			if err != nil {
				acc.mu.Lock()
				if acc.openErr == nil {
					acc.openErr = err
				}
				acc.mu.Unlock()
				return
			}
			defer st.close()
			for ep := range jobs {
				if scanCtx.Err() != nil {
					return
				}
				acc.mu.Lock()
				acc.tried++
				acc.mu.Unlock()
				if res, ok := probeScanEndpoint(scanCtx, st, conf, ep, *attempt); ok {
					acc.mu.Lock()
					acc.results = append(acc.results, res)
					n := len(acc.results)
					acc.mu.Unlock()
					if n >= *want {
						cancel()
						return
					}
				}
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, ep := range candidates {
			select {
			case <-scanCtx.Done():
				return
			case jobs <- ep:
			}
		}
	}()

	wg.Wait()
	// Drain any jobs the feeder might still be blocked on.
	cancel()

	acc.mu.Lock()
	results := append([]EndpointResult(nil), acc.results...)
	tried := acc.tried
	openErr := acc.openErr
	acc.mu.Unlock()

	sort.Slice(results, func(i, j int) bool {
		return results[i].HandshakeMS+results[i].TraceMS < results[j].HandshakeMS+results[j].TraceMS
	})
	out := ScanResult{
		OK:        len(results) > 0,
		Stage:     "done",
		Results:   results,
		Tried:     tried,
		Total:     len(candidates),
		ElapsedMS: time.Since(start).Milliseconds(),
	}
	if len(results) == 0 {
		if openErr != nil {
			out.Stage = "tunnel"
			out.Error = "cannot open probe device: " + openErr.Error()
		} else if errors.Is(scanCtx.Err(), context.DeadlineExceeded) {
			out.Stage = "scan"
			out.Error = fmt.Sprintf("no working WARP endpoint found in %.0fs (%d candidates tried)", time.Since(start).Seconds(), tried)
		} else {
			out.Stage = "scan"
			out.Error = fmt.Sprintf("no working WARP endpoint found (%d candidates tried)", tried)
		}
		emit(out)
		return 1
	}
	emit(out)
	return 0
}

// apiEndpointHostFromFile lets the caller pass extra hosts to prioritize via
// the WARP_PROBE_EXTRA_HOSTS environment variable (comma separated).
func apiEndpointHostFromFile() string {
	return strings.TrimSpace(os.Getenv("WARP_PROBE_EXTRA_HOST"))
}
