package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

// ProbeResult is the JSON object printed by `warp-probe check`.
type ProbeResult struct {
	OK          bool   `json:"ok"`
	Stage       string `json:"stage"`
	Error       string `json:"error,omitempty"`
	Endpoint    string `json:"endpoint,omitempty"`
	AWG         string `json:"awg,omitempty"`
	HandshakeMS int64  `json:"handshake_ms,omitempty"`
	TraceMS     int64  `json:"trace_ms,omitempty"`
	TotalMS     int64  `json:"total_ms,omitempty"`
	ExitIP      string `json:"exit_ip,omitempty"`
	Colo        string `json:"colo,omitempty"`
	Loc         string `json:"loc,omitempty"`
	Warp        string `json:"warp,omitempty"`
	TxBytes     int64  `json:"tx_bytes,omitempty"`
	RxBytes     int64  `json:"rx_bytes,omitempty"`
}

type traceMeta struct {
	IP   string
	Colo string
	Loc  string
	Warp string
}

func runProbe(c *Conf, timeout time.Duration) ProbeResult {
	res := ProbeResult{AWG: detectAWG(c)}
	if len(c.Peers) > 0 {
		res.Endpoint = c.Peers[0].EndpointAddr
	}
	start := time.Now()
	fail := func(stage, msg string) ProbeResult {
		res.OK = false
		res.Stage = stage
		res.Error = msg
		res.TotalMS = time.Since(start).Milliseconds()
		return res
	}

	dnsAddrs := c.DNS
	if len(dnsAddrs) == 0 {
		dnsAddrs = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	tdev, tnet, err := netstack.CreateNetTUN(c.Addresses, dnsAddrs, c.MTU)
	if err != nil {
		return fail("tunnel", "create netstack device: "+err.Error())
	}
	bind := newLiteBind()
	dev := device.NewDevice(tdev, bind, device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()

	baseUAPI, peersUAPI := buildUAPI(c)
	if err := dev.IpcSet(baseUAPI); err != nil {
		return fail("config", "apply interface options: "+err.Error())
	}
	if err := dev.Up(); err != nil {
		return fail("config", "bring device up: "+err.Error())
	}

	hsStart := time.Now()
	if err := dev.IpcSet(peersUAPI); err != nil {
		return fail("config", "apply peer options: "+err.Error())
	}

	handshakeDeadline := start.Add(timeout * 65 / 100)
	lastIPC := ""
	handshaked := false
	for {
		if ipc, err := dev.IpcGet(); err == nil {
			lastIPC = ipc
			if hasHandshake(ipc) {
				handshaked = true
				break
			}
		}
		if time.Now().After(handshakeDeadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !handshaked {
		return fail("handshake", fmt.Sprintf("no handshake reply from %s within %.1fs", res.Endpoint, time.Since(hsStart).Seconds()))
	}
	res.HandshakeMS = time.Since(hsStart).Milliseconds()

	remaining := timeout - time.Since(start)
	if remaining < 900*time.Millisecond {
		remaining = 900 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), remaining)
	defer cancel()

	t0 := time.Now()
	meta, err := fetchTrace(ctx, tnet)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return fail("trace", "Cloudflare trace request timed out inside the tunnel")
		}
		return fail("trace", "Cloudflare trace request failed: "+err.Error())
	}
	res.TraceMS = time.Since(t0).Milliseconds()
	res.ExitIP = meta.IP
	res.Colo = meta.Colo
	res.Loc = meta.Loc
	res.Warp = meta.Warp

	res.TotalMS = time.Since(start).Milliseconds()
	if ipc, err := dev.IpcGet(); err == nil {
		lastIPC = ipc
	}
	res.TxBytes, res.RxBytes = parseByteCounters(lastIPC)

	if meta.Warp != "on" && meta.Warp != "plus" {
		return fail("warp", fmt.Sprintf("tunnel is up but WARP is not active (warp=%s)", meta.Warp))
	}
	res.OK = true
	res.Stage = "done"
	return res
}

func hasHandshake(ipc string) bool {
	const key = "last_handshake_time_sec="
	idx := strings.Index(ipc, key)
	if idx < 0 {
		return false
	}
	rest := ipc[idx+len(key):]
	if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
		rest = rest[:nl]
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64)
	return err == nil && sec > 0
}

func parseByteCounters(ipc string) (tx, rx int64) {
	for _, line := range strings.Split(ipc, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "tx_bytes":
			if tx == 0 {
				if n, err := strconv.ParseInt(v, 10, 64); err == nil {
					tx = n
				}
			}
		case "rx_bytes":
			if rx == 0 {
				if n, err := strconv.ParseInt(v, 10, 64); err == nil {
					rx = n
				}
			}
		}
	}
	return tx, rx
}

func fetchTrace(ctx context.Context, tnet *netstack.Net) (traceMeta, error) {
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			// Pin the trace endpoint so no DNS resolution is needed inside the tunnel.
			return tnet.DialContext(dctx, "tcp4", "1.1.1.1:443")
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://1.1.1.1/cdn-cgi/trace", nil)
	if err != nil {
		return traceMeta{}, err
	}
	req.Header.Set("User-Agent", "warp-probe/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return traceMeta{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
	if err != nil {
		return traceMeta{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return traceMeta{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if len(body) > 8192 {
		return traceMeta{}, errors.New("oversized trace response")
	}
	var meta traceMeta
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			meta.IP = strings.TrimSpace(v)
		case "colo":
			meta.Colo = strings.TrimSpace(v)
		case "loc":
			meta.Loc = strings.TrimSpace(v)
		case "warp":
			meta.Warp = strings.TrimSpace(v)
		}
	}
	if ip, err := netip.ParseAddr(meta.IP); err != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" {
		return traceMeta{}, errors.New("trace response has no valid exit IP")
	}
	if len(meta.Colo) != 3 {
		return traceMeta{}, errors.New("trace response has no valid colo")
	}
	if meta.Warp == "" {
		meta.Warp = "unknown"
	}
	return meta, nil
}
