package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// PeerConf is one [Peer] section of an AmneziaWG config, translated to what the
// userspace device needs for a handshake.
type PeerConf struct {
	PublicKeyHex string
	PresharedHex string
	Endpoint     string // original value from the file
	EndpointAddr string // resolved ip:port used for the probe
	AllowedIPs   []netip.Prefix
	Keepalive    int
}

// Conf is a parsed AmneziaWG .conf file.
type Conf struct {
	Addresses  []netip.Addr
	PrivateHex string
	DNS        []netip.Addr
	MTU        int
	ListenPort int

	Jc, Jmin, Jmax int
	S1, S2, S3, S4 int

	H1, H2, H3, H4      string
	I1, I2, I3, I4, I5  string
	HeaderProtectionKey string

	ContentPaddingAddition string
	RekeyAfterTime         string
	RekeyTimeout           string
	RejectAfterTime        string
	KeepaliveTimeout       string
	MaxHandshakeAttempts   string
	RandomTrailers         bool
	DisableCookies         bool

	Peers []PeerConf
}

var numRangeRe = regexp.MustCompile(`^[0-9]{1,10}(-[0-9]{1,10})?$`)

func normalizeKey(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func decodeKey32(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(s)
	}
	if err != nil {
		return nil, errors.New("invalid base64 key")
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("key must be 32 bytes, got %d", len(raw))
	}
	return raw, nil
}

func isZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func parseOnOff(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "on", "true", "yes", "1":
		return true, nil
	case "off", "false", "no", "0", "":
		return false, nil
	}
	return false, fmt.Errorf("expected on/off, got %q", s)
}

func parseNumRange(s string) error {
	if !numRangeRe.MatchString(s) {
		return fmt.Errorf("expected N or N-M, got %q", s)
	}
	parts := strings.SplitN(s, "-", 2)
	lo, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil {
		return errors.New("value out of range")
	}
	if len(parts) == 2 {
		hi, err := strconv.ParseUint(parts[1], 10, 32)
		if err != nil {
			return errors.New("value out of range")
		}
		if hi < lo {
			return errors.New("range end is below range start")
		}
	}
	return nil
}

func parseIntInRange(s string, min, max int) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("expected integer, got %q", s)
	}
	if n < min || n > max {
		return 0, fmt.Errorf("expected %d..%d, got %d", min, max, n)
	}
	return n, nil
}

func parseAddrOrPrefix(s string) (netip.Addr, error) {
	var a netip.Addr
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Addr{}, err
		}
		a = p.Addr()
	} else {
		var err error
		a, err = netip.ParseAddr(s)
		if err != nil {
			return netip.Addr{}, err
		}
	}
	if a.Is4In6() {
		return netip.Addr{}, errors.New("IPv4-mapped IPv6 address is not supported")
	}
	if a.Zone() != "" {
		return netip.Addr{}, errors.New("IPv6 zone is not supported")
	}
	return a, nil
}

func setInterfaceField(c *Conf, key, val string) error {
	switch key {
	case "address":
		for _, part := range strings.Split(val, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			ip, err := parseAddrOrPrefix(part)
			if err != nil {
				return fmt.Errorf("invalid address %q: %w", part, err)
			}
			c.Addresses = append(c.Addresses, ip)
		}
	case "privatekey":
		raw, err := decodeKey32(val)
		if err != nil {
			return err
		}
		c.PrivateHex = hex.EncodeToString(raw)
	case "dns":
		for _, part := range strings.Split(val, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			ip, err := parseAddrOrPrefix(part)
			if err != nil {
				return fmt.Errorf("invalid DNS %q: %w", part, err)
			}
			c.DNS = append(c.DNS, ip)
		}
	case "mtu":
		n, err := parseIntInRange(val, 576, 1500)
		if err != nil {
			return err
		}
		c.MTU = n
	case "listenport":
		n, err := parseIntInRange(val, 0, 65535)
		if err != nil {
			return err
		}
		c.ListenPort = n
	case "jc":
		n, err := parseIntInRange(val, 0, 128)
		if err != nil {
			return err
		}
		c.Jc = n
	case "jmin":
		n, err := parseIntInRange(val, 0, 1280)
		if err != nil {
			return err
		}
		c.Jmin = n
	case "jmax":
		n, err := parseIntInRange(val, 0, 1280)
		if err != nil {
			return err
		}
		c.Jmax = n
	case "s1":
		n, err := parseIntInRange(val, 0, 65535)
		if err != nil {
			return err
		}
		c.S1 = n
	case "s2":
		n, err := parseIntInRange(val, 0, 65535)
		if err != nil {
			return err
		}
		c.S2 = n
	case "s3":
		n, err := parseIntInRange(val, 0, 65535)
		if err != nil {
			return err
		}
		c.S3 = n
	case "s4":
		n, err := parseIntInRange(val, 0, 65535)
		if err != nil {
			return err
		}
		c.S4 = n
	case "h1", "h2", "h3", "h4":
		if err := parseNumRange(val); err != nil {
			return err
		}
		switch key {
		case "h1":
			c.H1 = val
		case "h2":
			c.H2 = val
		case "h3":
			c.H3 = val
		case "h4":
			c.H4 = val
		}
	case "i1", "i2", "i3", "i4", "i5":
		if strings.ContainsAny(val, "\r\n") {
			return errors.New("value must fit on one line")
		}
		switch key {
		case "i1":
			c.I1 = val
		case "i2":
			c.I2 = val
		case "i3":
			c.I3 = val
		case "i4":
			c.I4 = val
		case "i5":
			c.I5 = val
		}
	case "headerprotectionkey":
		if val == "" {
			return nil
		}
		var raw []byte
		if len(val) == 64 {
			if b, err := hex.DecodeString(val); err == nil {
				raw = b
			}
		}
		if raw == nil {
			b, err := decodeKey32(val)
			if err != nil {
				return fmt.Errorf("header protection key: %w", err)
			}
			raw = b
		}
		c.HeaderProtectionKey = hex.EncodeToString(raw)
	case "contentpaddingaddition", "rekeyaftertime", "rekeytimeout", "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts":
		if val == "" {
			return nil
		}
		if err := parseNumRange(val); err != nil {
			return err
		}
		switch key {
		case "contentpaddingaddition":
			c.ContentPaddingAddition = val
		case "rekeyaftertime":
			c.RekeyAfterTime = val
		case "rekeytimeout":
			c.RekeyTimeout = val
		case "rejectaftertime":
			c.RejectAfterTime = val
		case "keepalivetimeout":
			c.KeepaliveTimeout = val
		case "maxhandshakeattempts":
			c.MaxHandshakeAttempts = val
		}
	case "randomtrailers":
		b, err := parseOnOff(val)
		if err != nil {
			return err
		}
		c.RandomTrailers = b
	case "disablecookies":
		b, err := parseOnOff(val)
		if err != nil {
			return err
		}
		c.DisableCookies = b
	default:
		// Unknown keys are tolerated for forward compatibility.
	}
	return nil
}

func setPeerField(p *PeerConf, key, val string) error {
	switch key {
	case "publickey":
		raw, err := decodeKey32(val)
		if err != nil {
			return err
		}
		p.PublicKeyHex = hex.EncodeToString(raw)
	case "presharedkey":
		raw, err := decodeKey32(val)
		if err != nil {
			return err
		}
		if !isZeroBytes(raw) {
			p.PresharedHex = hex.EncodeToString(raw)
		}
	case "endpoint":
		p.Endpoint = val
	case "allowedips":
		for _, part := range strings.Split(val, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			pref, err := netip.ParsePrefix(part)
			if err != nil {
				return fmt.Errorf("invalid AllowedIPs entry %q: %w", part, err)
			}
			if pref.Addr().Is4In6() {
				return errors.New("IPv4-mapped IPv6 in AllowedIPs is not supported")
			}
			p.AllowedIPs = append(p.AllowedIPs, pref.Masked())
		}
	case "persistentkeepalive":
		n, err := parseIntInRange(val, 0, 65535)
		if err != nil {
			return err
		}
		p.Keepalive = n
	}
	return nil
}

func resolveEndpoint(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", fmt.Errorf("invalid Endpoint %q (expected host:port)", raw)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return "", fmt.Errorf("invalid Endpoint port in %q", raw)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4In6() {
			ip = ip.Unmap()
		}
		return netip.AddrPortFrom(ip, uint16(port)).String(), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("cannot resolve Endpoint host %q", host)
	}
	var chosen net.IP
	for _, ip := range ips {
		if v4 := ip.IP.To4(); v4 != nil {
			chosen = v4
			break
		}
	}
	if chosen == nil {
		chosen = ips[0].IP
	}
	addr, ok := netip.AddrFromSlice(chosen)
	if !ok {
		return "", fmt.Errorf("cannot resolve Endpoint host %q", host)
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)).String(), nil
}

func parseConf(text string) (*Conf, error) {
	c := &Conf{MTU: 1280}
	text = strings.TrimPrefix(text, "\ufeff")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	lines := strings.Split(text, "\n")
	section := ""
	for i := 0; i < len(lines); i++ {
		lineNo := i + 1
		line := strings.TrimSpace(lines[i])
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			if !strings.HasSuffix(line, "]") {
				return nil, fmt.Errorf("line %d: malformed section header", lineNo)
			}
			name := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch name {
			case "interface":
				section = "interface"
			case "peer":
				section = "peer"
				c.Peers = append(c.Peers, PeerConf{})
			default:
				return nil, fmt.Errorf("line %d: unsupported section [%s]", lineNo, name)
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("line %d: expected Key = Value", lineNo)
		}
		rawKey := strings.TrimSpace(line[:eq])
		key := normalizeKey(rawKey)
		val := strings.TrimSpace(line[eq+1:])
		if idx := strings.IndexByte(val, '#'); idx >= 0 {
			val = strings.TrimSpace(val[:idx])
		}
		switch section {
		case "":
			return nil, fmt.Errorf("line %d: %s appears outside of a section", lineNo, rawKey)
		case "interface":
			if err := setInterfaceField(c, key, val); err != nil {
				return nil, fmt.Errorf("line %d: %s: %w", lineNo, rawKey, err)
			}
		case "peer":
			if err := setPeerField(&c.Peers[len(c.Peers)-1], key, val); err != nil {
				return nil, fmt.Errorf("line %d: %s: %w", lineNo, rawKey, err)
			}
		}
	}

	if c.PrivateHex == "" {
		return nil, errors.New("missing PrivateKey in [Interface]")
	}
	if len(c.Addresses) == 0 {
		return nil, errors.New("missing Address in [Interface]")
	}
	if c.MTU == 0 {
		c.MTU = 1280
	}
	if len(c.DNS) == 0 {
		c.DNS = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	if c.Jc > 0 && (c.Jmin <= 0 || c.Jmax <= 0 || c.Jmin > c.Jmax) {
		return nil, fmt.Errorf("invalid junk packet range Jmin=%d Jmax=%d", c.Jmin, c.Jmax)
	}
	if len(c.Peers) == 0 {
		return nil, errors.New("missing [Peer] section")
	}
	probeTarget := netip.MustParsePrefix("1.1.1.1/32")
	probeRouted := false
	for i := range c.Peers {
		p := &c.Peers[i]
		if p.PublicKeyHex == "" {
			return nil, fmt.Errorf("peer %d: missing PublicKey", i+1)
		}
		if strings.TrimSpace(p.Endpoint) == "" {
			return nil, fmt.Errorf("peer %d: missing Endpoint", i+1)
		}
		resolved, err := resolveEndpoint(p.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("peer %d: %w", i+1, err)
		}
		p.EndpointAddr = resolved
		if len(p.AllowedIPs) == 0 {
			p.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
		}
		for _, pref := range p.AllowedIPs {
			if pref.Contains(probeTarget.Addr()) {
				probeRouted = true
			}
		}
	}
	if !probeRouted {
		// The probe talks to 1.1.1.1 inside the tunnel. If the config is
		// split-tunneled around it, temporarily route the trace endpoint
		// through the first peer so the WARP egress can still be verified.
		c.Peers[0].AllowedIPs = append(c.Peers[0].AllowedIPs, probeTarget)
	}
	return c, nil
}

// buildBaseUAPI translates the [Interface] section into UAPI options for the
// in-memory AmneziaWG device.
func buildBaseUAPI(c *Conf) string {
	var b strings.Builder
	b.WriteString("private_key=" + c.PrivateHex + "\n")
	if c.ListenPort > 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", c.ListenPort)
	}
	if c.Jc > 0 {
		fmt.Fprintf(&b, "jc=%d\n", c.Jc)
	}
	if c.Jmin > 0 {
		fmt.Fprintf(&b, "jmin=%d\n", c.Jmin)
	}
	if c.Jmax > 0 {
		fmt.Fprintf(&b, "jmax=%d\n", c.Jmax)
	}
	if c.S1 > 0 {
		fmt.Fprintf(&b, "s1=%d\n", c.S1)
	}
	if c.S2 > 0 {
		fmt.Fprintf(&b, "s2=%d\n", c.S2)
	}
	if c.S3 > 0 {
		fmt.Fprintf(&b, "s3=%d\n", c.S3)
	}
	if c.S4 > 0 {
		fmt.Fprintf(&b, "s4=%d\n", c.S4)
	}
	if c.H1 != "" {
		b.WriteString("h1=" + c.H1 + "\n")
	}
	if c.H2 != "" {
		b.WriteString("h2=" + c.H2 + "\n")
	}
	if c.H3 != "" {
		b.WriteString("h3=" + c.H3 + "\n")
	}
	if c.H4 != "" {
		b.WriteString("h4=" + c.H4 + "\n")
	}
	for i, v := range []string{c.I1, c.I2, c.I3, c.I4, c.I5} {
		if v != "" {
			fmt.Fprintf(&b, "i%d=%s\n", i+1, v)
		}
	}
	if c.HeaderProtectionKey != "" {
		b.WriteString("header_protection_key=" + c.HeaderProtectionKey + "\n")
	}
	if c.ContentPaddingAddition != "" {
		b.WriteString("content_padding_addition=" + c.ContentPaddingAddition + "\n")
	}
	if c.RekeyAfterTime != "" {
		b.WriteString("rekey_after_time=" + c.RekeyAfterTime + "\n")
	}
	if c.RekeyTimeout != "" {
		b.WriteString("rekey_timeout=" + c.RekeyTimeout + "\n")
	}
	if c.RejectAfterTime != "" {
		b.WriteString("reject_after_time=" + c.RejectAfterTime + "\n")
	}
	if c.KeepaliveTimeout != "" {
		b.WriteString("keepalive_timeout=" + c.KeepaliveTimeout + "\n")
	}
	if c.MaxHandshakeAttempts != "" {
		b.WriteString("max_handshake_attempts=" + c.MaxHandshakeAttempts + "\n")
	}
	if c.RandomTrailers {
		b.WriteString("random_trailers=true\n")
	}
	if c.DisableCookies {
		b.WriteString("disable_cookies=true\n")
	}
	return b.String()
}

// buildPeerUAPI translates the config's peers into UAPI options, forcing the
// endpoint to endpointOverride (used by endpoint scanning).
func buildPeerUAPI(c *Conf, endpointOverride string, forceFullRoute bool) string {
	var p strings.Builder
	p.WriteString("replace_peers=true\n")
	for _, peer := range c.Peers {
		p.WriteString("public_key=" + peer.PublicKeyHex + "\n")
		if peer.PresharedHex != "" {
			p.WriteString("preshared_key=" + peer.PresharedHex + "\n")
		}
		ep := peer.EndpointAddr
		if endpointOverride != "" {
			ep = endpointOverride
		}
		p.WriteString("endpoint=" + ep + "\n")
		routes := peer.AllowedIPs
		if forceFullRoute {
			routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
		}
		for _, pref := range routes {
			p.WriteString("allowed_ip=" + pref.String() + "\n")
		}
		// A non-zero keepalive makes the device send an immediate handshake
		// initiation as soon as the peer is configured.
		ka := peer.Keepalive
		if ka <= 0 {
			ka = 25
		}
		fmt.Fprintf(&p, "persistent_keepalive_interval=%d\n", ka)
	}
	return p.String()
}

// buildUAPI returns the interface and peer payloads for a config probe.
func buildUAPI(c *Conf) (string, string) {
	return buildBaseUAPI(c), buildPeerUAPI(c, "", false)
}

// detectAWG returns a best-effort label of the AmneziaWG generation used by a config.
func detectAWG(c *Conf) string {
	if c.RandomTrailers || c.DisableCookies || c.HeaderProtectionKey != "" {
		return "3.1"
	}
	if c.ContentPaddingAddition != "" || c.RekeyAfterTime != "" || c.RekeyTimeout != "" ||
		c.RejectAfterTime != "" || c.KeepaliveTimeout != "" || c.MaxHandshakeAttempts != "" {
		return "3.0"
	}
	if c.S3 > 0 || c.S4 > 0 {
		return "2.0"
	}
	return "1.5"
}
