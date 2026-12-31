package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	regEndpointURL  = "https://api.devices.cloudflare.com/v0a4005/reg"
	cfUserAgent     = "okhttp/3.12.1"
	cfClientVersion = "a-6.11-2223"
)

// AccountResult is the JSON object printed by `warp-probe register`.
type AccountResult struct {
	ID            string `json:"id"`
	Token         string `json:"token"`
	PrivateKey    string `json:"private_key"`
	PublicKey     string `json:"public_key"`
	PeerPublicKey string `json:"peer_public_key"`
	IPv4          string `json:"ipv4"`
	IPv6          string `json:"ipv6"`
	EndpointV4    string `json:"endpoint_v4"`
	EndpointV6    string `json:"endpoint_v6"`
	EndpointHost  string `json:"endpoint_host"`
	Ports         []int  `json:"ports"`
	WarpPlus      bool   `json:"warp_plus"`
	License       string `json:"license"`
	WarpEnabled   bool   `json:"warp_enabled"`
	ClientID      string `json:"client_id"`
	AccountType   string `json:"account_type"`
}

type registerResponse struct {
	OK      bool           `json:"ok"`
	Account *AccountResult `json:"account,omitempty"`
	Stage   string         `json:"stage,omitempty"`
	Error   string         `json:"error,omitempty"`
}

type fullReg struct {
	ID          string `json:"id"`
	Token       string `json:"token"`
	Key         string `json:"key"`
	WarpEnabled bool   `json:"warp_enabled"`
	Account     struct {
		WarpPlus    bool   `json:"warp_plus"`
		License     string `json:"license"`
		AccountType string `json:"account_type"`
	} `json:"account"`
	Config struct {
		ClientID string `json:"client_id"`
		Peers    []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4    string `json:"v4"`
				V6    string `json:"v6"`
				Host  string `json:"host"`
				Ports []int  `json:"ports"`
			} `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

func cmdRegister(args []string) int {
	fs := flag.NewFlagSet("register", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	proxy := fs.String("proxy", "", "HTTP/SOCKS proxy URL for the Cloudflare API")
	timeout := fs.Duration("timeout", 25*time.Second, "registration timeout")
	if err := fs.Parse(args); err != nil {
		emit(registerResponse{Stage: "args", Error: err.Error()})
		return 2
	}
	if *timeout < 5*time.Second {
		*timeout = 5 * time.Second
	}
	if *timeout > 90*time.Second {
		*timeout = 90 * time.Second
	}
	acct, stage, err := registerAccount(*proxy, *timeout)
	if err != nil {
		emit(registerResponse{Stage: stage, Error: err.Error()})
		return 1
	}
	emit(registerResponse{OK: true, Account: acct})
	return 0
}

func generateX25519() (privB64, pubB64 string, err error) {
	var raw [32]byte
	if _, err = rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	raw[0] &= 248
	raw[31] &= 127
	raw[31] |= 64
	key, err := ecdh.X25519().NewPrivateKey(raw[:])
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(raw[:]),
		base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func newAPIClient(proxyRaw string, timeout time.Duration) (*http.Client, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if p := strings.TrimSpace(proxyRaw); p != "" {
		u, err := url.Parse(p)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL: %w", err)
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "socks5", "socks5h":
		default:
			return nil, fmt.Errorf("unsupported proxy scheme %q (use http:// or socks5://)", u.Scheme)
		}
		if u.Host == "" {
			return nil, errors.New("proxy URL has no host")
		}
		tr.Proxy = http.ProxyURL(u)
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

func doCF(ctx context.Context, client *http.Client, method, target, token string, payload any) ([]byte, int, error) {
	buf, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(buf))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", cfUserAgent)
	req.Header.Set("CF-Client-Version", cfClientVersion)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

func snippet(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) > 240 {
		s = s[:240] + "..."
	}
	return s
}

func hostOnly(hostPort string) string {
	if hostPort == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(hostPort)
	if err == nil {
		return host
	}
	return strings.Trim(hostPort, "[]")
}

func registerAccount(proxyRaw string, timeout time.Duration) (*AccountResult, string, error) {
	client, err := newAPIClient(proxyRaw, timeout)
	if err != nil {
		return nil, "args", err
	}
	privB64, pubB64, err := generateX25519()
	if err != nil {
		return nil, "keygen", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	body, status, err := doCF(ctx, client, http.MethodPost, regEndpointURL, "", map[string]any{"key": pubB64})
	if err != nil {
		return nil, "register", fmt.Errorf("Cloudflare API request failed: %w", err)
	}
	if status < 200 || status >= 300 {
		return nil, "register", fmt.Errorf("Cloudflare API HTTP %d: %s", status, snippet(body))
	}
	var reg fullReg
	if err := json.Unmarshal(body, &reg); err != nil {
		return nil, "register", fmt.Errorf("parse registration response: %w", err)
	}
	if reg.ID == "" || reg.Token == "" {
		return nil, "register", errors.New("registration response is missing device id/token")
	}

	patchURL := regEndpointURL + "/" + url.PathEscape(reg.ID)
	pbody, pstatus, err := doCF(ctx, client, http.MethodPatch, patchURL, reg.Token, map[string]any{"warp_enabled": true})
	if err != nil {
		return nil, "enable", fmt.Errorf("enabling WARP failed: %w", err)
	}
	if pstatus < 200 || pstatus >= 300 {
		return nil, "enable", fmt.Errorf("enabling WARP failed: HTTP %d: %s", pstatus, snippet(pbody))
	}
	var patched fullReg
	if err := json.Unmarshal(pbody, &patched); err == nil {
		patched.ID, patched.Token = reg.ID, reg.Token
		if len(patched.Config.Peers) > 0 {
			reg = patched
		}
	}

	if len(reg.Config.Peers) == 0 || reg.Config.Peers[0].PublicKey == "" {
		return nil, "register", errors.New("registration response has no WARP peer")
	}
	peer := reg.Config.Peers[0]
	v4 := reg.Config.Interface.Addresses.V4
	if v4 == "" {
		v4 = "172.16.0.2"
	}
	ports := peer.Endpoint.Ports
	if len(ports) == 0 {
		ports = []int{2408, 500, 1701, 4500}
	}
	return &AccountResult{
		ID:            reg.ID,
		Token:         reg.Token,
		PrivateKey:    privB64,
		PublicKey:     pubB64,
		PeerPublicKey: peer.PublicKey,
		IPv4:          v4,
		IPv6:          reg.Config.Interface.Addresses.V6,
		EndpointV4:    hostOnly(peer.Endpoint.V4),
		EndpointV6:    hostOnly(peer.Endpoint.V6),
		EndpointHost:  peer.Endpoint.Host,
		Ports:         ports,
		WarpPlus:      reg.Account.WarpPlus,
		License:       reg.Account.License,
		WarpEnabled:   reg.WarpEnabled,
		ClientID:      reg.Config.ClientID,
		AccountType:   reg.Account.AccountType,
	}, "", nil
}
