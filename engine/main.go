// windscribe-ctl: Windscribe engine for OpenWrt (NanoPi R2S / aarch64 / musl).
// Original implementation written for Reza (Samdsr0971), based on the public
// Windscribe API behaviour documented by the official open-source desktop
// client (GPL-2.0). No upstream code is copied; protocols are driven through
// the kernel WireGuard module and the system OpenVPN binary.
package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const version = "1.0.0"

var (
	stateDir  = envOr("WS_STATE_DIR", "/etc/windscribe")
	runDir    = envOr("WS_RUN_DIR", "/tmp/windscribe")
	apiBase   = envOr("WS_API_BASE", "https://api.windscribe.com")
	assetBase = envOr("WS_ASSET_BASE", "https://assets.windscribe.com")
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
	os.Exit(1)
}

// ---------- state ----------

type Session struct {
	AuthHash   string `json:"auth_hash"`
	Username   string `json:"username"`
	IsPremium  bool   `json:"is_premium"`
	LocHash    string `json:"loc_hash"`
	TrafficMax int64  `json:"traffic_max"`
	TrafficUse int64  `json:"traffic_used"`
	Expiry     string `json:"premium_expiry_date"`
}

type ConnState struct {
	Protocol   string `json:"protocol"`
	Location   string `json:"location"`
	City       string `json:"city"`
	Endpoint   string `json:"endpoint"`
	Port       int    `json:"port"`
	PrevGW     string `json:"prev_gw"`
	PrevDNS    string `json:"prev_dns"`
	StartedAt  string `json:"started_at"`
	OpenVPNPid int    `json:"openvpn_pid,omitempty"`
	ProxyPid   int    `json:"proxy_pid,omitempty"`
}

func saveJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	return os.WriteFile(path, b, 0600)
}

func loadSession() (*Session, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, "session.json"))
	if err != nil {
		return nil, fmt.Errorf("not logged in")
	}
	var s Session
	if err := json.Unmarshal(b, &s); err != nil || s.AuthHash == "" {
		return nil, fmt.Errorf("session file is damaged, log in again")
	}
	return &s, nil
}

// ---------- API ----------

type apiError struct {
	Code int
	Msg  string
}

func (e *apiError) Error() string { return fmt.Sprintf("Windscribe API error %d: %s", e.Code, e.Msg) }

func apiCall(method, endpoint string, params url.Values, authHash string) (json.RawMessage, error) {
	if params == nil {
		params = url.Values{}
	}
	params.Set("platform", "linux")
	params.Set("app_version", "2.26.9")
	u := apiBase + "/" + endpoint
	var body io.Reader
	if method == http.MethodGet || method == http.MethodDelete {
		u += "?" + params.Encode()
	} else {
		body = strings.NewReader(params.Encode())
	}
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Windscribe/2.26.9 (linux)")
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if authHash != "" {
		req.Header.Set("Authorization", "Bearer "+authHash)
	}
	client := &http.Client{Timeout: 25 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var probe struct {
		ErrorCode    *int            `json:"errorCode"`
		ErrorMessage string          `json:"errorMessage"`
		Data         json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		// ServerConfigs returns a raw OpenVPN template, not JSON.
		return json.RawMessage(raw), nil
	}
	if probe.ErrorCode != nil {
		return nil, &apiError{*probe.ErrorCode, probe.ErrorMessage}
	}
	if probe.Data != nil {
		return probe.Data, nil
	}
	return json.RawMessage(raw), nil
}

// ---------- server list ----------

type Node struct {
	IP       string `json:"ip"`
	IP2      string `json:"ip2"`
	IP3      string `json:"ip3"`
	Hostname string `json:"hostname"`
	Health   int    `json:"health"`
}
type Group struct {
	ID         int    `json:"id"`
	City       string `json:"city"`
	Nick       string `json:"nick"`
	Pro        int    `json:"pro"`
	WGPubkey   string `json:"wg_pubkey"`
	WGEndpoint string `json:"wg_endpoint"`
	OVPNX509   string `json:"ovpn_x509"`
	Nodes      []Node `json:"nodes"`
	Health     int    `json:"health"`
}
type Location struct {
	ID          int     `json:"id"`
	Name        string  `json:"name"`
	CountryCode string  `json:"country_code"`
	PremiumOnly int     `json:"premium_only"`
	Groups      []Group `json:"groups"`
}

func fetchLocations(sess *Session) ([]Location, error) {
	isPro := "0"
	if sess.IsPremium {
		isPro = "1"
	}
	rev := sess.LocHash
	if rev == "" {
		rev = "0"
	}
	u := fmt.Sprintf("%s/serverlist/mob-v2/%s/%s", assetBase, isPro, rev)
	client := &http.Client{Timeout: 25 * time.Second}
	resp, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	var wrap struct {
		Data []Location `json:"data"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil, fmt.Errorf("server list parse: %w", err)
	}
	_ = os.MkdirAll(stateDir, 0700)
	_ = os.WriteFile(filepath.Join(stateDir, "serverlist.json"), raw, 0600)
	return wrap.Data, nil
}

type PortItem struct {
	Heading  string   `json:"heading"`
	Use      string   `json:"use"`
	PortsRaw []string `json:"ports"`
	Ports    []int    `json:"-"`
}

func fetchPortMap(sess *Session) ([]PortItem, error) {
	data, err := apiCall(http.MethodGet, "PortMap", url.Values{"version": {"1"}}, sess.AuthHash)
	if err != nil {
		return nil, err
	}
	var wrap struct {
		PortMap []PortItem `json:"portmap"`
	}
	if err := json.Unmarshal(data, &wrap); err != nil {
		return nil, err
	}
	for i := range wrap.PortMap {
		for _, p := range wrap.PortMap[i].PortsRaw {
			if n, err := strconv.Atoi(p); err == nil {
				wrap.PortMap[i].Ports = append(wrap.PortMap[i].Ports, n)
			}
		}
	}
	return wrap.PortMap, nil
}

func portFor(items []PortItem, heading string, want int) (int, string) {
	for _, it := range items {
		if strings.EqualFold(it.Heading, heading) {
			if want > 0 {
				for _, p := range it.Ports {
					if p == want {
						return want, it.Use
					}
				}
				return 0, it.Use
			}
			if len(it.Ports) > 0 {
				// Prefer 443 when offered: it passes most filters in Iran.
				for _, p := range it.Ports {
					if p == 443 {
						return 443, it.Use
					}
				}
				return it.Ports[0], it.Use
			}
			return 0, it.Use
		}
	}
	return want, "ip"
}

func nodeIP(n Node, use string) string {
	switch use {
	case "ip2":
		if n.IP2 != "" {
			return n.IP2
		}
	case "ip3":
		if n.IP3 != "" {
			return n.IP3
		}
	}
	return n.IP
}

func pickGroup(locs []Location, locQuery, cityQuery string) (*Location, *Group, error) {
	for i := range locs {
		loc := &locs[i]
		if locQuery != "" && !strings.EqualFold(loc.Name, locQuery) &&
			!strings.EqualFold(loc.CountryCode, locQuery) && strconv.Itoa(loc.ID) != locQuery {
			continue
		}
		var best *Group
		for j := range loc.Groups {
			g := &loc.Groups[j]
			if len(g.Nodes) == 0 {
				continue
			}
			if cityQuery != "" && !strings.EqualFold(g.City, cityQuery) {
				continue
			}
			if best == nil || g.Health < best.Health {
				best = g
			}
		}
		if best != nil {
			return loc, best, nil
		}
		if locQuery != "" {
			return nil, nil, fmt.Errorf("location %s has no usable city %q", loc.Name, cityQuery)
		}
	}
	return nil, nil, fmt.Errorf("location %q not found", locQuery)
}

func bestNode(g *Group) Node {
	nodes := append([]Node{}, g.Nodes...)
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Health < nodes[j].Health })
	return nodes[0]
}

// ---------- helpers ----------

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %s", name, strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return nil
}

func runOut(name string, args ...string) string {
	out, _ := exec.Command(name, args...).Output()
	return strings.TrimSpace(string(out))
}

func defaultGateway() string {
	out := runOut("ip", "route", "show", "default")
	fields := strings.Fields(out)
	for i, f := range fields {
		if f == "via" && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	return ""
}

func wgKeypair() (priv, pub string, err error) {
	privPath := filepath.Join(stateDir, "wg_private.key")
	if b, e := os.ReadFile(privPath); e == nil {
		priv = strings.TrimSpace(string(b))
		raw, e2 := base64.StdEncoding.DecodeString(priv)
		if e2 == nil && len(raw) == 32 {
			k, e3 := ecdh.X25519().NewPrivateKey(raw)
			if e3 == nil {
				return priv, base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
			}
		}
	}
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	priv = base64.StdEncoding.EncodeToString(k.Bytes())
	pub = base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(privPath, []byte(priv+"\n"), 0600); err != nil {
		return "", "", err
	}
	return priv, pub, nil
}

// Client address inside the tunnel: network part from the API CIDR, host part
// from the first 4 bytes of SHA256(public key). Same scheme the official
// client uses, reimplemented here.
func hashedAddress(cidr, pubB64 string) (string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", err
	}
	ones, bits := ipnet.Mask.Size()
	keyBytes, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return "", err
	}
	if bits == 32 {
		h := sha256.Sum256(keyBytes)
		hash := binary.BigEndian.Uint32(h[:4])
		base := binary.BigEndian.Uint32(ip.To4())
		hostBits := uint(32 - ones)
		var hostMask uint32
		if hostBits >= 32 {
			hostMask = 0xffffffff
		} else {
			hostMask = (1 << hostBits) - 1
		}
		addr := (base &^ hostMask) | (hash & hostMask)
		out := make(net.IP, 4)
		binary.BigEndian.PutUint32(out, addr)
		return out.String() + "/32", nil
	}
	h := sha256.Sum256(keyBytes)
	addr := make(net.IP, 16)
	copy(addr, ip.To16())
	for i := ones; i < 128; i++ {
		bit := h[(i-ones)/8] >> (7 - uint((i-ones)%8)) & 1
		if bit == 1 {
			addr[i/8] |= 1 << (7 - uint(i%8))
		} else {
			addr[i/8] &^= 1 << (7 - uint(i%8))
		}
	}
	return addr.String() + "/128", nil
}

func deviceID() string {
	p := filepath.Join(stateDir, "device_id")
	if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) > 8 {
		return strings.TrimSpace(string(b))
	}
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	id := fmt.Sprintf("%x-%x-%x-%x-%x", buf[0:4], buf[4:6], buf[6:8], buf[8:10], buf[10:16])
	_ = os.MkdirAll(stateDir, 0700)
	_ = os.WriteFile(p, []byte(id+"\n"), 0600)
	return id
}

// ---------- commands ----------

func cmdLogin(args []string) {
	if len(args) < 2 {
		fail("usage: windscribe-ctl login <username> <password> [2fa_code]")
	}
	params := url.Values{
		"username":        {args[0]},
		"password":        {args[1]},
		"session_type_id": {"3"},
	}
	if len(args) > 2 {
		params.Set("2fa_code", args[2])
	}
	data, err := apiCall(http.MethodPost, "Session", params, "")
	if err != nil {
		if ae, ok := err.(*apiError); ok {
			switch ae.Code {
			case 702:
				fail("wrong username or password")
			case 1340:
				fail("this account needs a 2FA code: windscribe-ctl login <user> <pass> <code>")
			case 1341:
				fail("wrong 2FA code")
			case 707:
				fail("rate limited by Windscribe, try again later")
			}
		}
		fail("%v", err)
	}
	var d struct {
		AuthHash   string  `json:"session_auth_hash"`
		Username   string  `json:"username"`
		IsPremium  int     `json:"is_premium"`
		LocHash    string  `json:"loc_hash"`
		TrafficMax float64 `json:"traffic_max"`
		TrafficUse float64 `json:"traffic_used"`
		Expiry     string  `json:"premium_expiry_date"`
	}
	if err := json.Unmarshal(data, &d); err != nil || d.AuthHash == "" {
		fail("login response not understood")
	}
	sess := Session{AuthHash: d.AuthHash, Username: d.Username, IsPremium: d.IsPremium == 1,
		LocHash: d.LocHash, TrafficMax: int64(d.TrafficMax), TrafficUse: int64(d.TrafficUse), Expiry: d.Expiry}
	if err := saveJSON(filepath.Join(stateDir, "session.json"), sess); err != nil {
		fail("%v", err)
	}
	plan := "free"
	if sess.IsPremium {
		plan = "premium"
	}
	fmt.Printf("logged in as %s (%s)\n", sess.Username, plan)
}

func cmdLocations(args []string) {
	sess, err := loadSession()
	if err != nil {
		fail("%v", err)
	}
	locs, err := fetchLocations(sess)
	if err != nil {
		fail("%v", err)
	}
	if len(args) > 0 && args[0] == "--json" {
		b, _ := json.Marshal(locs)
		fmt.Println(string(b))
		return
	}
	for _, loc := range locs {
		for _, g := range loc.Groups {
			pro := ""
			if g.Pro == 1 {
				pro = " [pro]"
			}
			fmt.Printf("%s / %s (%s)%s health=%d nodes=%d\n", loc.Name, g.City, g.Nick, pro, g.Health, len(g.Nodes))
		}
	}
}

func cmdStatus() {
	sess, err := loadSession()
	out := map[string]any{"version": version, "logged_in": err == nil}
	if err == nil {
		out["username"] = sess.Username
		out["premium"] = sess.IsPremium
		out["traffic_used"] = sess.TrafficUse
		out["traffic_max"] = sess.TrafficMax
	}
	if b, e := os.ReadFile(filepath.Join(runDir, "connection.json")); e == nil {
		var c ConnState
		if json.Unmarshal(b, &c) == nil {
			out["connected"] = true
			out["connection"] = c
			if c.Protocol == "wireguard" {
				out["wg_handshake"] = runOut("wg", "show", "wg-windscribe", "latest-handshakes")
			}
		}
	}
	if _, ok := out["connected"]; !ok {
		out["connected"] = false
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}

func parseFlags(args []string) map[string]string {
	m := map[string]string{}
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "--") && i+1 < len(args) {
			m[strings.TrimPrefix(args[i], "--")] = args[i+1]
			i++
		}
	}
	return m
}

func cmdConnect(args []string) {
	f := parseFlags(args)
	protocol := strings.ToLower(envOr2(f["protocol"], "wireguard"))
	wantPort, _ := strconv.Atoi(f["port"])
	sess, err := loadSession()
	if err != nil {
		fail("%v", err)
	}
	locs, err := fetchLocations(sess)
	if err != nil {
		fail("server list: %v", err)
	}
	loc, group, err := pickGroup(locs, f["location"], f["city"])
	if err != nil {
		fail("%v", err)
	}
	node := bestNode(group)
	ports, _ := fetchPortMap(sess)

	heading := map[string]string{
		"wireguard": "WireGuard", "openvpn-udp": "OpenVPN UDP", "openvpn-tcp": "OpenVPN TCP",
		"stealth": "Stealth", "wstunnel": "WStunnel",
	}[protocol]
	if heading == "" {
		fail("protocol %q not supported (wireguard, openvpn-udp, openvpn-tcp, stealth, wstunnel; ikev2 is not implemented on OpenWrt)", protocol)
	}
	port, use := portFor(ports, heading, wantPort)
	if port == 0 {
		fail("port %d is not offered for %s", wantPort, heading)
	}
	ip := nodeIP(node, use)
	gw := defaultGateway()
	if err := os.MkdirAll(runDir, 0700); err != nil {
		fail("%v", err)
	}
	state := ConnState{Protocol: protocol, Location: loc.Name, City: group.City,
		Endpoint: ip, Port: port, PrevGW: gw, StartedAt: time.Now().Format(time.RFC3339)}

	switch protocol {
	case "wireguard":
		connectWireGuard(sess, group, node, ip, port, gw, &state)
	default:
		connectOpenVPN(sess, group, node, ip, port, protocol, gw, &state)
	}
	if err := saveJSON(filepath.Join(runDir, "connection.json"), state); err != nil {
		fail("%v", err)
	}
	fmt.Printf("connected: %s / %s via %s %s:%d\n", loc.Name, group.City, protocol, ip, port)
}

func envOr2(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func connectWireGuard(sess *Session, group *Group, node Node, ip string, port int, gw string, state *ConnState) {
	priv, pub, err := wgKeypair()
	if err != nil {
		fail("keypair: %v", err)
	}
	data, err := apiCall(http.MethodPost, "WgConfigs/init", url.Values{
		"wg_pubkey": {pub}, "device_id": {deviceID()},
	}, sess.AuthHash)
	if err != nil {
		if ae, ok := err.(*apiError); ok && ae.Code == 1313 {
			// Key slots full: delete oldest and retry once, like the official client offers.
			data, err = apiCall(http.MethodPost, "WgConfigs/init", url.Values{
				"wg_pubkey": {pub}, "device_id": {deviceID()}, "force_init": {"1"},
			}, sess.AuthHash)
		}
		if err != nil {
			fail("WireGuard init: %v", err)
		}
	}
	var d struct {
		Config struct {
			PresharedKey string   `json:"PresharedKey"`
			AllowedIPs   string   `json:"AllowedIPs"`
			HashedCIDR   []string `json:"HashedCIDR"`
		} `json:"config"`
	}
	if err := json.Unmarshal(data, &d); err != nil || len(d.Config.HashedCIDR) == 0 {
		fail("WireGuard init response not understood")
	}
	addr, err := hashedAddress(d.Config.HashedCIDR[0], pub)
	if err != nil {
		fail("client address: %v", err)
	}
	endpoint := ip
	if group.WGEndpoint != "" {
		if ips, e := net.LookupHost(group.WGEndpoint); e == nil && len(ips) > 0 {
			endpoint = ips[0]
		}
	}
	state.Endpoint = endpoint
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = 10.255.255.1\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s:%d\nPersistentKeepalive = 25\n",
		priv, addr, group.WGPubkey, d.Config.PresharedKey, endpoint, port)
	confPath := filepath.Join(runDir, "wg.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0600); err != nil {
		fail("%v", err)
	}
	// Bring the interface up directly; LAN clients follow the default route.
	_ = run("ip", "link", "del", "wg-windscribe")
	if err := run("ip", "link", "add", "wg-windscribe", "type", "wireguard"); err != nil {
		fail("kernel WireGuard unavailable (install kmod-wireguard): %v", err)
	}
	if err := run("wg", "setconf", "wg-windscribe", confPath); err != nil {
		fail("%v", err)
	}
	_ = run("ip", "addr", "add", addr, "dev", "wg-windscribe")
	_ = run("ip", "link", "set", "mtu", "1280", "dev", "wg-windscribe")
	if err := run("ip", "link", "set", "wg-windscribe", "up"); err != nil {
		fail("%v", err)
	}
	if gw != "" {
		_ = run("ip", "route", "add", endpoint+"/32", "via", gw)
	}
	if err := run("ip", "route", "replace", "default", "dev", "wg-windscribe"); err != nil {
		fail("route: %v", err)
	}
	setDNS("10.255.255.1", state)
}

func connectOpenVPN(sess *Session, group *Group, node Node, ip string, port int, protocol, gw string, state *ConnState) {
	tmplRaw, err := apiCall(http.MethodGet, "ServerConfigs", url.Values{"ovpn_version": {"2.6"}}, sess.AuthHash)
	if err != nil {
		fail("OpenVPN template: %v", err)
	}
	credData, err := apiCall(http.MethodGet, "ServerCredentials", url.Values{"type": {"openvpn"}}, sess.AuthHash)
	if err != nil {
		fail("OpenVPN credentials: %v", err)
	}
	var cred struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(credData, &cred); err != nil {
		fail("credentials response not understood")
	}
	user, _ := base64.StdEncoding.DecodeString(cred.Username)
	pass, _ := base64.StdEncoding.DecodeString(cred.Password)
	authPath := filepath.Join(runDir, "ovpn-auth.txt")
	if err := os.WriteFile(authPath, []byte(string(user)+"\n"+string(pass)+"\n"), 0600); err != nil {
		fail("%v", err)
	}

	conf := string(tmplRaw)
	conf += "\nconnect-timeout 30\n"
	remoteIP, remotePort := ip, port
	if protocol == "stealth" || protocol == "wstunnel" {
		localPort := 1195
		proxy := exec.Command(os.Args[0], "proxy", protocol, ip, strconv.Itoa(port), strconv.Itoa(localPort), group.OVPNX509)
		proxy.Stdout, proxy.Stderr = os.Stdout, os.Stderr
		if err := proxy.Start(); err != nil {
			fail("start %s proxy: %v", protocol, err)
		}
		state.ProxyPid = proxy.Process.Pid
		time.Sleep(700 * time.Millisecond)
		if gw != "" {
			_ = run("ip", "route", "add", ip+"/32", "via", gw)
		}
		remoteIP, remotePort = "127.0.0.1", localPort
		conf += fmt.Sprintf("remote %s\nport %d\nproto tcp-client\n", remoteIP, remotePort)
	} else if protocol == "openvpn-udp" {
		conf += fmt.Sprintf("remote %s\nport %d\nproto udp\nmssfix 1280\n", remoteIP, remotePort)
	} else {
		conf += fmt.Sprintf("remote %s\nport %d\nproto tcp-client\n", remoteIP, remotePort)
	}
	if group.OVPNX509 != "" && !strings.ContainsAny(group.OVPNX509, "\r\n") {
		conf += fmt.Sprintf("verify-x509-name %s name\n", group.OVPNX509)
	}
	conf += "auth-user-pass " + authPath + "\n"
	confPath := filepath.Join(runDir, "windscribe.ovpn")
	if err := os.WriteFile(confPath, []byte(conf), 0600); err != nil {
		fail("%v", err)
	}
	pidPath := filepath.Join(runDir, "openvpn.pid")
	if err := run("openvpn", "--config", confPath, "--daemon", "--writepid", pidPath,
		"--log", filepath.Join(runDir, "openvpn.log")); err != nil {
		fail("openvpn: %v (install openvpn-openssl)", err)
	}
	if b, e := os.ReadFile(pidPath); e == nil {
		state.OpenVPNPid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
}

func setDNS(server string, state *ConnState) {
	state.PrevDNS = runOut("uci", "-q", "get", "dhcp.@dnsmasq[0].server")
	_ = run("uci", "set", "dhcp.@dnsmasq[0].noresolv=1")
	_ = run("uci", "-q", "delete", "dhcp.@dnsmasq[0].server")
	_ = run("uci", "add_list", "dhcp.@dnsmasq[0].server="+server)
	_ = run("uci", "commit", "dhcp")
	_ = run("/etc/init.d/dnsmasq", "restart")
}

func cmdDisconnect() {
	b, err := os.ReadFile(filepath.Join(runDir, "connection.json"))
	if err != nil {
		fmt.Println("not connected")
		return
	}
	var c ConnState
	_ = json.Unmarshal(b, &c)
	if c.OpenVPNPid > 0 {
		if p, e := os.FindProcess(c.OpenVPNPid); e == nil {
			_ = p.Signal(os.Interrupt)
		}
	}
	if c.ProxyPid > 0 {
		if p, e := os.FindProcess(c.ProxyPid); e == nil {
			_ = p.Kill()
		}
	}
	_ = run("ip", "link", "del", "wg-windscribe")
	if c.PrevGW != "" {
		_ = run("ip", "route", "replace", "default", "via", c.PrevGW)
		_ = run("ip", "route", "del", c.Endpoint+"/32", "via", c.PrevGW)
	}
	_ = run("uci", "set", "dhcp.@dnsmasq[0].noresolv=0")
	_ = run("uci", "-q", "delete", "dhcp.@dnsmasq[0].server")
	if c.PrevDNS != "" {
		_ = run("uci", "add_list", "dhcp.@dnsmasq[0].server="+c.PrevDNS)
	}
	_ = run("uci", "commit", "dhcp")
	_ = run("/etc/init.d/dnsmasq", "restart")
	_ = os.Remove(filepath.Join(runDir, "connection.json"))
	fmt.Println("disconnected")
}

// ---------- stealth / wstunnel proxy ----------

// Stealth: OpenVPN TCP inside a plain TLS tunnel (Windscribe tunnel type 2).
// WStunnel: OpenVPN TCP inside a WebSocket (wss://host:port/tcp/127.0.0.1/1194).
func cmdProxy(args []string) {
	if len(args) < 4 {
		fail("usage: windscribe-ctl proxy <stealth|wstunnel> <ip> <port> <localport> [sni]")
	}
	kind, ip, port, local := args[0], args[1], args[2], args[3]
	sni := ""
	if len(args) > 4 {
		sni = args[4]
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+local)
	if err != nil {
		fail("proxy listen: %v", err)
	}
	fmt.Printf("%s proxy on 127.0.0.1:%s -> %s:%s\n", kind, local, ip, port)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go proxyConn(c, kind, ip, port, sni)
	}
}

func proxyConn(local net.Conn, kind, ip, port, sni string) {
	defer local.Close()
	tlsConf := &tls.Config{ServerName: sni, InsecureSkipVerify: sni == "", MinVersion: tls.VersionTLS12} //nolint:gosec
	remote, err := tls.Dial("tcp", net.JoinHostPort(ip, port), tlsConf)
	if err != nil && sni != "" {
		// Some nodes present a certificate for a different name; the tunnel
		// itself is still authenticated by OpenVPN's verify-x509-name.
		tlsConf.InsecureSkipVerify = true //nolint:gosec
		remote, err = tls.Dial("tcp", net.JoinHostPort(ip, port), tlsConf)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "proxy dial: %v\n", err)
		return
	}
	defer remote.Close()
	if kind == "wstunnel" {
		if err := wsHandshake(remote, ip+":"+port); err != nil {
			fmt.Fprintf(os.Stderr, "websocket handshake: %v\n", err)
			return
		}
		go wsToTCP(remote, local)
		tcpToWS(local, remote)
		return
	}
	go io.Copy(remote, local)
	io.Copy(local, remote)
}

func wsHandshake(c net.Conn, host string) error {
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	keyB64 := base64.StdEncoding.EncodeToString(key)
	req := fmt.Sprintf("GET /tcp/127.0.0.1/1194 HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", host, keyB64)
	if _, err := c.Write([]byte(req)); err != nil {
		return err
	}
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.Contains(status, "101") {
		return fmt.Errorf("server answered %s", strings.TrimSpace(status))
	}
	accept := ""
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if strings.HasPrefix(strings.ToLower(line), "sec-websocket-accept:") {
			accept = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		}
		if line == "\r\n" {
			break
		}
	}
	h := sha1.Sum([]byte(keyB64 + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if accept != base64.StdEncoding.EncodeToString(h[:]) {
		return fmt.Errorf("bad Sec-WebSocket-Accept")
	}
	if br.Buffered() > 0 {
		// Server should not send frames before we do; ignore the edge case.
		_, _ = br.Discard(br.Buffered())
	}
	return nil
}

func tcpToWS(src net.Conn, dst net.Conn) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if err := wsWriteFrame(dst, buf[:n]); err != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func wsWriteFrame(c net.Conn, payload []byte) error {
	mask := make([]byte, 4)
	_, _ = rand.Read(mask)
	header := []byte{0x82} // FIN + binary
	switch {
	case len(payload) < 126:
		header = append(header, 0x80|byte(len(payload)))
	case len(payload) < 65536:
		header = append(header, 0x80|126, byte(len(payload)>>8), byte(len(payload)))
	default:
		header = append(header, 0x80|127)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(len(payload)))
		header = append(header, b[:]...)
	}
	header = append(header, mask...)
	masked := make([]byte, len(payload))
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := c.Write(header); err != nil {
		return err
	}
	_, err := c.Write(masked)
	return err
}

func wsToTCP(src net.Conn, dst net.Conn) {
	br := bufio.NewReader(src)
	for {
		h := make([]byte, 2)
		if _, err := io.ReadFull(br, h); err != nil {
			return
		}
		opcode := h[0] & 0x0f
		masked := h[1]&0x80 != 0
		length := uint64(h[1] & 0x7f)
		if length == 126 {
			b := make([]byte, 2)
			if _, err := io.ReadFull(br, b); err != nil {
				return
			}
			length = uint64(binary.BigEndian.Uint16(b))
		} else if length == 127 {
			b := make([]byte, 8)
			if _, err := io.ReadFull(br, b); err != nil {
				return
			}
			length = binary.BigEndian.Uint64(b)
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(br, mask[:]); err != nil {
				return
			}
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(br, payload); err != nil {
			return
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
		switch opcode {
		case 0x1, 0x2, 0x0:
			if _, err := dst.Write(payload); err != nil {
				return
			}
		case 0x8:
			return
		case 0x9: // ping -> pong
			_ = wsWriteFrame(src, payload)
		}
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Printf("windscribe-ctl %s — Windscribe engine for OpenWrt\ncommands: login, logout, locations, status, connect, disconnect\n", version)
		return
	}
	switch os.Args[1] {
	case "login":
		cmdLogin(os.Args[2:])
	case "logout":
		_ = os.Remove(filepath.Join(stateDir, "session.json"))
		fmt.Println("logged out")
	case "locations":
		cmdLocations(os.Args[2:])
	case "status":
		cmdStatus()
	case "connect":
		cmdConnect(os.Args[2:])
	case "disconnect":
		cmdDisconnect()
	case "proxy":
		cmdProxy(os.Args[2:])
	case "version":
		fmt.Println(version)
	default:
		fail("unknown command %q", os.Args[1])
	}
}
