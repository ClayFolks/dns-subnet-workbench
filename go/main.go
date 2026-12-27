// Made by Farbod Yekta.
// Local REST API for DNS, Subnet & Firewall Workbench.
// Copyright (c) 2026 ClayFolks
package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
)

type SubnetRequest struct {
	CIDR string `json:"cidr"`
}

type SubnetResponse struct {
	CIDR          string `json:"cidr"`
	Network       string `json:"network"`
	Broadcast     string `json:"broadcast"`
	Netmask       string `json:"netmask"`
	FirstUsable   string `json:"firstUsable"`
	LastUsable    string `json:"lastUsable"`
	UsableHosts   uint64 `json:"usableHosts"`
	Prefix        int    `json:"prefix"`
}

type FirewallRule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Action  string `json:"action"`
	SrcCIDR string `json:"srcCidr"`
	DstCIDR string `json:"dstCidr"`
	Port    int    `json:"port"`
}

type TraceRequest struct {
	Rules  []FirewallRule `json:"rules"`
	SrcIP  string         `json:"srcIp"`
	DstIP  string         `json:"dstIp"`
	Port   int            `json:"dstPort"`
}

type TraceResponse struct {
	Decision    string `json:"decision"`
	MatchedRule string `json:"matchedRule,omitempty"`
	Implicit    bool   `json:"implicitDeny"`
}

type DNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   int    `json:"ttl"`
	Value string `json:"value"`
}

type DNSValidateRequest struct {
	Origin  string      `json:"origin"`
	Records []DNSRecord `json:"records"`
}

func ipToUint32(ip net.IP) uint32 {
	v4 := ip.To4()
	if v4 == nil { return 0 }
	return binary.BigEndian.Uint32(v4)
}

func uint32ToIP(n uint32) string {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, n)
	return net.IP(b).String()
}

func calcSubnet(cidr string) (*SubnetResponse, error) {
	ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil { return nil, err }
	v4 := ip.To4()
	if v4 == nil { return nil, fmt.Errorf("only IPv4 CIDR is supported on /api/v1/subnet") }
	ones, _ := ipNet.Mask.Size()
	mask := uint32(0)
	if ones > 0 { mask = ^uint32(0) << (32 - ones) }
	netInt := ipToUint32(ipNet.IP) & mask
	bcastInt := netInt | ^mask
	total := uint64(1) << (32 - ones)
	var usable uint64
	var first, last uint32
	switch ones {
	case 32:
		usable, first, last = 1, netInt, netInt
	case 31:
		usable, first, last = 2, netInt, bcastInt
	default:
		usable, first, last = total-2, netInt+1, bcastInt-1
	}
	return &SubnetResponse{
		CIDR:        fmt.Sprintf("%s/%d", uint32ToIP(netInt), ones),
		Network:     uint32ToIP(netInt),
		Broadcast:   uint32ToIP(bcastInt),
		Netmask:     uint32ToIP(mask),
		FirstUsable: uint32ToIP(first),
		LastUsable:  uint32ToIP(last),
		UsableHosts: usable,
		Prefix:      ones,
	}, nil
}

func tracePacket(req TraceRequest) (*TraceResponse, error) {
	src := net.ParseIP(strings.TrimSpace(req.SrcIP))
	dst := net.ParseIP(strings.TrimSpace(req.DstIP))
	if src == nil || dst == nil { return nil, fmt.Errorf("invalid srcIp or dstIp") }
	for _, r := range req.Rules {
		_, sNet, err1 := net.ParseCIDR(r.SrcCIDR)
		_, dNet, err2 := net.ParseCIDR(r.DstCIDR)
		if err1 != nil || err2 != nil { continue }
		if sNet.Contains(src) && dNet.Contains(dst) && (r.Port == 0 || r.Port == req.Port) {
			act := strings.ToLower(r.Action)
			if act != "allow" { act = "deny" }
			return &TraceResponse{Decision: act, MatchedRule: r.ID, Implicit: false}, nil
		}
	}
	return &TraceResponse{Decision: "deny", Implicit: true}, nil
}

func validateDNS(req DNSValidateRequest) []string {
	issues := []string{}
	for idx, r := range req.Records {
		t := strings.ToUpper(strings.TrimSpace(r.Type))
		if t == "A" && net.ParseIP(strings.TrimSpace(r.Value)).To4() == nil {
			issues = append(issues, fmt.Sprintf("row %d: invalid IPv4 A record %q", idx+1, r.Value))
		}
		if t == "CNAME" && strings.TrimSpace(r.Name) == "@" {
			issues = append(issues, fmt.Sprintf("row %d: CNAME at zone apex violates RFC 1034", idx+1))
		}
	}
	return issues
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "dns-subnet-workbench"})
	})
	mux.HandleFunc("/api/v1/subnet", func(w http.ResponseWriter, r *http.Request) {
		var req SubnetRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil { writeJSON(w, 400, map[string]string{"error": err.Error()}); return }
		res, err := calcSubnet(req.CIDR)
		if err != nil { writeJSON(w, 400, map[string]string{"error": err.Error()}); return }
		writeJSON(w, 200, res)
	})
	mux.HandleFunc("/api/v1/firewall/trace", func(w http.ResponseWriter, r *http.Request) {
		var req TraceRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil { writeJSON(w, 400, map[string]string{"error": err.Error()}); return }
		res, err := tracePacket(req)
		if err != nil { writeJSON(w, 400, map[string]string{"error": err.Error()}); return }
		writeJSON(w, 200, res)
	})
	mux.HandleFunc("/api/v1/dns/validate", func(w http.ResponseWriter, r *http.Request) {
		var req DNSValidateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil { writeJSON(w, 400, map[string]string{"error": err.Error()}); return }
		issues := validateDNS(req)
		writeJSON(w, 200, map[string]any{"ok": len(issues) == 0, "issues": issues})
	})
	return mux
}

func main() {
	addr := os.Getenv("DSW_ADDR")
	if addr == "" { addr = "127.0.0.1:8088" }
	log.Printf("DNS, Subnet & Firewall Workbench Go API listening on http://%s", addr)
	log.Fatal(http.ListenAndServe(addr, newMux()))
}
