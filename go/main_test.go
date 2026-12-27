// Made by Farbod Yekta.
package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSubnetEndpoint(t *testing.T) {
	mux := newMux()
	body := bytes.NewBufferString(`{"cidr":"10.20.4.55/24"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/subnet", body)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 { t.Fatalf("expected 200, got %d", rec.Code) }
	var out SubnetResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil { t.Fatal(err) }
	if out.Network != "10.20.4.0" || out.UsableHosts != 254 {
		t.Fatalf("unexpected subnet response: %+v", out)
	}
}

func TestFirewallTraceEndpoint(t *testing.T) {
	mux := newMux()
	payload := TraceRequest{
		Rules: []FirewallRule{
			{ID: "R1", Name: "Allow Postgres", Action: "allow", SrcCIDR: "10.20.4.0/24", DstCIDR: "10.20.8.15/32", Port: 5432},
		},
		SrcIP: "10.20.4.22", DstIP: "10.20.8.15", Port: 5432,
	}
	b, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/firewall/trace", bytes.NewReader(b))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 { t.Fatalf("expected 200, got %d", rec.Code) }
	var out TraceResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Decision != "allow" || out.MatchedRule != "R1" {
		t.Fatalf("unexpected trace response: %+v", out)
	}
}

func TestDNSValidateEndpoint(t *testing.T) {
	mux := newMux()
	payload := DNSValidateRequest{
		Origin: "example.com",
		Records: []DNSRecord{
			{Name: "@", Type: "CNAME", TTL: 300, Value: "cdn.example.net."},
			{Name: "web", Type: "A", TTL: 300, Value: "999.1.1.1"},
		},
	}
	b, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/validate", bytes.NewReader(b))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 { t.Fatalf("expected 200, got %d", rec.Code) }
	var out struct {
		OK     bool     `json:"ok"`
		Issues []string `json:"issues"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.OK || len(out.Issues) != 2 {
		t.Fatalf("expected 2 issues, got %+v", out)
	}
}
