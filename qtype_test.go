package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

var standardTypes = []uint16{dns.TypeTXT, dns.TypeNULL, dns.TypeCNAME, dns.TypeMX, dns.TypeSRV, dns.TypeNS, dns.TypeCAA, dns.TypeSPF, dns.TypeA, dns.TypeAAAA, dns.TypeURI, dns.TypeDNSKEY}

func makeQuery(qtype, limit uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion("vpn.rail.invalid.", qtype)
	q.SetEdns0(limit, false)
	q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: optionCode, Data: nil})
	return q
}
func requestProbe(t *testing.T, a *app, q *dns.Msg) *httptest.ResponseRecorder {
	t.Helper()
	raw, e := q.Pack()
	if e != nil {
		t.Fatal(e)
	}
	request := httptest.NewRequest(http.MethodPost, "https://vpn.invalid/dns-query", bytes.NewReader(raw))
	request.Header.Set("Authorization", "Bearer "+testToken)
	request.Header.Set("Content-Type", "application/dns-message")
	request.Header.Set("X-Rail-Session", testSession)
	request.Header.Set("X-Rail-Probe", "1")
	response := httptest.NewRecorder()
	a.ServeHTTP(response, request)
	return response
}
func TestAllStandardQtypesAndEdnsLimits(t *testing.T) {
	a := newApp(testToken)
	defer a.close()
	for _, kind := range standardTypes {
		t.Run(dns.TypeToString[kind], func(t *testing.T) {
			for _, limit := range []uint16{512, 1232, 65535} {
				query := makeQuery(kind, limit)
				response := requestProbe(t, a, query)
				if response.Code != 200 {
					t.Fatalf("status %d: %s", response.Code, response.Body.String())
				}
				answer := new(dns.Msg)
				if e := answer.Unpack(response.Body.Bytes()); e != nil {
					t.Fatal(e)
				}
				if answer.Question[0].Qtype != kind || answer.IsEdns0().UDPSize() != limit {
					t.Fatal("QTYPE/EDNS size not echoed")
				}
			}
		})
	}
	for _, kind := range []uint16{dns.TypeANY, 65000} {
		if response := requestProbe(t, a, makeQuery(kind, 1232)); response.Code != 422 {
			t.Fatal("unsupported type accepted")
		}
	}
	if response := requestProbe(t, a, makeQuery(dns.TypeTXT, 511)); response.Code != 400 {
		t.Fatal("invalid EDNS size accepted")
	}
}
func TestDoHBodyNotCappedByAdvertisedUdpSize(t *testing.T) {
	a := newApp(testToken)
	defer a.close()
	s, e := a.getSession(testSession)
	if e != nil {
		t.Fatal(e)
	}
	packet := make([]byte, 1280)
	packet[0] = 0x45
	packet[2] = 5
	packet[3] = 0
	packet[9] = 17
	s.out <- packet
	response := requestProbe(t, a, makeQuery(dns.TypeTXT, 1232))
	if response.Code != 200 || response.Body.Len() <= 1232 {
		t.Fatal("DoH reply was incorrectly capped to UDP advertised size")
	}
	answer := new(dns.Msg)
	if e = answer.Unpack(response.Body.Bytes()); e != nil {
		t.Fatal(e)
	}
	if answer.Truncated || answer.IsEdns0().UDPSize() != 1232 {
		t.Fatal("incorrect TC flag/EDNS size")
	}
}
func TestAllJavaQtypeFixtures(t *testing.T) {
	contents, e := os.ReadFile(filepath.Join("tests", "fixtures", "qtypes.tsv"))
	if e != nil {
		t.Fatal(e)
	}
	lines := strings.Split(strings.TrimSpace(string(contents)), "\n")
	if len(lines) != len(standardTypes) {
		t.Fatal("missing QTYPE fixtures")
	}
	for _, line := range lines {
		f := strings.Split(line, "\t")
		if len(f) != 4 {
			t.Fatal("invalid fixture")
		}
		kind, e := strconv.Atoi(f[0])
		if e != nil {
			t.Fatal(e)
		}
		limit, e := strconv.Atoi(f[1])
		if e != nil {
			t.Fatal(e)
		}
		raw, e := hex.DecodeString(f[2])
		if e != nil {
			t.Fatal(e)
		}
		q := new(dns.Msg)
		if e = q.Unpack(raw); e != nil {
			t.Fatal(e)
		}
		if int(q.Question[0].Qtype) != kind || int(q.IsEdns0().UDPSize()) != limit {
			t.Fatal("Java request metadata mismatch")
		}
		reply := new(dns.Msg)
		reply.SetReply(q)
		reply.SetEdns0(uint16(limit), false)
		reply.IsEdns0().Option = append(reply.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: optionCode, Data: nil})
		out, e := reply.Pack()
		if e != nil {
			t.Fatal(e)
		}
		if fmt.Sprintf("%x", out) != f[3] {
			t.Fatal("Go reply fixture mismatch")
		}
	}
}

// Guard legacy TXT clients: a valid old request with advertised size 65535 remains accepted.
func TestLegacyTxtClient(t *testing.T) {
	a := newApp(testToken)
	defer a.close()
	response := requestProbe(t, a, makeQuery(dns.TypeTXT, 65535))
	if response.Code != 200 {
		t.Fatal("legacy TXT client rejected")
	}
	_, _ = io.Copy(io.Discard, response.Body)
}
