package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const testToken = "test-only-not-a-deployment-token-0123456789"
const testSession = "00112233445566778899aabbccddeeff"

func TestDestinationPolicy(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "169.254.169.254", "100.100.100.200", "192.168.1.1", "224.0.0.1", "::1", "0.0.0.0"} {
		if allowed(netip.MustParseAddr(s)) {
			t.Fatal("allowed unsafe destination", s)
		}
	}
	if !allowed(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("public DNS blocked")
	}
}
func TestAuthenticationAndMalformedInput(t *testing.T) {
	a := newApp(testToken)
	defer a.close()
	for _, tc := range []struct {
		token, method, body string
		status              int
	}{{"", "POST", "", 401}, {testToken, "GET", "", 405}, {testToken, "POST", "bad DNS", 400}} {
		r := httptest.NewRequest(tc.method, "https://vpn.invalid/dns-query", strings.NewReader(tc.body))
		r.Header.Set("Authorization", "Bearer "+tc.token)
		r.Header.Set("Content-Type", "application/dns-message")
		r.Header.Set("X-Rail-Session", testSession)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("status %d wanted %d", w.Code, tc.status)
		}
	}
	for _, b := range [][]byte{{1}, {0, 40, 1, 2, 3}, {0, 0}} {
		if _, e := decodeFrames(b); e == nil {
			t.Fatal("bad frame accepted")
		}
	}
}
func queryWire(payload []byte) []byte {
	q := new(dns.Msg)
	q.SetQuestion("vpn.rail.invalid.", dns.TypeTXT)
	q.SetEdns0(65535, false)
	q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: optionCode, Data: payload})
	raw, _ := q.Pack()
	return raw
}
func TestTCPAndUDPOverDoH(t *testing.T) {
	a := newApp(testToken)
	defer a.close()
	ss, e := a.getSession(testSession)
	if e != nil {
		t.Fatal(e)
	}
	// Redirect public-address test flows to local echo endpoints ONLY in this test.
	tcpListener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer tcpListener.Close()
	go func() {
		for {
			c, e := tcpListener.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	udpListener, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer udpListener.Close()
	go func() {
		b := make([]byte, 4096)
		for {
			n, addr, e := udpListener.ReadFromUDP(b)
			if e != nil {
				return
			}
			udpListener.WriteToUDP(b[:n], addr)
		}
	}()
	ss.dialTCP = func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", tcpListener.Addr().String())
	}
	ss.dialUDP = func(network string, laddr, raddr *net.UDPAddr) (*net.UDPConn, error) {
		return net.DialUDP("udp4", nil, udpListener.LocalAddr().(*net.UDPAddr))
	}
	server := httptest.NewTLSServer(a)
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	link := channel.New(512, mtu, "")
	client := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	defer client.Close()
	defer link.Close()
	if e := client.CreateNIC(1, link); e != nil {
		t.Fatal(e)
	}
	addr := tcpip.AddrFrom4([4]byte{10, 77, 0, 2})
	if e := client.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 24}}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	client.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	var wg sync.WaitGroup
	exchange := func(payload []byte) {
		request, e := http.NewRequestWithContext(ctx, "POST", server.URL+"/dns-query", bytes.NewReader(queryWire(payload)))
		if e != nil {
			return
		}
		request.Header.Set("Authorization", "Bearer "+testToken)
		request.Header.Set("Content-Type", "application/dns-message")
		request.Header.Set("X-Rail-Session", testSession)
		response, e := server.Client().Do(request)
		if e != nil {
			return
		}
		defer response.Body.Close()
		raw, _ := io.ReadAll(response.Body)
		if response.StatusCode != 200 {
			t.Errorf("HTTP status %d", response.StatusCode)
			return
		}
		message := new(dns.Msg)
		if e = message.Unpack(raw); e != nil {
			t.Error(e)
			return
		}
		for _, o := range message.IsEdns0().Option {
			if o.Option() == optionCode {
				b := o.(*dns.EDNS0_LOCAL).Data
				for len(b) >= 2 {
					n := int(binary.BigEndian.Uint16(b))
					b = b[2:]
					if n > len(b) {
						t.Error("bad reply length")
						return
					}
					packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b[:n])})
					link.InjectInbound(ipv4.ProtocolNumber, packet)
					packet.DecRef()
					b = b[n:]
				}
			}
		}
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			p := link.ReadContext(ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			data := append([]byte(nil), v.AsSlice()...)
			v.Release()
			p.DecRef()
			payload := binary.BigEndian.AppendUint16(nil, uint16(len(data)))
			exchange(append(payload, data...))
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			default:
				exchange(nil)
			}
		}
	}()
	defer func() { cancel(); wg.Wait() }()
	dialctx, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	target := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{1, 1, 1, 1}), Port: 443}
	connection, e := gonet.DialContextTCP(dialctx, client, target, ipv4.ProtocolNumber)
	if e != nil {
		t.Fatal("TCP dial over DoH:", e)
	}
	connection.SetDeadline(time.Now().Add(10 * time.Second))
	message := bytes.Repeat([]byte("TCP through DNS wire over HTTPS!"), 200)
	if _, e = connection.Write(message); e != nil {
		t.Fatal(e)
	}
	reply := make([]byte, len(message))
	if _, e = io.ReadFull(connection, reply); e != nil {
		t.Fatal(e)
	}
	connection.Close()
	if !bytes.Equal(message, reply) {
		t.Fatal("TCP data mismatch")
	}
	t.Log("TCP echo roundtrip through real DNS-message HTTPS transport passed")
	target.Port = 53
	uc, e := gonet.DialUDP(client, nil, &target, ipv4.ProtocolNumber)
	if e != nil {
		t.Fatal(e)
	}
	defer uc.Close()
	uc.SetDeadline(time.Now().Add(10 * time.Second))
	message = []byte("UDP and DNS datagram roundtrip")
	if _, e = uc.Write(message); e != nil {
		t.Fatal(e)
	}
	reply = make([]byte, 4096)
	n, e := uc.Read(reply)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(reply[:n], message) {
		t.Fatal("UDP mismatch")
	}
	t.Log("UDP echo roundtrip through real DNS-message HTTPS transport passed")
}

// Cross-language fixtures: the Android Java implementation produced the query.
func TestJavaWireInteroperability(t *testing.T) {
	dir := os.Getenv("DNS_FIXTURE_DIR")
	if dir == "" {
		dir = "tests/fixtures"
	}
	raw, e := os.ReadFile(filepath.Join(dir, "request.bin"))
	if e != nil {
		t.Fatal(e)
	}
	q := new(dns.Msg)
	if e = q.Unpack(raw); e != nil {
		t.Fatal(e)
	}
	if q.Id != 0x1234 || len(q.Question) != 1 || q.Question[0].Name != "vpn.rail.invalid." {
		t.Fatal("Java DNS question invalid")
	}
	var payload []byte
	for _, o := range q.IsEdns0().Option {
		if o.Option() == optionCode {
			payload = o.(*dns.EDNS0_LOCAL).Data
		}
	}
	packets, e := decodeFrames(payload)
	if e != nil || len(packets) != 1 {
		t.Fatal("Java IP framing invalid", e)
	}
	reply := new(dns.Msg)
	reply.SetReply(q)
	reply.SetEdns0(65535, false)
	reply.IsEdns0().Option = append(reply.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: optionCode, Data: payload})
	raw, e = reply.Pack()
	if e != nil {
		t.Fatal(e)
	}
	expected, e := os.ReadFile(filepath.Join(dir, "response.bin"))
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(raw, expected) {
		t.Fatal("Go response differs from Android protocol fixture")
	}
}
