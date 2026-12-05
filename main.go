// Rail DoH VPN: experimental authenticated IPv4 tunnel over direct DoH.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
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
	"gvisor.dev/gvisor/pkg/waiter"
)

const optionCode = 65001

// Only standard QTYPEs offered by the matching Android client are accepted.
// Data remains in private EDNS option 65001; this is not a recursive resolver.
func supportedQtype(q uint16) bool {
	switch q {
	case dns.TypeTXT, dns.TypeNULL, dns.TypeCNAME, dns.TypeMX, dns.TypeSRV, dns.TypeNS,
		dns.TypeCAA, dns.TypeSPF, dns.TypeA, dns.TypeAAAA, dns.TypeURI, dns.TypeDNSKEY:
		return true
	default:
		return false
	}
}

const maxWire = 60000
const mtu = 1280
const maxSessions = 8
const maxFlows = 128

// Private, special-use and metadata destinations cannot be reached through the proxy.
var denied = func() []netip.Prefix {
	var p []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"} {
		p = append(p, netip.MustParsePrefix(s))
	}
	return p
}()

func allowed(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() {
		return false
	}
	for _, p := range denied {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
func destination(id stack.TransportEndpointID) (netip.AddrPort, bool) {
	ip, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok || id.LocalPort == 0 || !allowed(ip) {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip, id.LocalPort), true
}

type session struct {
	st          *stack.Stack
	link        *channel.Endpoint
	ctx         context.Context
	cancel      context.CancelFunc
	out         chan []byte
	last        atomic.Int64
	flows       atomic.Int32
	mu          sync.Mutex
	connections map[io.Closer]struct{}
	closed      bool
	dialTCP     func(context.Context, string, string) (net.Conn, error)
	dialUDP     func(string, *net.UDPAddr, *net.UDPAddr) (*net.UDPConn, error)
	requests    chan struct{}
	rateMu      sync.Mutex
	rateWindow  time.Time
	rateCount   int
}

func newSession() (*session, error) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{ctx: ctx, cancel: cancel, out: make(chan []byte, 512), connections: make(map[io.Closer]struct{}), requests: make(chan struct{}, 4)}
	s.last.Store(time.Now().Unix())
	s.dialTCP = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	s.dialUDP = net.DialUDP
	s.link = channel.New(512, mtu, "")
	s.st = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	tf := tcp.NewForwarder(s.st, 65536, 64, func(r *tcp.ForwarderRequest) {
		target, ok := destination(r.ID())
		if !ok || !s.acquire() {
			r.Complete(true)
			return
		}
		go func() {
			defer s.flows.Add(-1)
			remote, err := s.dialTCP(s.ctx, "tcp4", target.String())
			if err != nil {
				r.Complete(true)
				return
			}
			defer remote.Close()
			if !s.track(remote) {
				r.Complete(true)
				return
			}
			defer s.untrack(remote)
			var q waiter.Queue
			ep, e := r.CreateEndpoint(&q)
			if e != nil {
				r.Complete(true)
				return
			}
			r.Complete(false)
			local := gonet.NewTCPConn(&q, ep)
			defer local.Close()
			if !s.track(local) {
				return
			}
			defer s.untrack(local)
			// A hard lifetime bounds stalled flows; client can reconnect.
			remote.SetDeadline(time.Now().Add(10 * time.Minute))
			local.SetDeadline(time.Now().Add(10 * time.Minute))
			done := make(chan struct{})
			go func() {
				io.Copy(remote, local)
				if c, ok := remote.(*net.TCPConn); ok {
					c.CloseWrite()
				}
				close(done)
			}()
			io.Copy(local, remote)
			local.Close()
			remote.Close()
			<-done
		}()
	})
	s.st.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	uf := udp.NewForwarder(s.st, func(r *udp.ForwarderRequest) bool {
		target, ok := destination(r.ID())
		if !ok || !s.acquire() {
			return false
		}
		var q waiter.Queue
		ep, e := r.CreateEndpoint(&q)
		if e != nil {
			s.flows.Add(-1)
			return false
		}
		local := gonet.NewUDPConn(&q, ep)
		go func() {
			defer s.flows.Add(-1)
			defer local.Close()
			if !s.track(local) {
				return
			}
			defer s.untrack(local)
			remote, e := s.dialUDP("udp4", nil, net.UDPAddrFromAddrPort(target))
			if e != nil {
				return
			}
			defer remote.Close()
			if !s.track(remote) {
				return
			}
			defer s.untrack(remote)
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer remote.Close()
				b := make([]byte, 65535)
				for {
					local.SetReadDeadline(time.Now().Add(60 * time.Second))
					n, _, e := local.ReadFrom(b)
					if e != nil {
						return
					}
					if _, e = remote.Write(b[:n]); e != nil {
						return
					}
				}
			}()
			b := make([]byte, 65535)
			for {
				remote.SetReadDeadline(time.Now().Add(60 * time.Second))
				n, e := remote.Read(b)
				if e != nil {
					break
				}
				if _, e = local.Write(b[:n]); e != nil {
					break
				}
			}
			local.Close()
			remote.Close()
			<-done
		}()
		return true
	})
	s.st.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)
	if e := s.st.CreateNIC(1, s.link); e != nil {
		s.close()
		return nil, errors.New(e.String())
	}
	s.st.SetPromiscuousMode(1, true)
	s.st.SetSpoofing(1, true)
	s.st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	go func() {
		for {
			packet := s.link.ReadContext(s.ctx)
			if packet == nil {
				return
			}
			view := packet.ToView()
			data := append([]byte(nil), view.AsSlice()...)
			view.Release()
			packet.DecRef()
			if len(data) > mtu {
				continue
			}
			select {
			case s.out <- data:
			case <-s.ctx.Done():
				return
			}
		}
	}()
	return s, nil
}
func (s *session) acquire() bool {
	if s.flows.Add(1) > maxFlows {
		s.flows.Add(-1)
		return false
	}
	return true
}
func (s *session) track(c io.Closer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		c.Close()
		return false
	}
	s.connections[c] = struct{}{}
	return true
}
func (s *session) untrack(c io.Closer) { s.mu.Lock(); delete(s.connections, c); s.mu.Unlock() }
func (s *session) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.cancel()
	for c := range s.connections {
		c.Close()
	}
	s.mu.Unlock()
	if s.st != nil {
		s.st.Close()
	}
	if s.link != nil {
		s.link.Close()
	}
}
func (s *session) allowRequest() bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	now := time.Now()
	if now.Sub(s.rateWindow) >= time.Second {
		s.rateWindow = now
		s.rateCount = 0
	}
	s.rateCount++
	return s.rateCount <= 60
}
func decodeFrames(b []byte) ([][]byte, error) {
	var packets [][]byte
	for len(b) > 0 {
		if len(b) < 2 {
			return nil, errors.New("short length")
		}
		n := int(binary.BigEndian.Uint16(b))
		b = b[2:]
		if n < 20 || n > mtu || n > len(b) || len(packets) >= 40 {
			return nil, errors.New("invalid packet length")
		}
		p := b[:n]
		b = b[n:]
		if p[0]>>4 != 4 || int(binary.BigEndian.Uint16(p[2:4])) != n {
			return nil, errors.New("IPv4 required")
		}
		// Only the configured client address is accepted; no source spoofing.
		if p[12] != 10 || p[13] != 77 || p[14] != 0 || p[15] != 2 {
			return nil, errors.New("invalid source")
		}
		if p[9] != 6 && p[9] != 17 {
			return nil, errors.New("only TCP and UDP")
		}
		packets = append(packets, p)
	}
	return packets, nil
}
func (s *session) exchange(ctx context.Context, packets [][]byte, wait time.Duration) ([]byte, error) {
	for _, p := range packets {
		buf := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
		s.link.InjectInbound(ipv4.ProtocolNumber, buf)
		buf.DecRef()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var first []byte
	select {
	case first = <-s.out:
	case <-timer.C:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, errors.New("closed")
	}
	result := make([]byte, 0, maxWire-1024)
	appendPacket := func(p []byte) {
		result = binary.BigEndian.AppendUint16(result, uint16(len(p)))
		result = append(result, p...)
	}
	appendPacket(first)
	for len(result)+mtu+2 < maxWire-1024 {
		select {
		case p := <-s.out:
			appendPacket(p)
		default:
			return result, nil
		}
	}
	return result, nil
}

type app struct {
	secret   [32]byte
	mu       sync.Mutex
	sessions map[string]*session
}

func newApp(token string) *app {
	return &app{secret: sha256.Sum256([]byte(token)), sessions: map[string]*session{}}
}
func (a *app) getSession(id string) (*session, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s := a.sessions[id]; s != nil {
		s.last.Store(time.Now().Unix())
		return s, nil
	}
	if len(a.sessions) >= maxSessions {
		return nil, errors.New("session limit")
	}
	s, e := newSession()
	if e == nil {
		a.sessions[id] = s
	}
	return s, e
}
func (a *app) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range a.sessions {
		s.close()
	}
}
func (a *app) reap(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.mu.Lock()
			for id, s := range a.sessions {
				if time.Now().Unix()-s.last.Load() > 90 {
					delete(a.sessions, id)
					s.close()
				}
			}
			a.mu.Unlock()
		}
	}
}
func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path == "/health" {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "Rail DoH VPN v0.1.3\n")
		return
	}
	if r.URL.Path != "/dns-query" {
		http.NotFound(w, r)
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	hash := sha256.Sum256([]byte(token))
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || subtle.ConstantTimeCompare(hash[:], a.secret[:]) != 1 {
		http.Error(w, "unauthorized", 401)
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST required", 405)
		return
	}
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/dns-message" {
		http.Error(w, "DNS wire format required", 415)
		return
	}
	id := r.Header.Get("X-Rail-Session")
	if len(id) != 32 {
		http.Error(w, "invalid session", 400)
		return
	}
	if _, e := hex.DecodeString(id); e != nil {
		http.Error(w, "invalid session", 400)
		return
	}
	wire, e := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWire))
	if e != nil {
		http.Error(w, "body too large", 413)
		return
	}
	query := new(dns.Msg)
	if e = query.Unpack(wire); e != nil || query.Response || query.Opcode != dns.OpcodeQuery || len(query.Question) != 1 || query.Question[0].Name != "vpn.rail.invalid." || query.Question[0].Qclass != dns.ClassINET {
		http.Error(w, "invalid tunnel DNS query", 400)
		return
	}
	if !supportedQtype(query.Question[0].Qtype) {
		http.Error(w, "unsupported QTYPE", http.StatusUnprocessableEntity)
		return
	}
	opt := query.IsEdns0()
	if opt == nil || opt.Version() != 0 || opt.UDPSize() < 512 {
		http.Error(w, "EDNS v0 with UDP size 512..65535 required", 400)
		return
	}
	var payload []byte
	found := false
	for _, o := range opt.Option {
		if o.Option() == optionCode {
			if found {
				http.Error(w, "duplicate option", 400)
				return
			}
			payload = o.(*dns.EDNS0_LOCAL).Data
			found = true
		}
	}
	if !found {
		http.Error(w, "tunnel option required", 400)
		return
	}
	packets, e := decodeFrames(payload)
	if e != nil {
		http.Error(w, "invalid packets", 400)
		return
	}
	s, e := a.getSession(id)
	if e != nil {
		http.Error(w, "server at capacity", 503)
		return
	}
	if !s.allowRequest() {
		http.Error(w, "rate limit", 429)
		return
	}
	select {
	case s.requests <- struct{}{}:
		defer func() { <-s.requests }()
	default:
		http.Error(w, "too many concurrent requests", 429)
		return
	}
	wait := 15 * time.Second
	if len(packets) > 0 || r.Header.Get("X-Rail-Probe") == "1" {
		wait = 40 * time.Millisecond
	}
	data, e := s.exchange(r.Context(), packets, wait)
	if e != nil {
		return
	}
	reply := new(dns.Msg)
	reply.SetReply(query)
	reply.Authoritative = true
	reply.SetEdns0(opt.UDPSize(), false)
	reply.IsEdns0().Option = append(reply.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: optionCode, Data: data})
	raw, e := reply.Pack()
	if e != nil {
		http.Error(w, "encoding error", 500)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(raw)
}
func main() {
	token := os.Getenv("VPN_TOKEN")
	if len(token) < 32 {
		log.Fatal("Set VPN_TOKEN to a random secret of at least 32 characters")
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	a := newApp(token)
	defer a.close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.reap(ctx)
	server := &http.Server{Addr: ":" + port, Handler: a, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8192}
	log.Printf("Rail DoH VPN: HTTP listener on :%s; TLS must be supplied by Railway or a trusted reverse proxy", port)
	log.Fatal(server.ListenAndServe())
}
