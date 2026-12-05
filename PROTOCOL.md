# Rail DoH VPN wire protocol v0.1 (QTYPE extension in v0.1.3)

Experimental private protocol, **not DNSTT**, not an interoperable recursive DNS service, and not standard DNS query forwarding. A server and app of the same protocol version are required. DNS messages use an experimental/local EDNS option to carry the tunnel payload; ordinary DoH resolvers cannot terminate this tunnel.

## Outer connection

- HTTPS POST `/dns-query`, TLS certificate and hostname verification mandatory.
- Request/response content type: `application/dns-message`.
- `Authorization: Bearer <VPN_TOKEN>`: random secret at least 32 characters.
- `X-Rail-Session`: 16 random bytes represented as 32 lowercase hex characters, freshly generated per Android VPN start.
- `X-Rail-Probe: 1`: optional initial liveness request; avoids long-poll delay.
- No redirects followed by Android, no cookies, no caching. Response `Cache-Control: no-store`.
- No GET encoding; private application protocol intentionally supports only POST.

## DNS envelope

Request: one IN-class question `vpn.rail.invalid.` with a supported standard QTYPE, query opcode, one OPT record. Supported QTYPEs: TXT(16), NULL(10), CNAME(5), MX(15), SRV(33), NS(2), CAA(257), SPF(99), A(1), AAAA(28), URI(256), DNSKEY(48). Other QTYPEs receive HTTP 422. DNS class remains IN(1). Private-use EDNS option code **65001** carries framed IP packets. An empty option means poll for pending replies.

Response: matching DNS transaction ID and question, QR=1, NOERROR, OPT with the same private-use option carrying zero or more framed return packets. No recursive resolution is performed and there need not be any TXT answer. This is a custom DNS-message tunnel encapsulation, not a replacement for a normal DNS resolver.

## Packet framing

Repeated:

```text
uint16 packet_length (network byte order)
byte[packet_length] raw_IP_packet
```

- MTU 1280, maximum HTTP DNS body 60000 bytes.
- Client batch at most 40 packets; current Android uploader batches at most 32.
- Client source IPv4 is `10.77.0.2`; backend rejects other source addresses.
- Backend handles IPv4 TCP (6) and UDP (17), no ICMP or IPv6.
- Internal DNS is ordinary UDP/TCP sent through this IP tunnel to a configured public IPv4 resolver.
- Reply packets are read from per-session gVisor netstack. Sessions are isolated, not a shared network bridge.

## Polling and delivery

One Android upload worker waits for packets; one download worker sends empty polls. Pending downlink data may be returned on either request. Long-poll timeout is 15 seconds when empty, 40 milliseconds for uploads/probes. HTTP server write timeout is 25 seconds; Android read timeout 22 seconds.

This prototype has **no transport-level packet acknowledgements, replay protection, resumable sessions or exactly-once delivery**. HTTP failure after response consumption may lose packets. Inner TCP may retransmit; UDP loss is not repaired. Concurrent responses can reorder packets. Bounded queues can drop packets. Restarting the service drops its sessions.

## Security boundaries

TLS protects app-to-Railway transport; bearer token authorizes use. Do not treat DNS framing as encryption. Railway terminates TLS and can observe metadata and payload at its edge. The backend can see raw inner packets. Applications should still use end-to-end TLS.

Only literal public IPv4 destinations are dialed. Private, loopback, link-local, metadata, multicast and special-use networks are blocked. No arbitrary hostname is resolved by the tunnel's forwarding code, limiting DNS-rebinding exposure. This does not replace a security audit, resource controls at the platform edge or a privacy policy.


## QTYPE selection and EDNS advertised size (v0.1.3)

Android defaults to **Automatic**, beginning with TXT. Before draining the app packet queue it sends an empty authenticated probe. Explicit probe rejection (HTTP 400/422 or matching-ID/type DNS NOTIMP/REFUSED) advances through the supported list; a manual selection never silently changes. Authentication failure does not advance the QTYPE. Network timeouts, TLS errors, rate limits and other HTTP failures retry the same candidate with backoff. The selected type stays fixed for that VPN session; reconnect to re-probe. This is acceptance negotiation, not speed benchmarking or arbitrary Internet-resolver discovery.

`udpLimit` is the OPT record's advertised UDP payload size (CLASS field), default **1232**, configurable **512..65535**. Backend validates it and echoes it in the reply OPT. This protocol still uses HTTPS, not UDP ingress. Advertised UDP receive size is not a cap on DoH HTTP request/reply body length (still 60000), inner packet size/MTU (still 1280), queue length or bandwidth. Tests deliberately accept a DoH body larger than 1232 while advertising 1232; no UDP truncation is simulated.

Changing QTYPE changes the DNS question field only. The private EDNS option still carries framed IP packets; data is NOT re-encoded as A/AAAA addresses, DNSKEY material, TXT answers, CNAME names, etc. Selecting AAAA does not enable IPv6 and DNSKEY does not enable DNSSEC. The tunnel is not compatible with DNSTT or ordinary recursive resolvers by selecting these types. ST/VX/RX/FT/FT1/FT2 are not implemented.

Backwards compatibility: backend v0.1.3 accepts previous TXT clients including advertised size 65535. A new APK on backend v0.1.0 can use TXT/Automatic (TXT first); other types require the backend update. No new server secret or environment variable is required.
