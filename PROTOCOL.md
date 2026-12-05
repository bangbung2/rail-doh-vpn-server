# Rail DoH VPN wire protocol v0.1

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

Request: one IN/TXT question `vpn.rail.invalid.`, query opcode, one OPT record. Private-use EDNS option code **65001** carries framed IP packets. An empty option means poll for pending replies.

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
