# Security status

This is an **unaudited experimental VPN prototype**. No production-safety claim is made. It has not been tested on a physical Android device or a live Railway deployment in this workspace.

- Do not use it for sensitive personal or financial traffic.
- Do not send credentials in issue reports or screenshots. Rotate VPN_TOKEN if exposed.
- Use a unique, randomly generated VPN_TOKEN (32 random bytes rendered as 64 hex characters recommended).
- Keep the service private to devices you trust; one deployment token authorizes network forwarding.
- Do not remove destination restrictions for an internet-facing deployment.
- TLS verification must never be disabled. Railway ingress must provide HTTPS.
- On a request failure the Android TUN stays up while retrying, but process death is not a persistent kill switch.
- Android's app is excluded from VPN routing to avoid recursive tunneling; bootstrap hostname DNS uses device networking.
- The prototype handles IPv4 TCP and UDP; IPv6 and ICMP are not forwarded.
- A foreground notification does not prove that all application traffic is traversing the tunnel. Verify DNS, IPv6 behavior, network transitions and actual application connectivity on device.
- Debug-signed APKs are for testing only. Review signing, dependencies, licensing, backend hardening and a truthful privacy policy before public distribution.

Existing controls include constant-time token digest comparison, strict DNS/body framing, bounded request/queue/session/flow counts and blocking non-public/special-use destinations. These have limited automated test coverage and do not imply a comprehensive audit or resistance to denial of service.
