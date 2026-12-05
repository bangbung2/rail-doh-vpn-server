# Rail DoH VPN — Server 0.1.0

**Prototipe eksperimental.** Backend Go untuk Railway, membawa TCP/UDP IPv4 melalui protokol tunnel DoH khusus. Bukan DNSTT, SSH, resolver DNS umum, atau server UDP/53 publik.

APK dan source Android: https://github.com/bangbung2/rail-doh-vpn-android

## Deploy ke Railway

1. Buat service dari **repo server ini** (bukan repo Android).
2. Railway membaca `Dockerfile` dan `railway.toml` di root. Tidak perlu mengatur root directory tambahan.
3. Buat token di perangkatmu sendiri: `openssl rand -hex 32`.
4. Tambahkan hasilnya ke Railway Variables sebagai **VPN_TOKEN**. Jangan kirim token ke chat atau commit ke Git.
5. Generate public domain HTTPS. `PORT` diisi Railway otomatis.
6. Buka `https://NAMA-APP.up.railway.app/health`. Hasil yang diharapkan: `Rail DoH VPN v0.1.0`.
7. Isi APK dengan endpoint `https://NAMA-APP.up.railway.app/dns-query` dan VPN_TOKEN yang sama.

**Push source tidak otomatis membuat deployment Railway.** Service dan Variables harus dikonfigurasi di akun Railway. Belum ada deployment Railway yang diverifikasi untuk proyek ini. Health check hanya memeriksa proses, bukan konektivitas VPN end-to-end.

## Arsitektur

Android TUN → HTTPS DNS-message + EDNS private-use option → Railway → gVisor netstack → koneksi TCP/UDP internet.

- Media type `application/dns-message`, option 65001, autentikasi bearer token.
- Ini protokol privat: hanya cocok dengan APK pasangannya, bukan URL resolver untuk klien sembarang.
- Token minimal 32 karakter; rekomendasi 32 byte acak dalam 64 hex karakter.
- Backend menolak IP private, loopback, link-local, metadata, multicast dan special-use.
- Tujuan menggunakan IP IPv4 literal; tidak ada lookup hostname oleh dialer forwarding.
- Tidak menerima IPv6/ICMP. Aplikasi menangkap lalu memblokir IPv6.
- Batas 8 sesi, 128 flow/sesi, 4 request concurrent/sesi, 60 request/detik/sesi; idle session 90 detik, TCP lifetime 10 menit, UDP idle 60 detik.

Detail dan keterbatasan: `PROTOCOL.md` dan `SECURITY.md`.

## Build dan tes

Go 1.27.4:

```bash
go test -race -v -timeout 90s ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -o rail-doh-vpn .
# Konfigurasikan VPN_TOKEN di environment sebelum menjalankan server.
./rail-doh-vpn
```

Default HTTP port lokal 8080. Untuk publik wajib di belakang TLS Railway/reverse proxy yang dipercaya. Runtime Docker non-root.

Tes mencakup autentikasi, pesan rusak, destination policy, TCP/UDP echo melalui pesan DNS lewat **HTTPS test server lokal**, serta fixture interoperabilitas dari Java Android. Tes memakai dialer override hanya dalam test untuk endpoint echo lokal. Ini bukan bukti bahwa koneksi Railway dan HP sudah berfungsi.

## Otomasi

Push `main`: test + build artifact server Linux amd64/arm64. Push tag `v*`: membuat **GitHub prerelease** berisi executable dan checksum. Untuk Railway, gunakan source/Dockerfile repo ini, bukan executable dari Android repo.

## Batas keamanan

Belum diaudit atau diuji dengan perangkat Android fisik/live Railway. Jangan gunakan untuk data sensitif. Backend dan platform hosting bisa melihat metadata dan trafik aplikasi yang tidak dilindungi TLS end-to-end. Belum ada akun per pengguna, replay protection, jaminan delivery/reconnect, atau proteksi DoS produksi. Long polling menambah overhead/latensi; tidak ada jaminan game/VoIP lancar, bypass operator, atau internet gratis.

Dockerfile belum diuji lokal karena Docker tidak tersedia pada workspace awal. Workflow CI memverifikasi build executable, bukan live deployment Docker.

## Dependensi

Menggunakan gVisor (Apache-2.0), miekg/dns (BSD-3-Clause), Go dan dependensi transitif yang dipin di go.mod/go.sum. Pemberitahuan lisensi di `THIRD_PARTY.md` dan `licenses/`. Tidak ada token atau keystore di repo ini.
