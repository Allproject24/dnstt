# libdnstt (SlowDNS Client + Server)

Implementasi lengkap `dnstt` untuk Android (`dev.epro.slowdns` via `gomobile bind`) dan server Linux (`dnstt-server`) dengan dukungan:
- **Tipe Record DNS**: `txt`, `short` (`shorttxt` + `CompactRecord`), `bond` (multi-lane), `cname`, `mx`, `ns`, `srv`, dan `null` (pada jalur UDP, DoH, dan DoT).
- **Transport & Tuning**: KCP (`StreamMode`, `NoDelay(1,20,2,1)`, `ACKNoDelay`, `WriteDelay(false)`, `WindowSize(512,512)`), Noise NK (`ChaChaPoly`/`BLAKE2s`), `smux` v2, uTLS fingerprint, `calibration`, `limits`, fallback IPv6 -> IPv4 (`1.2s`), dan `SocketProtector`.
- **Autentikasi Sesi Mandiri (`sessionauth`)**: Sertifikat & *challenge-response proof* Ed25519 milik Anda sendiri.
- **Dukungan SSH & V2Ray/Xray**: Direct TCP forward (`-target`) atau routing dinamis (`-socks5`).

## Build Otomatis via GitHub Actions

1. Push seluruh isi folder ini ke repositori GitHub (`main` branch).
2. Buka tab **Actions** dan tunggu workflow **Build libdnstt & Server** selesai.
3. Unduh artifact:
   - `slowdns-android-aar` -> `slowdns.aar`
   - `dnstt-server-linux` -> `dnstt-server-amd64` dan `dnstt-server-arm64`

## Menjalankan Server di VPS

```bash
# 1. Buat keypair Noise
./dnstt-server-amd64 -gen-key -privkey-file server.key -pubkey-file server.pub

# 2. (Opsional) Buat Auth CA & sertifikat client Ed25519
./dnstt-server-amd64 -gen-auth-ca -auth-ca-key auth_ca.key -auth-ca-pub auth_ca.pub
./dnstt-server-amd64 -gen-client-cert -auth-ca-key auth_ca.key -cert-days 30 -cert-label client-1

# 3. Jalankan server (contoh mode shorttxt + kalibrasi + auth + SOCKS5 untuk SSH & V2Ray)
./dnstt-server-amd64 -udp :5300 -privkey-file server.key -ns t.domainanda.com -mode shorttxt -calibrate -require-auth -socks5
```
