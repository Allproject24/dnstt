# libdnstt (SlowDNS Fase 1)

Implementasi `dnstt` (`dnstt 2020-04-13`) untuk Android (`dev.epro.slowdns` via `gomobile bind`) dan server Linux (`dnstt-server`), menggunakan parameter transport, KCP, Noise, `smux`, dan fallback IPv6 -> IPv4 yang selaras dengan arsitektur SlowDNS.

## Build Otomatis via GitHub Actions

1. Push seluruh isi folder ini ke repositori GitHub (`main` branch).
2. Buka tab **Actions** di GitHub dan tunggu workflow **Build libdnstt & Server** selesai.
3. Unduh artifact:
   - `slowdns-android-aar` -> `slowdns.aar` (berisi binding Java `dev.epro.slowdns.Slowdns` dan native `.so`)
   - `dnstt-server-linux` -> `dnstt-server-amd64` dan `dnstt-server-arm64`

## Menjalankan Server di VPS

```bash
# 1. Buat keypair Noise
./dnstt-server-amd64 -gen-key -privkey-file server.key -pubkey-file server.pub

# 2. Jalankan server (misal meneruskan ke SSH lokal port 22)
./dnstt-server-amd64 -udp :5300 -privkey-file server.key -ns t.domainanda.com -target 127.0.0.1:22
```

## Pemakaian di Android (`dev.epro.slowdns.Slowdns`)

```kotlin
Slowdns.startWithSocketProtector(
    "127.0.0.1:7000",          // listenAddr lokal
    "t.domainanda.com",        // nsDomain
    "udp://8.8.8.8:53",        // atau https://dns.google/dns-query / tls://1.1.1.1:853
    "<hex_pubkey_dari_server>",
    "4*Chrome_120,2*Firefox_120",
    "txt",
    512,                       // kcpWindow (<=0 otomatis 512)
    null,                      // DestinationObserver (opsional)
    protector                  // SocketProtector -> VpnService.protect(fd)
)
```
