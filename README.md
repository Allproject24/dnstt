# libdnstt (SlowDNS Client & Server)

Implementasi lengkap tunnel DNS (`dnstt`) berbasis Go yang terdiri atas library Android (`slowdns.aar` via `gomobile`) dan server Linux (`dnstt-server` untuk `amd64` dan `arm64`).

## Fitur Utama

- **10 Tipe Record DNS + 6 Alias + Auto**:
  - Tipe penuh: `txt`, `short` (`shorttxt` + `CompactRecord` & EDNS0 `OPT`), `bond` (multi-lane), `cname`, `mx`, `ns`, `srv`, `null`, `svcb` (`64`), `https` (`65`).
  - Alias 2-huruf: `st` / `ft` (`short`), `bx` (`bond`), `rx` (`txt`), `lc` (`cname`), `nl` (`null`), `tu` (`srv`), `vx` (`https`).
  - Mode `auto`: pemilihan otomatis dengan cache hasil probing & kalibrasi serta batas waktu handshake `8s`.
- **Transport & Keamanan**:
  - Jalur DNS melalui **UDP**, **DoH** (DNS-over-HTTPS), dan **DoT** (DNS-over-TLS) dengan dukungan uTLS fingerprint, pemilihan resolver berbobot, serta fallback IPv6 ke IPv4 (`1.2s`).
  - Enkripsi **Noise NK** (`X25519` + `ChaChaPoly` + `BLAKE2s`), multiplexing **`smux`**, dan tuning **KCP** berlatensi rendah (`StreamMode`, `NoDelay(1,20,2,1)`, `ACKNoDelay`, `WriteDelay(false)`, `WindowSize(512,512)`).
- **Autentikasi Sesi Mandiri (`sessionauth`)**:
  - Skema sertifikat Ed25519 per-client (`CA` -> sertifikat client -> *challenge-response proof*) yang dapat diaktifkan (`-require-auth`) atau dibiarkan terbuka untuk umum.
- **Dukungan SSH & V2Ray/Xray**:
  - Meneruskan ke satu port TCP tetap (`-target`, misalnya SSH `127.0.0.1:22` atau V2Ray `127.0.0.1:10000`), atau mengaktifkan mode **`-socks5`** bawaan untuk melayani SSH dan V2Ray/Xray sekaligus dalam satu server.

## Struktur Proyek

```text
.
├── .github/workflows/build.yml   # Workflow build otomatis Android AAR & Server Linux
├── bond/                         # Protokol multi-lane bonding (BondHeader & framing)
├── cmd/dnstt-server/             # Entrypoint binary server Linux
├── dns/                          # Encoder/decoder paket DNS & batas ukuran per tipe
├── internal/
│   ├── calibration/              # Fase kalibrasi ukuran payload/RTT
│   ├── shorttxt/                 # Format kueri & respons pendek + EDNS0 OPT
│   └── udpbuffer/                # Tuning buffer socket UDP
├── noise/                        # Handshake Noise NK & framing record
├── scripts/install.sh            # Installer systemd + CT --notrack UDP 53 untuk VPS
├── sessionauth/                  # Verifikasi sertifikat & tanda tangan Ed25519
├── slowdns/                      # Paket library Android (gomobile bind)
└── turbotunnel/                  # Abstraksi antrean paket & manajemen sesi KCP
```

## Build Otomatis via GitHub Actions

1. Push seluruh isi repositori ke branch `main`.
2. Buka tab **Actions** pada GitHub dan tunggu workflow **Build libdnstt & Server** selesai.
3. Unduh dua artifact hasil build:
   - **`slowdns-android-aar`**: berisi `slowdns.aar` untuk proyek Android Studio (`app/libs/`).
   - **`dnstt-server-linux`**: berisi `dnstt-server-amd64`, `dnstt-server-arm64`, dan `install.sh`.

> Catatan: Secara default `gomobile bind` menghasilkan package Java `slowdns`. Jika aplikasi Android Anda membutuhkan namespace khusus (misalnya `com.contoh.slowdns`), tambahkan flag `-javapkg=com.contoh` pada langkah `gomobile bind` di `.github/workflows/build.yml`.

## Pemasangan Server di VPS

### Cara Cepat (Menggunakan `install.sh`)

Salin `dnstt-server-amd64` (atau `dnstt-server-arm64`) dan `install.sh` dari artifact `dnstt-server-linux` ke satu folder di VPS, lalu jalankan:

```bash
sudo bash install.sh
```

Installer akan memandu pengisian **Listener IP/Port**, **NS Domain**, **Routing (`-target` atau `-socks5`)**, **Mode (`standard` / `shorttxt` / `bond`)**, **Calibration**, **Session Auth (`auth_ca.pub`)**, dan **MTU**, lalu membuat service `systemd` (`dnstt-server.service`) serta aturan `iptables`/`ip6tables CT --notrack` bila memakai UDP port `53`.

### Menjalankan Secara Manual

```bash
# 1. Buat pasangan kunci Noise server
./dnstt-server-amd64 -gen-key -privkey-file server.key -pubkey-file server.pub

# 2. (Opsional) Buat CA & sertifikat client jika ingin mengaktifkan -require-auth
./dnstt-server-amd64 -gen-auth-ca -auth-ca-key auth_ca.key -auth-ca-pub auth_ca.pub
./dnstt-server-amd64 -gen-client-cert -auth-ca-key auth_ca.key -cert-days 30 -cert-label client-1

# 3. Jalankan server (contoh mode standard dengan SOCKS5 untuk SSH + V2Ray)
./dnstt-server-amd64 -udp :53 -privkey-file server.key -ns t.domainanda.com -socks5
```

Jika VPS sudah memiliki script tunneling lain yang memakai UDP port `53` atau aturan `iptables REDIRECT`, jalankan `dnstt-server` di port UDP bebas (misalnya `-udp :5300`) agar tidak bentrok.

## API Library Android (`slowdns.aar`)

Kelas utama `Slowdns` menyediakan fungsi berikut untuk diintegrasikan dengan `VpnService` Android:

- **Memulai Tunnel**: `Start`, `StartWithDestinationObserver`, `StartWithSocketProtector`, `StartConfiguredWithSocketProtector`, `StartLimitedSessionsWithSocketProtector`, `StartCalibratedLimitedSessionsWithSocketProtector`, `StartResolverSelectedSessionsWithSocketProtector`.
- **Autentikasi Sesi**: `SetAuthCredentials(certHex, privKeyHex)` dan `ClearAuthCredentials()`.
- **Status & Kontrol**: `IsReady()`, `IsCalibrationPending()`, `TakeStartupTimeout()`, `Stop()`, `StopByListen(addr)`, `StopListeners()`.
- **Callback Interface**: `SocketProtector.Protect(fd)` untuk melindungi soket dari loop VPN, serta `DestinationObserver` untuk memantau koneksi lokal.
