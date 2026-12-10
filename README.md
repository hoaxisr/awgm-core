# awgm-core

Единое статическое Rust-ядро для роутеров Keenetic (Entware: `aarch64`, `mipsel`, `mips`), созданное как drop-in замена сразу нескольких тяжёлых бинарников в экосистеме `awg-manager`: `sing-box`, `tunvless` (воркер под `fircd`), `usque` (WARP MASQUE), `amneziawg-go` (с поддержкой AWG 3.0 / 3.1), сканера `awgm-warpscout`, а также прокси/VPN-серверов (`VLESS XHTTP`, `REALITY`, `FiniteProto`, `Telegram MTProto/WebProxy`).

> **Статус:** `v0.1.0-preview` — рабочий preview-снимок, проверенный вживую на Keenetic Giga KN-1010 (MT7621 MIPS32 880 МГц, 256 МБ RAM, KeeneticOS 5.1.10).

---

## Что умеет один бинарник `awgm-core`

### Режимы запуска (подкоманды)
- **`awgm-core run -c <file> | -C <config.d>`** и **`awgm-core check -c <file> | -C <config.d>`** — drop-in замена `sing-box`:
  - загрузка фрагментов `00-base.json` … `99-defaults.json`, TPROXY / REDIRECT / TUN / SOCKS / HTTP / Mixed inbounds;
  - роутер с правилами, `.srs` (binary rulesets), FakeIP + DNS, автогруппами `urltest`/`selector`/`fallback`;
  - Clash API + WebSocket-стриминг трафика, логов и соединений;
  - прямой **L3-bypass TUN** (`TUN ↔ WG / AWG 3.0 / AWG 3.1 / MASQUE`, минуя `smoltcp`, с привязкой к NDMS `OpkgTunN` через `external_configuration: true`).
- **`awgm-core firc-worker --control ...` / `--list` / `--probe`** — drop-in замена `tunvless` под `fircd` (все 20 протоколов, `map`/`mapall`/`close`/`inbounds`/`wake`, uTLS + ECH + PQ, DPI desync).
- **`awgm-core tun-mux`** — мультиплексирование нескольких TUN-каналов в одном процессе.
- **`awgm-core scout`** — встроенный сканер WARP (WG/AWG), WARP MASQUE (H3/H2) и ProtonVPN (WG handshake + trace) с JSONL-протоколом.
- **`awgm-core servers`** — нативные серверы в одном процессе (с единым контрольным API, горячей перезагрузкой, учётом трафика/квот и IP-guard):
  - `VLESS XHTTP`, `VLESS REALITY`, `FiniteProto (FP01 / fp/1)` (включая мультиплексирование на одном порту),
  - `Telegram MTProto` (FakeTLS / DD / Raw) и `Telegram WebProxy`.
- **`awgm-core desync`** — модуль обхода DPI (TCP/QUIC desync + фоновый подбор стратегий `BackgroundLearner` + fallback).

### Поддерживаемые клиентские протоколы и транспорты
- **VLESS** (TCP, XTLS-Vision, WS, HTTPUpgrade, gRPC, XHTTP `stream-one` / `packet-up`, TLS / REALITY / uTLS / ECH / PQ)
- **VMess** (JSON и URL-формат `vmess://uuid@host:port?...`, TCP / WS / HTTPUpgrade / gRPC)
- **Trojan** (TCP / WS / gRPC)
- **Shadowsocks** (AEAD + **Shadowsocks 2022** BLAKE3 AES-128/256-GCM, ChaCha20)
- **Hysteria2** (вкл. Salamander obfs)
- **TUIC v5** (QUIC BBR/Cubic, native/quic UDP relay)
- **AnyTLS**
- **NaiveProxy** (`naive+https://` HTTP/2 и `naive+quic://` HTTP/3)
- **Mieru** (TCP и UDP, вкл. `mierus://` и диапазоны `server_ports`)
- **TrustTunnel** (HTTP/2 и HTTP/3, вкл. `tt://`)
- **WireGuard / AmneziaWG 1.5 / 2.0 / 3.0 / 3.1** (I1–I5, S1–S4, H1–H4, `HeaderProtectionKey`, `ContentPaddingAddition`, `RandomTrailers`, `DisableCookies`, `sendmmsg`/`recvmmsg` batching)
- **Cloudflare WARP MASQUE** (HTTP/3 и HTTP/2, встроенный L3-туннель)
- **SOCKS5 / HTTP / HTTPS / Desync**

---

## Структура воркспейса

```text
crates/
├── awgm-core/      # CLI, sing-box drop-in (run/check), firc-worker, tun-mux, scout/servers/desync
├── awgm-proto/     # Конфиги (sing-box JSON), парсер share-ссылок (link.rs), общие трейты
├── awgm-crypto/    # TLS/uTLS/ECH, REALITY, XTLS-Vision, QUIC/Mieru/AEAD (aws-lc на ARM64, pure-Rust на MIPS)
├── awgm-inbound/   # TUN (L3-bypass + smoltcp), TPROXY, REDIRECT, SOCKS5, HTTP, Mixed, L3 NAT
├── awgm-outbound/  # Реализации всех клиентских протоколов, WG/AWG 3.1, MASQUE, транспорты, автогруппы
├── awgm-router/    # Маршрутизация, .srs rulesets, DNS, FakeIP, автолисты
├── awgm-api/       # Clash API, WebSocket-стриминг, события FIRC, API сканера/автолистов
├── awgm-desync/    # TCP/QUIC DPI desync, фоновый learner и redial/fallback
├── awgm-scout/     # Сканер WARP / MASQUE / ProtonVPN
└── awgm-servers/   # Серверы: VLESS XHTTP, REALITY, FiniteProto, Telegram MTProto/WebProxy, ACL & guard
```

---

## Замеры на реальном железе (Keenetic Giga KN-1010, MT7621 MIPS32 880 МГц, 256 МБ RAM)

- **Размер статического бинарника (full-профиль со всеми модулями):**
  - `aarch64` (с `aws-lc` ARMv8-CE/NEON): **~10.6 МБ**
  - `mipsel` / `mips` (pure-Rust, musl static): **~13.6 МБ**
  - Для сравнения: один `sing-box` занимает ~55 МБ (без `usque`, `tunvless`, `telemt` и сканера).
- **Потребление памяти (VmRSS на MIPS32):**
  - `sing-box`-режим (26 прокси-туннелей, Clash API, TPROXY/FakeIP): **~10–14 МБ**
  - WARP MASQUE туннель: **~5–6 МБ** (вместо 14–19 МБ у отдельного Go-процесса `usque`)
  - Автономный L3-туннель AWG 3.0 / 3.1 (`OpkgTunN`, без `amneziawg.ko`): **~5.4–6.3 МБ**
- **Пропускная способность на MT7621 (MIPS32, 1 поток, 10 МБ HTTP с VPS):**
  - Проверены все 26 клиентских протоколов в `sing-box`-режиме и все 20 протоколов в `firc-worker` (включая `VMess`, `Mieru TCP/UDP`, `Naive H2/H3`, `TUIC v5`, `Hysteria2`, `AnyTLS`, `TrustTunnel H2/H3`, `VLESS REALITY/XHTTP`).
  - L3 AWG 3.0 / 3.1 в userspace на MIPS32 (pure-Rust ChaCha20-Poly1305 без SIMD): **25–29 Мбит/с**, TTFB **35–38 мс** (на ARM64 с аппаратным `aws-lc` кратно быстрее; на MIPS32 при наличии ядерного `amneziawg.ko` ядро по-прежнему даёт 110–125 Мбит/с).

---

## Быстрая проверка на роутере Keenetic (Entware)

Скачайте бинарник под свою архитектуру из [Releases](https://github.com/vanomilah/awgm-core/releases) и положите в `/opt/bin/awgm-core`:

```sh
chmod +x /opt/bin/awgm-core

# Версия, сборка и поддерживаемые возможности
/opt/bin/awgm-core --version
/opt/bin/awgm-core version --json

# Валидация существующей конфигурации sing-box из awg-manager
/opt/bin/awgm-core check -C /opt/etc/awg-manager/singbox/config.d

# Проверка ссылок через firc-worker
/opt/bin/awgm-core firc-worker --list /tmp/links.txt
/opt/bin/awgm-core firc-worker --probe -t 10 /tmp/links.txt
```

---

## Сборка из исходников

Для хоста (x86_64/arm64 Linux, юнит- и интеграционные тесты):

```bash
cargo test --workspace
```

Кросс-сборка статических бинарников для всех 3 архитектур Keenetic (`aarch64`, `mipsel`, `mips`):

```bash
# Требуются musl cross-тулчейны (см. переменные AARCH64_CC / MIPSEL_CC / MIPS_CC в скрипте)
# и Rust nightly + rust-src для mipsel/mips (-Z build-std)
./scripts/build-keenetic.sh all

# Lite-профиль (без servers/scout, для роутеров с малой flash)
AWGM_PROFILE=lite ./scripts/build-keenetic.sh all
```

---

## Лицензия

[MIT](LICENSE)
