# EmC2 / Azalea RAT — full indicator list (defanged)

Companion artifact to [the write-up](https://muff-in.github.io/blog/emc2-ai-operated-rat-analysis/).
All indicators defanged. Passive data only; no attacker infrastructure was contacted to build this
list. Confidence is per row. Treat all network infrastructure as potentially live.

## Family / identity

- EmC2 = operator rebrand of **Azalea RAT v1.13.3 / AzaleaControl** MaaS. Defender: `Trojan:MSIL/AzaleaRat`.
- Un-rebranded tells in `EmC2Client.dll`: ~150 UTF-16 `Azalea` strings, `/Azalea.Client;V1.13.3;component/…` BAML/XAML pack URIs.

## Network

| Indicator | Type | Role | Confidence |
|---|---|---|---|
| `91.92.33[.]129` | IPv4 | Build/control console + open directory (DEDIK, AS207043, DE) | High |
| `91.92.33[.]129:8080` | ip:port | Open directory / HTTP staging | High |
| `91.92.33[.]129:8443` | ip:port | TLS C2 beacon (CN=`WIN-PNVD3SAON7A`) | High |
| `91.92.33[.]129:9922` | ip:port | Telemetry sink (`PUT /put?name=`) | High |
| `91.92.33[.]129:58321` | ip:port | Additional non-TLS embedded-server port | High |
| `91.92.33[.]129:1337` | ip:port | Windows RDP relocated from 3389 (`lab_rdp1337.ps1`) | High |
| `91.92.33[.]129:2222` | ip:port | Additional listener (likely SSH) | Medium |
| `172.93.215[.]222:8443` | ip:port | **Production agent C2**, baked into builds (DataWagon, AS27176, US, bulletproof) | High |
| `172.93.215[.]0/24` | CIDR | Operator subnet | Medium |
| `172.93.215[.]118` | IPv4 | Sibling C2/botnet, 16 TI sources, last seen 2026-12-21 (ports 8088/8090/8099) | High |
| `45.141.235[.]151:1337` | ip:port | Operator access / jump host, self-signed TLS (DEDIK, AS207043, NL) | Med-High |
| `93.152.220[.]184` | IPv4 | Operator panel `main./easy.maxxxxx[.]co` (DEDIK, AS207043, NL) | Medium |
| `bluedolphin-ip[.]com` → `185.19.40[.]216` | Domain → IPv4 | JP lure delivery host (1337 Services, AS210558); lookalike of legit `bluedolphin.io` | High |
| `imnotabotcheck[.]com` | Domain | ClickFix fake-bot delivery lure → C2 | High |
| `githublabs[.]com` | Domain | ClickFix delivery lure (GitHub typosquat) → C2 | High |
| `195.10.205[.]148` | IPv4 | Historical `imnotabotcheck[.]com` resolution (Hostkey, RU, ~May 2026) | Medium |
| `azaleacontrol[.]biz` | Domain | Azalea vendor MaaS site (license/crypt API); string in DLL | High |
| `emc2control[.]biz` | Domain | Vendor backend string in DLL | Medium |
| `2cme.tpyrcorex[.]com` | Domain | "Xerocrypt" crypter-SaaS ("xerocrypt" reversed); string in DLL | Medium |
| `azaleac2arvqdxvl5n5ko2a252tabn57ayp45eylggvyvhm3japob2yd[.]onion` | Onion | Vendor Tor mirror string in DLL | Medium |
| `hxxps://temp[.]sh/LvphV/drop.exe` | URL | Operator test payload | Medium |
| `hxxps://temp[.]sh/NhcNI/kraken_drop.exe` | URL | Operator test payload | Medium |

## Crypter-as-a-service

- `hxxps://2cme[.]tpyrcorex[.]com/k5vnuy1crgda/v1/crypt` — Xerocrypt crypt endpoint, UA `EmC2/1.0`, polls `/result`.
- Vendor API `azaleacontrol[.]biz/api/{auth,crypt,stubs}/…`, UA `AzaleaControl/1.0`.
- A static `Authorization: Bearer` token for the Xerocrypt API is embedded in `EmC2Client.dll` (value withheld; account-identifying takedown lever).

## Host / file

| Indicator | Type | Notes |
|---|---|---|
| `76d59d89e7d212b982e9d1a56e3262cfae6055e0b91af25d289856a327945566` | SHA-256 | `EmC2Client.dll` (MVID `a1125387-dd37-45b6-a686-4a4b67249d3a`) |
| `4eb69546fb933d1116eb9ea3966ab7d04b963b2011e2f8d3e66a902ee95cfb18` | SHA-256 | JP lure ZIP `広告運用シミュレーションテンプレート_2026.zip` (40,814,067 B) |
| `004b99221d8ec37cb5bd58cc4242b8c9130ed459e035d7238805a07be6bbecc1` | SHA-256 | ELF Mirai/Gafgyt/Hajime to same IP (VT 34/69; link to EmC2 operator unproven) |
| `WIN-PNVD3SAON7A` | TLS cert CN | Self-signed C2 cert on :8443 |
| `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA6Z6Ou4c9ohidQiHavlE0J62X8tJVfo7Nv+d/tQJyKJ administrator@WIN-PNVD3SAON7A` | SSH key | Operator persistence (`installkey.ps1`) |
| `emc2agentwatch` | Scheduled task | Agent watchdog (every 1 min) |
| `C:\emc2\`, `C:\agents\a.exe` | Path | Host artifacts; Defender exclusions added for `C:\emc2`, `EmC2Client.exe`, `.bin` |
| `EmC2Client.exe` / `.dll` / `.pdb` | Filename | Operator C2 client + debug symbols |
| `clean_agents5.db` / `agents.db` | Filename | Operator agent/stealer DB (119 dumps / 21 GUIDs, machine-id fields blank; fleet size unproven) |

## Other JP lure filenames (from logs)

- `DOC_REF_JP_20261130_業務進捗経過表_および_関連根拠資料.zip` ("Work-Progress Report + Related Supporting Materials")
- `UPDATE_TEST_更新確認.zip` ("Update Confirmation")

## Personas (attribution leads, low-medium)

- `maxxmine` / `maxxxx` ("MaxMine"); emails `maxxmine@proton[.]me`, `jokiestpunt@proton[.]me`.
- `testuotojas` (Lithuanian for "tester") on the operator's own test box.
- Build artifact `maxxminer-20261128-085917-9ae5.exe`.
- DEDIK RIPE maintainer `mnt-bg-eurocrypt-1`; registrant admin name `HRAMCOVS EDUARDS` (provider/registrant-side, not an operator identification).

## Abuse / takedown contacts

- `91.92.33[.]129` → DEDIK SERVICES (DE): `abuse@dedik[.]io` (RIPE AR78383-RIPE)
- `172.93.215[.]222` → DataWagon (US): `abuse@datawagon[.]com`; parent AS20278 Nexeon `abuse@nexeontech[.]com`
- `185.19.40[.]216` → 1337 Services GmbH (AS210558)
- `195.10.205[.]148` → Hostkey (RU): RIPE AR80367-RIPE
- Japan targeting → JPCERT/CC
