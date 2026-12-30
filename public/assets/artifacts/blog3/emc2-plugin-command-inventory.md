# EmC2 / Azalea RAT — full plugin and command-type inventory

Companion artifact to [the write-up](https://muff-in.github.io/blog/emc2-ai-operated-rat-analysis/).

Recovered statically from the agent's own `plugins/manifest.json` (ground truth) and the
client-side command dispatch in `EmC2Client.dll`
(SHA-256 `76d59d89e7d212b982e9d1a56e3262cfae6055e0b91af25d289856a327945566`). Nothing was
executed. The `.bin` plugin **implementations** are AES-wrapped and were not recovered, so the
command types below are the controller's view, not the decompiled module internals.

**29 plugins, 53 distinct command types**, tiered by `MinPlan` (subscription gate).
MinPlan distribution: Plan 0 = 1, Plan 1 = 8, Plan 2 = 3, Plan 3 = 17.

| Plan | Plugin | Id | Cmd types | Notes (from manifest `Description`) |
|---|---|---|---|---|
| 0 | MinimalStager | 25 | — | minimal stager |
| 1 | Agent (core) | 0 | — | Core EmC2 Agent, v1.21.15 |
| 1 | SystemInfo | 1 | 8150 | host info |
| 1 | SystemControl | 11 | 12003–12004 | power / session control |
| 1 | EventLog | 12 | 8152–8153 | event-log read |
| 1 | NetworkConnections | 10 | 8151 | netstat |
| 1 | RemoteAudio | 27 | 11300–11302 | mic capture |
| 1 | WebcamCapture | 15 | 11200–11203 | webcam |
| 1 | HRDP | 23 | 19002–19008 | RDP via **TermWrap** wrapper + **hidden backdoor admin** |
| 2 | Stealer | 5 | 9800, 20000/20002/20004/20005/20006/20007 | browsers (pw/cookies/history/bookmarks), wallets, messengers, VPN, gaming; `Stealer.bin` v1.15.0 |
| 2 | Miner | 26 | 4610–4611 | **xmrig** via **transacted hollowing** |
| 2 | AnyDesk | 8 | 19000–19001 | install + **backdoor account** |
| 3 | CredentialDump | 2 | 16000, 16006 | Credential Manager / SAM / DPAPI / **DCSync** / fake-login; `CredentialDump.bin` |
| 3 | KernelExploits | 6 | 9200–9202 | CVE-2024-26229 / -30088 / -35250; `KernelExploits.bin` |
| 3 | AntivirusKiller | 22 | 9307 | disable Defender + add exclusions |
| 3 | Rootkit | 24 | 9308 | **hides / protects agent process + on-disk binary** |
| 3 | GetSystem | 16 | 9205 | token → SYSTEM |
| 3 | LocalServiceToSystem | 7 | 9203 | BadPotato-style |
| 3 | GenericPrivEsc | 18 | 9207 | generic LPE |
| 3 | PrivEscFinder | 17 | 9206 | LPE enumeration |
| 3 | LateralMovement | 9 | 9600 | SCM lateral |
| 3 | NetworkScan | 4 | 18000–18005 | subnet / port scan |
| 3 | InjectShellcode | 13 | 9801 | shellcode inject |
| 3 | RemoteInjector | 19 | 9802 | remote process inject |
| 3 | LogWipe | 14 | 14500 | clear logs |
| 3 | Heatmap | 3 | 9650 | activity heatmap |
| 3 | Loader | -1 | — | payload loader v1.12.1 |
| 3 | NativeLoaderDLL | 20 | — | native DLL loader |
| 3 | NativeLoaderReflectiveDLL | 21 | — | reflective DLL loader |

## `run_privesc` keys beyond the plugin manifest

The MCP `run_privesc` tool exposes privilege-escalation keys that are **not** all present in the
plugin manifest, including recent, actively-exploited LPEs:

```
ICMLuaUtil, BadPotato, GetSystemService, GetSystemTaskScheduler,
CVE202426229, CVE202430088, CVE202435250, GenericPrivEscRedSun,
CVE202562215, CVE202438193, CVE202640369, CVE202681963
```

- `CVE-2024-38193` (AFD WinSock LPE) and `CVE-2025-62215` (Windows Kernel race; CISA KEV, Nov 2025)
  are confirmed real.
- `CVE-2026-40369` and `CVE-2026-81963` are the identifiers EmC2 uses internally; I could not verify
  them against a public CVE database.
