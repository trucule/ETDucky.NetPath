# ET Ducky NetPath

NetPath is a Windows tool for diagnosing a network failure from end to end. It
records the DNS, TCP, TLS, HTTP, and authentication events that the tracked
processes generate while you reproduce the failure. It groups the events into
one story per destination and attaches a verdict to each story whose events
match a known failure pattern.

The tool is open source under the [Apache License 2.0](LICENSE). It runs
locally and has no telemetry and no cloud service. The portable build runs
without an installer.

NetPath is built on `Microsoft.Diagnostics.Tracing.TraceEvent`, the library
PerfView uses.

## What it does

The window has six tabs.

- "Record" starts and stops a capture. Enter a process pattern such as
  `outlook|teams|chrome`, or leave the field blank to capture every process.
  Click "Start capture", reproduce the failure, and click "Stop". The tool
  runs one kernel ETW session and one user-mode ETW session for the length of
  the capture.
- "Stories" has one row for each process and destination host, with the
  outcome, the step count, and the top verdict. Double-click a row to read its
  steps in time order (DNS, TCP, TLS, HTTP, authentication) and every verdict
  attached to the story.
- "Auth failures" lists each Kerberos, NTLM, LDAP, and Azure AD failure in the
  capture with the result code of its protocol.
- "Firewall drops" lists each packet the Windows Filtering Platform (WFP)
  dropped, with the firewall rule and the layer that dropped it.
- "Recommend" applies when the failing process has its own HTTP stack, as
  Chromium, Firefox, Java, Python, and Node do. It gives instructions you can
  copy for the next tool to use, such as `chrome://net-export`, a browser HAR
  export, or JVM debug flags.
- "Help" explains what each ETW provider records and where it records nothing.

The diagnosis is deterministic. `DiagnosisEngine` applies a small set of
pattern rules to event payloads such as TLS alert names, AADSTS codes, and
Kerberos KDC errors. There is no AI. The same capture gives the same verdicts
on every run.

A capture can be saved as a JSON report with "Save report...".

## Why this exists

A network failure usually shows at the application layer as a blank page, a
page that keeps loading, or a connection error. The cause is lower in the
stack, in DNS, TCP, TLS, a firewall, a proxy, or authentication. NetPath
records events from each layer during one capture and orders them by time for
each connection, so the failing step and the symptom appear in one list.

Findings the tool is built to surface:

- A name resolves through the wrong DNS server (corporate or public), which
  points at the Name Resolution Policy Table (NRPT) rules of a VPN profile.
- TCP connections to one address fail because a Windows Firewall rule drops
  outbound traffic to its subnet. The "Firewall drops" tab shows the rule.
- TLS chain validation fails with UntrustedRoot because a TLS inspection proxy
  presents a certificate chain the machine does not trust.
- Azure AD Conditional Access denies a sign-in with AADSTS53003. The verdict
  gives the policy category and the Azure portal page to check.
- Kerberos returns KDC_ERR_S_PRINCIPAL_UNKNOWN for a SQL Server service
  principal name (SPN). The verdict reports a missing SPN on the service
  account and gives the `setspn` command that verifies it.

## Download

Signed Windows executables are published on the [Releases](../../releases)
page in two forms.

`ETDucky.NetPath.exe` is a portable single-file build. Download it, open its
Properties, tick "Unblock" to clear the mark of the web, and run it. Nothing
is installed. Delete the file to remove it.

`ETDuckyNetPathSetup-<version>.exe` installs the same executable to
`C:\Program Files\ETDucky\NetPath` with a Start Menu shortcut and a Programs
and Features entry, for deployment tools that expect an installer. The first
line below installs silently and the second uninstalls silently.

```
ETDuckyNetPathSetup-<version>.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-
"C:\Program Files\ETDucky\NetPath\uninstall\unins000.exe" /VERYSILENT /NORESTART
```

A detection rule can read `DisplayVersion` under
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{E8965058-5476-402A-9044-AAB8B7F49EBB}_is1`
in the 64-bit registry view. `SHA256SUMS.txt` on the release has the hash of
each file.

The tool requires Administrator because kernel ETW sessions require it. The
manifest requests elevation, so Windows shows one UAC prompt at launch.

## Build from source

Building requires Windows 10 version 2004 (build 19041) or later and the .NET
10 SDK.

```powershell
git clone https://github.com/trucule/ETDucky.NetPath.git
cd ETDucky.NetPath
dotnet build -c Release
```

The command below publishes a self-contained single-file executable.

```powershell
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
```

Packages are restored in locked mode in CI against the committed
`packages.lock.json` files. A dependency that resolves differently from the
lock file fails the build. Update a lock file by running `dotnet restore` and
committing the result.

## Tests and quality gates

```powershell
dotnet test tests/ETDucky.NetPath.Tests -c Release
python tools/check-ccn.py
```

The complexity check needs `pip install lizard`. CI runs both commands on
every push and pull request and holds the code to four rules:

- Warnings are errors, at the analyzer level set in the project file.
- No function is above cyclomatic complexity 15.
- The tests pass.
- The mutation score is at least 95 percent.

For the mutation score, Stryker.NET makes small edits to the logic files named
in `tests/ETDucky.NetPath.Tests/stryker-config.json` and reruns the tests. An
edit that no test notices counts against the score. The CI log names each one.
To run it locally, install the tool with
`dotnet tool install -g dotnet-stryker` and run `dotnet stryker` in the test
project folder.

The window and the live ETW capture code are not mutation tested, because unit
tests cannot reach them.

## How it works

### Capture

The capture uses two ETW sessions.

| Session | Providers | Purpose |
|---|---|---|
| Private kernel | Kernel-Network, Process | TCP connect timing and process tracking |
| User-mode | DNS-Client, Schannel, CAPI2, WinHTTP, WinINet, AAD, WebAuthN, Kerberos, NTLM, LDAP-Client, WFP | Every other layer of the stack |

The process pattern is a regular expression matched against the image file
name. A process is tracked when its image matches or when its parent is
already tracked, so Outlook, its embedded WebView2, and the WebView2 renderer
are captured together. A blank pattern or `*` captures every process.

User-mode events pass through the dynamic parser in TraceEvent, which decodes
any provider with a published manifest. The tool copies the fields it needs,
such as `QueryName`, `TargetName`, and `ErrorCode`, into typed event records.
An unexpected payload layout does not stop the capture.

### Story building

After "Stop", the raw event queues drain into a snapshot. Events are grouped
by process ID and destination host. The destination comes from a different
field for each event type.

| Event | Destination key |
|---|---|
| DNS | Query name |
| TCP | Host name from the DNS answers in the capture, or the bare IP address |
| TLS | Server name indication (SNI) |
| HTTP | URL host |
| AAD | Resource or scope |
| Authentication | SPN or target |

The events in each group are sorted by time and become the steps of the story.
Each step has a source, a kind, a detail, an outcome, and a timing.

### Diagnosis

The pattern rules run over the steps of each story. A rule matches only an
unambiguous pattern, such as a specific Schannel alert name, a known AADSTS
code, or a Kerberos `KDC_ERR_*` identifier. A match produces a verdict with a
severity, an explanation, and a suggested next step.

The current rules cover:

- DNS NXDOMAIN and SERVFAIL
- TCP connect failure after a successful DNS lookup
- TLS untrusted root, unknown CA, and protocol version
- Azure AD Conditional Access (AADSTS53003, 50158, 53000)
- Azure AD invalid grant (AADSTS50053, 50057, 50034, 70008)
- Kerberos KDC_ERR_S_PRINCIPAL_UNKNOWN
- Kerberos KDC_ERR_PREAUTH_REQUIRED, reported as informational
- HTTP 401 and HTTP 403

A story with no verdict means that no rule matched its events. It does not
mean the connection had no problem, so read the steps of that story yourself.

### Visibility gaps

`HttpStackDetector` identifies the HTTP stack of each process from its image
name (Chromium, Firefox, Java, Python, Node, and others). When a story has TLS
events and no HTTP events, the tool adds a hint with the next tool to use. The
hint is `chrome://net-export/` for Chromium, the JVM flag
`-Djavax.net.debug=ssl:handshake` for Java, and `NODE_DEBUG=http` for Node.

## Architecture

```
ETDucky.NetPath/
|-- MainForm.cs                    Six tabs
|-- Program.cs
|-- HelpText.cs                    Content of the Help tab
|-- app.manifest                   requireAdministrator
|-- app.ico
|-- Models/
|   |-- NetworkEvents.cs           Typed event records (DNS, TCP, TLS, and others)
|   |-- ConnectionStory.cs         One story per destination, with steps and verdicts
|   |-- CaptureSession.cs          One lock-free queue per event source
|   `-- CaptureSummary.cs          Top-level result and escalation hints
|-- Services/
|   |-- ProcessTracker.cs          Tracked PID set and child following
|   |-- NetworkCapture.cs          Two ETW sessions and event dispatch
|   |-- ConnectionStoryBuilder.cs  Groups events into stories
|   |-- DiagnosisEngine.cs         Pattern rules that produce verdicts
|   |-- HttpStackDetector.cs       HTTP stack detection and escalation hints
|   `-- ResultExporter.cs          JSON save and load, in a versioned envelope
|-- tests/
|   `-- ETDucky.NetPath.Tests/     xunit tests and the Stryker configuration
`-- tools/
    `-- check-ccn.py               Complexity gate run by CI
```

The project has no external services and no reference to `ETDucky.Core`. It
builds on its own.

## Caveats

- Windows only. ETW is a Windows subsystem.
- Administrator required. Kernel ETW and most user-mode providers need
  elevation to record other processes.
- The host limit is 8 concurrent kernel sessions. The tool uses a private
  kernel session and coexists with PerfView, xperf, ProcDelta, AvProfiler, the
  ET Ducky agent, and other ETW capture tools. "Start capture" fails only when
  all 8 slots are in use.
- Browser HTTP detail is limited. ETW records DNS, TCP, and TLS for Chromium,
  Firefox, and Electron processes, but it does not record the HTTP requests
  and responses inside the HTTP stack of the browser. The "Recommend" tab
  gives the tool that does.
- Provider availability varies by Windows edition and build. WebAuthN needs
  Windows 10 version 1903 or later. The AAD provider reports most on hosts
  joined to Azure AD or signed in with a Microsoft account. A provider that is
  missing is skipped without a message.
- The pattern rules are conservative. A real problem that matches no rule gets
  no verdict. A missing verdict is preferred over a wrong verdict.
- The "Firewall drops" tab shows drops only. Allowed packets are not recorded
  because of their volume.

## Relationship to ET Ducky

ET Ducky (https://etducky.com) is a commercial endpoint management platform.
Its agent uses ETW on Windows and eBPF on Linux for continuous kernel
observability across a fleet, with AI-assisted diagnosis. NetPath is the
standalone, manual, single-machine version of one investigation the agent runs
continuously. The two are independent repositories.

## License

[Apache License 2.0](LICENSE). Free for any use, commercial or otherwise, with
a patent grant and trademark protection. See LICENSE for the full terms.

Contributions submitted as pull requests are accepted under the same license.
By submitting a pull request you confirm you have the right to license your
contribution this way.

## Contributing

Pull requests are welcome. The codebase is small. Useful directions:

- More diagnosis rules, such as proxy authentication (407 responses with
  Proxy-Authenticate), QUIC failures, IPv6 fallback, and path MTU discovery
  problems.
- Broader AADSTS coverage in `DiagnosisEngine.cs`. Azure AD has hundreds of
  error codes and only the most common are mapped.
- More HTTP stack families in `HttpStackDetector.cs`, so hints appear for
  runtimes such as Rust reqwest, .NET Framework HttpClient over SslStream, and
  curl in WSL.
- A set of verdicts for common SaaS endpoints such as Microsoft 365,
  Salesforce, Slack, and GitHub.
