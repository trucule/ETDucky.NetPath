namespace ETDucky.NetPath;

internal static class HelpText
{
    public static string Get() =>
@"ETW NETPATH — HELP

WHAT THIS TOOL DOES
-------------------
Captures every network event your tracked processes generate during a
workload window and groups them into per-destination 'stories.' Each
story shows the full chronological chain of DNS → TCP → TLS → HTTP →
auth steps for one logical operation, with diagnostic verdicts
attached when a known failure pattern matches.

PROVIDERS CAPTURED
------------------
  DNS Client      every DNS query + answer, with rcode
  Kernel Network  TCP connect outcomes with timing
  Schannel        TLS handshake details and alert codes
  CAPI2           certificate chain validation results
  WinHTTP         HTTP request/response in native Windows apps
  WinINet         HTTP request/response in legacy/IE-stack apps
  Microsoft-Windows-AAD
                  WAM token brokering (Azure AD / Microsoft account)
  WebAuthN        FIDO2 / passkey events
  Kerberos        ticket requests and KDC errors
  NTLM            NTLM authentication
  LDAP-Client     LDAP bind / search failures
  WFP             Windows Filtering Platform firewall drops

The Stories tab merges events from all of these into a unified
chronological view per destination.

READING THE STORIES TAB
-----------------------
Each row is one (process, destination) pair. The Outcome column shows:
  Success  every step in the chain succeeded
  Partial  some steps succeeded, some failed
  Failed   every step in the chain failed

Double-click a story to see the full chronological step list. Each
step shows:
  source (which ETW provider it came from)
  kind   (DNS query / TCP connect / TLS handshake / HTTP / auth)
  detail (the human-readable line)
  outcome and timing

Verdicts attached to a story are the diagnosis engine's best guess at
what's actually wrong. Each verdict has a severity (Info / Hint /
Problem / Critical) and may have a Suggestion field with concrete
next-step advice.

VISIBILITY GAPS — THE 'RECOMMEND' TAB
-------------------------------------
ETW cannot see inside the HTTP stacks of:
  Chromium-based browsers (Chrome, Edge, Brave, Opera, Vivaldi)
  Electron apps (Teams, Slack, VS Code, Discord, ...)
  Firefox
  Java apps
  Python / Node.js / Go / curl / etc.

For these processes the tool sees DNS / TCP / TLS to the destination
but cannot read the HTTP request/response inside the runtime. When
this gap is detected, the Recommend tab shows the cheapest tool to
continue the investigation — e.g., 'chrome://net-export/' for Chrome,
F12 DevTools HAR export for any browser, JVM debug flags for Java.

ETW HANDLES THESE NATIVELY (no escalation needed):
  Outlook, Teams desktop, OneDrive, Office (use WinHTTP)
  .NET apps using HttpClient (uses WinHTTP)
  Internet Explorer / legacy WebView (uses WinINet)
  PowerShell Invoke-WebRequest / Invoke-RestMethod (uses WinHTTP)

For these, ETW has full HTTP visibility — request method, URL, status,
diagnostic headers. The Recommend tab will be empty when investigating
these apps.

SPECIAL NOTE ON MICROSOFT 365 SSO
----------------------------------
For Microsoft 365 / Azure AD sign-ins, the Microsoft-Windows-AAD
provider captures the token broker (WAM) flow even when the visible UI
is in Chromium-based Edge — because Edge uses WAM under the hood for
Microsoft accounts. So 'AADSTS53003 Conditional Access' style failures
DO appear in the Stories tab for browser sign-ins, even though raw
Chrome HTTP traffic would be invisible.

DIAGNOSIS RULES
---------------
The engine fires verdicts for these common patterns:
  DNS NXDOMAIN / SERVFAIL
  TCP connect failure (with DNS success — suggesting firewall / routing)
  TLS untrusted root CA / unknown_ca alert (TLS-inspection proxy)
  TLS protocol version mismatch
  Azure AD Conditional Access denial (AADSTS53003 / 50158 / 53000)
  Azure AD invalid grant / account locked (AADSTS50053 / 50057 / 50034)
  Kerberos KDC_ERR_S_PRINCIPAL_UNKNOWN (missing SPN)
  Kerberos KDC_ERR_PREAUTH_REQUIRED (info — usually normal)
  HTTP 401 (auth required)
  HTTP 403 (forbidden — policy block)

When no rule fires, no verdict appears. Read the raw step list to
form your own diagnosis; the lack of a verdict isn't a 'no problem'
signal, it's an 'I don't recognise this pattern' signal.

CAVEATS AND LIMITATIONS
-----------------------
- Windows-only. ETW is a Windows subsystem.
- Administrator required. Kernel ETW and most user-mode providers
  need elevation for cross-process visibility.
- 8 kernel sessions per host. The tool uses a private kernel session,
  so it coexists with PerfView, xperf, ProcDelta, AvProfiler, the
  ET Ducky agent, and other ETW capture tools. Only when all 8 slots
  are full does Start fail.
- Provider availability varies by Windows SKU. WebAuthN is Win10
  1903+. The AAD provider is most useful on tenant-joined or
  Microsoft-account-joined hosts. Missing providers are skipped
  silently rather than failing the capture.
- ETW event-payload field names occasionally shift between Windows
  builds. The tool extracts fields by name and falls back gracefully
  when a field is missing — better to capture an event with one
  missing field than to drop it entirely.
- We surface only WFP DROPS, not ALLOWS. The ALLOW event volume is
  enormous and isn't what users investigate.
- The DiagnosisEngine is intentionally conservative. False negatives
  (real problems that don't match a rule) are preferred over false
  positives. When unsure, read the raw step list.

TROUBLESHOOTING
---------------
'Could not start: Access denied'
  Run as Administrator.

'Could not start: The instance name is already in use'
  A previous NetPath session didn't clean up. Run:
    logman query -ets
  Find any 'ETDuckyNetPath_*' sessions and stop them with:
    logman stop <name> -ets

'Captured 0 events'
  Process filter didn't match. Try blank (system-wide) for diagnosis,
  then add a filter once you've identified which process is failing.

'Tons of events from kernel32.dll or system processes'
  Use a process filter. Without one, the tool captures every network
  event from every process — useful for diagnosis but noisy.

'Stories tab is mostly empty but capture ran'
  Most events filtered out. Check your process filter regex against
  the actual process name (basename with .exe suffix).
";
}
