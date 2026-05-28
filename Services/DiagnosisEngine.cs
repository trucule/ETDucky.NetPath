using System;
using System.Collections.Generic;
using System.Linq;
using ETDucky.NetPath.Models;

namespace ETDucky.NetPath.Services;

/// <summary>
/// Applies a small set of pattern-match rules over each ConnectionStory
/// to produce human-readable DiagnosisVerdicts. The rules are
/// deliberately conservative — we only fire a verdict when the pattern
/// is unambiguous (e.g., a specific Schannel alert, a recognised AADSTS
/// code, a Kerberos error name). When nothing matches, the story
/// renders without verdicts and the user reads the raw step list.
///
/// Rules are intentionally additive: a single story can pick up several
/// verdicts (e.g., "TLS cert chain untrusted" + "Likely TLS inspection
/// by corporate proxy"). The UI orders them by severity descending.
/// </summary>
public static class DiagnosisEngine
{
    public static IReadOnlyList<ConnectionStory> Diagnose(IReadOnlyList<ConnectionStory> stories)
    {
        var diagnosed = new List<ConnectionStory>(stories.Count);
        foreach (var st in stories)
        {
            var verdicts = new List<DiagnosisVerdict>();
            foreach (var rule in _rules)
            {
                var v = rule(st);
                if (v is not null) verdicts.Add(v);
            }
            verdicts.Sort((a, b) => b.Severity.CompareTo(a.Severity));
            diagnosed.Add(st with { Verdicts = verdicts });
        }
        return diagnosed;
    }

    // ── Rules ─────────────────────────────────────────────────────────
    // Each rule is a Func<ConnectionStory, DiagnosisVerdict?> — return
    // null when the pattern doesn't apply. Keep rules short and named
    // so the RuleName field is meaningful in diagnostics.

    private static readonly List<Func<ConnectionStory, DiagnosisVerdict?>> _rules = new()
    {
        DnsResolutionFailed,
        DnsServFail,
        TcpConnectFailed,
        TlsUntrustedRoot,
        TlsUnknownCa,
        TlsProtocolVersion,
        AadConditionalAccess,
        AadInvalidGrant,
        KerberosSpnUnknown,
        KerberosPreauthRequired,
        Http401WwwAuthenticate,
        Http403ServiceForbidden,
    };

    private static DiagnosisVerdict? DnsResolutionFailed(ConnectionStory st)
    {
        // If we see a DNS NXDOMAIN / NotImp / Refused, the host doesn't
        // exist from the resolver's perspective — pretty unambiguous.
        var dnsFails = st.Steps
            .Where(s => s.Source == EventSource.DnsClient && s.Outcome == "Fail")
            .ToList();
        if (dnsFails.Count == 0) return null;
        var detail = dnsFails[^1].Detail;
        if (detail.Contains("NXDOMAIN", StringComparison.OrdinalIgnoreCase))
        {
            return new DiagnosisVerdict(
                DiagnosisSeverity.Critical,
                $"DNS NXDOMAIN for {st.DestinationHostname}",
                "The resolver returned NXDOMAIN — the hostname doesn't exist " +
                "from the perspective of the DNS server queried. The app can't " +
                "proceed; this isn't a connection or auth issue.",
                "Check spelling. If correct, the wrong resolver is being used — " +
                "for internal hosts on a VPN, verify NRPT (Name Resolution Policy " +
                "Table) is routing the request to the corporate DNS server.",
                nameof(DnsResolutionFailed));
        }
        return null;
    }

    private static DiagnosisVerdict? DnsServFail(ConnectionStory st)
    {
        var hit = st.Steps.LastOrDefault(s =>
            s.Source == EventSource.DnsClient &&
            s.Detail.Contains("ServerFailure", StringComparison.OrdinalIgnoreCase));
        if (hit is null) return null;
        return new DiagnosisVerdict(
            DiagnosisSeverity.Problem,
            "DNS resolver returned SERVFAIL",
            "The configured DNS resolver acknowledged the query but couldn't " +
            "answer it (commonly: it's overloaded, mid-failover, or its " +
            "upstream is unreachable).",
            "Try a different resolver. `Resolve-DnsName <host> -Server 8.8.8.8` " +
            "in PowerShell will bypass the local resolver and confirm whether " +
            "the name itself resolves anywhere.",
            nameof(DnsServFail));
    }

    private static DiagnosisVerdict? TcpConnectFailed(ConnectionStory st)
    {
        var hit = st.Steps.LastOrDefault(s =>
            s.Source == EventSource.KernelNetwork && s.Outcome == "Fail");
        if (hit is null) return null;
        // Only fire when DNS succeeded — otherwise the TCP fail is just a
        // consequence of bad resolution and the DNS rule already explained.
        if (st.Steps.Any(s => s.Source == EventSource.DnsClient && s.Outcome == "Fail"))
            return null;
        return new DiagnosisVerdict(
            DiagnosisSeverity.Problem,
            $"TCP connect to {st.DestinationHostname} failed",
            "The hostname resolved but the TCP handshake didn't complete. " +
            "Likely causes: firewall (host-based or network), the destination " +
            "service is down, or routing to that IP is broken.",
            "Try `Test-NetConnection -ComputerName <host> -Port <port>` to " +
            "confirm. Check Firewall tab for any WFP drops on the same " +
            "destination — they'll name the rule that fired.",
            nameof(TcpConnectFailed));
    }

    private static DiagnosisVerdict? TlsUntrustedRoot(ConnectionStory st)
    {
        var hit = st.Steps.LastOrDefault(s =>
            s.Source == EventSource.Capi2 &&
            (s.Detail.Contains("UntrustedRoot", StringComparison.OrdinalIgnoreCase) ||
             s.Detail.Contains("UNTRUSTEDROOT", StringComparison.Ordinal)));
        if (hit is null) return null;
        return new DiagnosisVerdict(
            DiagnosisSeverity.Critical,
            "TLS cert chain ends in an untrusted root",
            "Cert chain validation failed because the root CA isn't in this " +
            "machine's trusted store. On a corporate network this almost " +
            "always means a TLS-inspection proxy (Zscaler, Bluecoat, " +
            "Palo Alto, BigCorp's own MITM appliance) is intercepting and " +
            "re-signing connections with a CA your machine doesn't trust.",
            "Confirm with your network team whether TLS inspection is enabled. " +
            "If yes, the inspection-proxy's root CA needs to be added to the " +
            "local machine's Trusted Root store (usually via GPO).",
            nameof(TlsUntrustedRoot));
    }

    private static DiagnosisVerdict? TlsUnknownCa(ConnectionStory st)
    {
        var hit = st.Steps.LastOrDefault(s =>
            s.Source == EventSource.Schannel &&
            s.Detail.Contains("unknown_ca", StringComparison.OrdinalIgnoreCase));
        if (hit is null) return null;
        return new DiagnosisVerdict(
            DiagnosisSeverity.Critical,
            "TLS handshake aborted with `unknown_ca`",
            "The server (or an intermediary) raised the `unknown_ca` TLS alert. " +
            "Same family of cause as untrusted-root: typically a TLS-inspection " +
            "proxy presenting a cert your client doesn't trust.",
            "Cross-reference with the Cert chain step — it should show which cert " +
            "in the chain failed validation.",
            nameof(TlsUnknownCa));
    }

    private static DiagnosisVerdict? TlsProtocolVersion(ConnectionStory st)
    {
        var hit = st.Steps.LastOrDefault(s =>
            s.Source == EventSource.Schannel &&
            s.Detail.Contains("protocol_version", StringComparison.OrdinalIgnoreCase));
        if (hit is null) return null;
        return new DiagnosisVerdict(
            DiagnosisSeverity.Problem,
            "TLS protocol version mismatch",
            "The client and server couldn't agree on a TLS version. Usually " +
            "this is a modern server refusing TLS 1.0/1.1 from a legacy client, " +
            "or a hardened client refusing to negotiate down to a deprecated " +
            "version the server still requires.",
            "Check the registry under HKLM\\SYSTEM\\CurrentControlSet\\Control\\" +
            "SecurityProviders\\SCHANNEL\\Protocols for any version that's been " +
            "disabled. If you control the server, verify it offers TLS 1.2+.",
            nameof(TlsProtocolVersion));
    }

    private static DiagnosisVerdict? AadConditionalAccess(ConnectionStory st)
    {
        var hit = st.Steps.LastOrDefault(s =>
            s.Source == EventSource.AzureAd &&
            (s.Detail.Contains("AADSTS53003", StringComparison.Ordinal) ||
             s.Detail.Contains("AADSTS50158", StringComparison.Ordinal) ||
             s.Detail.Contains("AADSTS53000", StringComparison.Ordinal)));
        if (hit is null) return null;
        return new DiagnosisVerdict(
            DiagnosisSeverity.Critical,
            "Azure AD Conditional Access denied the request",
            "Azure AD evaluated a Conditional Access policy against this sign-in " +
            "and blocked it. The specific AADSTS code indicates which policy " +
            "category fired (compliant device required, MFA required, location " +
            "block, etc.).",
            "In the Azure portal: Sign-in logs → find this sign-in → Conditional " +
            "Access tab shows which policy fired and why. Either bring the device " +
            "into compliance or update the policy exclusions.",
            nameof(AadConditionalAccess));
    }

    private static DiagnosisVerdict? AadInvalidGrant(ConnectionStory st)
    {
        var hit = st.Steps.LastOrDefault(s =>
            s.Source == EventSource.AzureAd &&
            (s.Detail.Contains("AADSTS50053", StringComparison.Ordinal) ||
             s.Detail.Contains("AADSTS50057", StringComparison.Ordinal) ||
             s.Detail.Contains("AADSTS50034", StringComparison.Ordinal) ||
             s.Detail.Contains("AADSTS70008", StringComparison.Ordinal)));
        if (hit is null) return null;
        return new DiagnosisVerdict(
            DiagnosisSeverity.Problem,
            "Azure AD rejected the credentials or grant",
            "Account-state class of failure: locked, disabled, doesn't exist, " +
            "or a previously-issued refresh token has expired. Specific cause " +
            "is in the AADSTS code in the step detail.",
            "Verify the account state in Azure AD admin centre. If a service " +
            "principal, check the client-secret / certificate expiry.",
            nameof(AadInvalidGrant));
    }

    private static DiagnosisVerdict? KerberosSpnUnknown(ConnectionStory st)
    {
        var hit = st.Steps.LastOrDefault(s =>
            s.Source == EventSource.Kerberos &&
            s.Detail.Contains("KDC_ERR_S_PRINCIPAL_UNKNOWN", StringComparison.Ordinal));
        if (hit is null) return null;
        return new DiagnosisVerdict(
            DiagnosisSeverity.Critical,
            "Kerberos: target SPN unknown to the KDC",
            "The KDC doesn't recognise the Service Principal Name (SPN) the " +
            "client is requesting a ticket for. The service either has no SPN " +
            "registered, or it's registered on the wrong account.",
            "Run `setspn -L <service-account>` on a DC to see what SPNs the " +
            "account has. The target SPN from the step detail must appear there.",
            nameof(KerberosSpnUnknown));
    }

    private static DiagnosisVerdict? KerberosPreauthRequired(ConnectionStory st)
    {
        var hit = st.Steps.LastOrDefault(s =>
            s.Source == EventSource.Kerberos &&
            s.Detail.Contains("KDC_ERR_PREAUTH_REQUIRED", StringComparison.Ordinal));
        if (hit is null) return null;
        return new DiagnosisVerdict(
            DiagnosisSeverity.Info,
            "Kerberos pre-auth required (usually normal)",
            "The KDC requested pre-authentication. By itself this is a routine " +
            "step in the AS-REQ exchange. Only treat as a problem if the client " +
            "didn't follow up with a successful AS-REP shortly after.",
            null,
            nameof(KerberosPreauthRequired));
    }

    private static DiagnosisVerdict? Http401WwwAuthenticate(ConnectionStory st)
    {
        var hit = st.Steps.LastOrDefault(s =>
            (s.Source == EventSource.WinHttp || s.Source == EventSource.WinINet) &&
            s.Detail.Contains(" → 401", StringComparison.Ordinal));
        if (hit is null) return null;
        return new DiagnosisVerdict(
            DiagnosisSeverity.Hint,
            "HTTP 401 received — authentication required",
            "The server requires authentication and the request either had no " +
            "credentials or invalid ones. If this is the first request, 401 is " +
            "expected as the start of a challenge/response cycle.",
            "Check whether a follow-up request with `Authorization:` succeeded. " +
            "If no follow-up appears, the client gave up — investigate why " +
            "(missing creds, NTLM/Kerberos failure in the Auth tab, etc.).",
            nameof(Http401WwwAuthenticate));
    }

    private static DiagnosisVerdict? Http403ServiceForbidden(ConnectionStory st)
    {
        var hit = st.Steps.LastOrDefault(s =>
            (s.Source == EventSource.WinHttp || s.Source == EventSource.WinINet) &&
            s.Detail.Contains(" → 403", StringComparison.Ordinal));
        if (hit is null) return null;
        return new DiagnosisVerdict(
            DiagnosisSeverity.Problem,
            "HTTP 403 — authenticated but not authorised",
            "The server accepted the credentials but rejected the request. The " +
            "user / app doesn't have permission for this resource, or a " +
            "service-side policy (geo, IP allowlist, app assignment) refused it.",
            "Check the response headers in the step detail — many services " +
            "(Azure AD, Microsoft Graph, Office 365) put a structured error " +
            "code in `x-ms-diagnostics` that identifies the exact policy.",
            nameof(Http403ServiceForbidden));
    }
}
