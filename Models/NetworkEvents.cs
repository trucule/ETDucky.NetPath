using System;

namespace ETDucky.NetPath.Models;

// ── One file per event type would be cleaner architecturally, but the
//    records are small, immutable, and always consumed together — a
//    single file lets the reader see the whole event vocabulary at once.
//    Same pattern AvProfiler uses for its small model records.

/// <summary>Source provider for an event — drives the row colour / tab routing in the UI.</summary>
public enum EventSource
{
    DnsClient,
    KernelNetwork,
    Schannel,
    Capi2,
    WinHttp,
    WinINet,
    AzureAd,         // Microsoft-Windows-AAD (WAM token broker)
    WebAuth,         // Microsoft-Windows-WebAuthN
    Kerberos,
    Ntlm,
    LdapClient,
    Wfp,
}

/// <summary>
/// One DNS query/answer pair. ResponseCode is the standard DNS rcode
/// (NoError=0, FormErr=1, ServFail=2, NXDOMAIN=3, NotImp=4, Refused=5,
/// ...). ResolvedAddresses is empty when the query failed or returned no
/// answer records.
/// </summary>
public sealed record DnsEvent(
    DateTime TimestampUtc,
    int      ProcessId,
    string   QueryName,         // e.g. "outlook.office365.com"
    int      QueryType,         // 1=A, 28=AAAA, 5=CNAME, 16=TXT, etc.
    int      ResponseCode,
    string[] ResolvedAddresses,
    long     DurationMicroseconds
);

/// <summary>
/// One TCP connection event. Outcome is "Connected" / "Refused" /
/// "TimedOut" / "Reset" / "Dropped". DurationMicroseconds is wall-clock
/// from SYN-out to the terminating event (SYN-ACK for success, RST for
/// refused, etc.).
/// </summary>
public sealed record TcpEvent(
    DateTime TimestampUtc,
    int      ProcessId,
    string   DestAddress,
    int      DestPort,
    string   Outcome,
    long     DurationMicroseconds,
    int      RetransmitCount     // 0 for healthy connects
);

/// <summary>
/// One TLS handshake from Schannel. Outcome is "Completed" or the
/// TLS alert name ("handshake_failure", "bad_certificate",
/// "unknown_ca", "protocol_version", "certificate_expired", etc.).
/// </summary>
public sealed record TlsEvent(
    DateTime TimestampUtc,
    int      ProcessId,
    string   ServerName,         // SNI sent by client
    string   ProtocolVersion,    // "TLS 1.3", "TLS 1.2"
    string   CipherSuite,        // empty if handshake didn't reach this point
    string   Outcome,
    string?  AlertDescription    // null when outcome=Completed
);

/// <summary>
/// One CAPI2 certificate-chain validation. Verdict is "Trusted" or a
/// CRYPT_E_* / CERT_E_* error name (UntrustedRoot, Expired, Revoked,
/// CnNoMatch, ChainNoTrust, etc.).
/// </summary>
public sealed record CertValidationEvent(
    DateTime TimestampUtc,
    int      ProcessId,
    string   SubjectCommonName,
    string   IssuerCommonName,
    string   Verdict,
    string?  FailingCertCn       // null when Verdict=Trusted
);

/// <summary>
/// One HTTP request/response from WinHTTP or WinINet. StatusCode is 0
/// when the request never completed (connection failure, abort, etc.).
/// Headers carries any response headers we recognise as diagnostic
/// (`x-ms-diagnostics`, `www-authenticate`, etc.) — we don't store
/// arbitrary headers to keep payloads small and avoid leaking PII.
/// </summary>
public sealed record HttpEvent(
    DateTime              TimestampUtc,
    int                   ProcessId,
    EventSource           Stack,           // WinHttp or WinINet
    string                Method,
    string                Url,
    int                   StatusCode,
    string                Outcome,         // "Completed" / "Aborted" / "Timeout"
    System.Collections.Generic.IReadOnlyDictionary<string, string> DiagnosticHeaders
);

/// <summary>
/// One Web Account Manager (WAM) event — Microsoft-Windows-AAD provider.
/// Captures Azure AD / Microsoft account token brokering done on behalf
/// of native apps (Outlook, Teams, Office) and Edge. ErrorCode is the
/// AADSTS code or 0 on success.
/// </summary>
public sealed record AadEvent(
    DateTime TimestampUtc,
    int      ProcessId,
    string   ClientId,           // calling app's AAD client ID
    string   Resource,           // requested resource / scope
    int      ErrorCode,          // AADSTS code, 0 = success
    string?  ErrorDescription
);

/// <summary>
/// One auth event from Kerberos / NTLM / LDAP-Client. ResultCode is
/// the protocol-specific status — Kerberos KDC error
/// (KDC_ERR_S_PRINCIPAL_UNKNOWN etc.), NTLM error, LDAP result code.
/// </summary>
public sealed record AuthEvent(
    DateTime    TimestampUtc,
    int         ProcessId,
    EventSource Protocol,        // Kerberos / Ntlm / LdapClient
    string      Target,          // SPN / NTLM target / LDAP server
    string      ResultCode,
    string?     ResultDescription
);

/// <summary>
/// One Windows Filtering Platform (WFP) event. We only surface DROPS
/// because the ALLOW events are far more frequent and aren't usually
/// what the user is investigating. FilterName is the rule that fired
/// (or its GUID when no friendly name resolves).
/// </summary>
public sealed record FirewallEvent(
    DateTime TimestampUtc,
    int      ProcessId,
    string   RemoteAddress,
    int      RemotePort,
    string   Protocol,           // TCP / UDP
    string   FilterName,
    string?  LayerName           // ALE_AUTH_CONNECT_V4 etc.
);
