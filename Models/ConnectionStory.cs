using System;
using System.Collections.Generic;

namespace ETDucky.NetPath.Models;

/// <summary>
/// One logical network operation: a destination hostname (or bare IP
/// if the operation was IP-direct), the resolved IP(s), the chronological
/// chain of events that targeted it (DNS → TCP → TLS → HTTP → auth),
/// and any DiagnosisVerdicts the rules engine attached.
///
/// "Stories" are the unit the Stories tab renders. They're built post-
/// capture by ConnectionStoryBuilder from the typed events.
/// </summary>
public sealed record ConnectionStory(
    string               DestinationHostname,  // "outlook.office365.com" — empty if IP-direct
    string[]             ResolvedAddresses,
    int                  ProcessId,
    string               ProcessName,
    DateTime             FirstEventUtc,
    DateTime             LastEventUtc,
    string               Outcome,              // "Success" / "Failed" / "Partial"
    IReadOnlyList<StoryStep>       Steps,
    IReadOnlyList<DiagnosisVerdict> Verdicts
);

/// <summary>
/// One chronological step in a story. Type tells the UI which icon /
/// colour to use; Detail is the one-line human description ("TLS 1.3
/// handshake completed, X25519, h2"); RawSource points back to the
/// originating typed event for drill-down.
/// </summary>
public sealed record StoryStep(
    DateTime    TimestampUtc,
    EventSource Source,
    string      StepKind,    // "DNS query" / "TCP connect" / "TLS handshake" / "HTTP GET" / "AAD token"
    string      Detail,      // human-readable one-liner
    string      Outcome,     // "OK" / "Fail" / "Pending"
    long        DurationMicroseconds
);

/// <summary>
/// One diagnosis attached by a rule. Severity drives sort order in the
/// UI; Confidence is informational (some rules pattern-match
/// unambiguously, others guess). Suggestion is the next-step advice.
/// </summary>
public sealed record DiagnosisVerdict(
    DiagnosisSeverity Severity,
    string            Title,        // short summary line
    string            Explanation,  // 1–3 sentences
    string?           Suggestion,   // null when there's no actionable next step
    string            RuleName      // for debugging — which rule fired
);

public enum DiagnosisSeverity
{
    Info,
    Hint,
    Problem,
    Critical,
}
