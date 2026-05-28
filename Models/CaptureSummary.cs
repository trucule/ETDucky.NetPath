using System;
using System.Collections.Generic;

namespace ETDucky.NetPath.Models;

/// <summary>
/// Top-level result of a capture + analysis cycle. Consumed by the UI
/// tabs and the JSON exporter. Raw events are retained so a saved
/// report can be re-analysed by a later build with smarter rules
/// without having to re-run the capture.
/// </summary>
public sealed record CaptureSummary(
    DateTime                          CapturedUtc,
    double                            DurationSeconds,
    string                            ProcessFilter,
    string?                           Description,
    int                               EventsCaptured,
    IReadOnlyList<ConnectionStory>    Stories,
    IReadOnlyList<AuthEvent>          AuthFailures,
    IReadOnlyList<FirewallEvent>      FirewallDrops,
    IReadOnlyList<EscalationHint>    EscalationHints,  // visibility-gap recommendations from HttpStackDetector
    DrainedSnapshot                   RawEvents          // for drill-down / re-analysis
);

/// <summary>
/// One recommendation emitted by HttpStackDetector when ETW visibility
/// ends at TLS without HTTP semantics — pointing the user at the
/// right next-cheapest tool for their specific situation.
/// </summary>
public sealed record EscalationHint(
    string ProcessName,           // chrome.exe / msedge.exe / firefox.exe / etc.
    string DetectedStack,         // "Chromium" / "Firefox" / "Java" / etc.
    string Reason,                // why we're recommending escalation
    string RecommendedTool,       // "chrome://net-export" / "Browser DevTools HAR" / "Fiddler"
    string Instructions           // copy-pasteable step-by-step
);
