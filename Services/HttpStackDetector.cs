using ETDucky.NetPath.Models;

namespace ETDucky.NetPath.Services;

/// <summary>
/// Walks each ConnectionStory to detect cases where ETW visibility ends
/// at the TLS layer with no HTTP step recorded — almost always because
/// the failing process uses a non-WinHTTP HTTP stack (Chromium, Firefox,
/// Java, Python, Go, etc.) that we can't introspect from kernel-level
/// ETW.
///
/// For each such gap, emit an EscalationHint with the next-cheapest
/// tool the user should reach for. The Recommend tab renders these as
/// copy-pasteable cards.
///
/// The tool admits its visibility ends and tells you exactly where to
/// go next, rather than silently showing an incomplete picture.
/// </summary>
public static class HttpStackDetector
{
    public static IReadOnlyList<EscalationHint> DetectGaps(
        IReadOnlyList<ConnectionStory> stories)
    {
        var hints = new List<EscalationHint>();
        // We only want to emit one hint per (process, stack) combination
        // — don't drown the user in identical recommendations for each
        // destination Chrome hit during the capture.
        var emitted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var st in stories)
        {
            var stack = ClassifyStack(st.ProcessName);
            if (stack is null) continue;          // native / WinHTTP — ETW saw it
            if (!HasTlsButNoHttp(st)) continue;   // there was HTTP coverage, no gap

            var dedupKey = $"{st.ProcessName}|{stack}";
            if (!emitted.Add(dedupKey)) continue;

            hints.Add(BuildHint(st.ProcessName, stack));
        }

        return hints;
    }

    /// <summary>
    /// Returns the stack family for known browsers / runtime hosts.
    /// Null means "we expect ETW to have seen the HTTP" — typically a
    /// native Windows app using WinHTTP or WinINet.
    /// </summary>
    private static string? ClassifyStack(string processName)
    {
        var name = processName.ToLowerInvariant();
        foreach (var (token, contains, stack) in StackRules)
        {
            if (contains ? name.Contains(token) : name.EndsWith(token, StringComparison.Ordinal))
                return stack;
        }
        return null;
    }

    // The ClassifyStack checks as a table, first match wins. The order is
    // the order of the former if chain: the "electron" substring check
    // sits after the electron.exe suffix and before firefox.exe, so a name
    // such as "electronfirefox.exe" still classifies as Electron. Suffix
    // checks are ordinal: the name is already lower-cased invariantly and
    // the tokens are ASCII, so a culture comparison only adds ways to
    // match names it should not (it ignores some control characters).
    private static readonly (string Token, bool Contains, string Stack)[] StackRules =
    {
        ("chrome.exe",         false, "Chromium"),
        ("msedge.exe",         false, "Chromium (Microsoft Edge)"),
        ("msedgewebview2.exe", false, "Chromium (WebView2)"),
        ("brave.exe",          false, "Chromium (Brave)"),
        ("opera.exe",          false, "Chromium (Opera)"),
        ("vivaldi.exe",        false, "Chromium (Vivaldi)"),
        ("electron.exe",       false, "Chromium (Electron)"),
        ("electron",           true,  "Chromium (Electron)"),
        ("firefox.exe",        false, "Firefox"),
        ("librewolf.exe",      false, "Firefox (LibreWolf)"),
        ("java.exe",           false, "Java"),
        ("javaw.exe",          false, "Java"),
        ("python.exe",         false, "Python"),
        ("pythonw.exe",        false, "Python"),
        ("ruby.exe",           false, "Ruby"),
        ("node.exe",           false, "Node.js"),
        ("go.exe",             false, "Go (custom)"),
        ("curl.exe",           false, "curl/wget"),
        ("wget.exe",           false, "curl/wget"),
    };

    /// <summary>
    /// True when the story contains TLS handshake events but zero
    /// HTTP-layer events — the textbook ETW visibility gap that
    /// triggers an escalation recommendation.
    /// </summary>
    private static bool HasTlsButNoHttp(ConnectionStory st)
    {
        bool hasTls  = st.Steps.Any(s => s.Source == EventSource.Schannel);
        bool hasHttp = st.Steps.Any(s =>
            s.Source == EventSource.WinHttp || s.Source == EventSource.WinINet);
        return hasTls && !hasHttp;
    }

    private static EscalationHint BuildHint(string processName, string stack)
    {
        // Stack-specific guidance — pick the cheapest tool that actually
        // surfaces the HTTP semantics this stack uses.
        return stack switch
        {
            "Chromium" or
            "Chromium (Microsoft Edge)" or
            "Chromium (WebView2)" or
            "Chromium (Brave)" or
            "Chromium (Opera)" or
            "Chromium (Vivaldi)" => new EscalationHint(
                ProcessName:     processName,
                DetectedStack:   stack,
                Reason:          "Chromium ships its own HTTP stack (NetworkService). " +
                                 "ETW sees the DNS / TCP / TLS that Chromium asked the " +
                                 "kernel for, but not the HTTP request/response details " +
                                 "happening inside Chromium itself.",
                RecommendedTool: "Chromium NetLog (built-in, no install)",
                Instructions:
@"1. Open a new tab in the browser and navigate to:
        chrome://net-export/        (Chrome)
        edge://net-export/          (Edge)
        brave://net-export/         (Brave)
   (Or the equivalent for your Chromium fork.)
2. Click 'Start Logging to Disk', choose a destination file, click Start.
3. Reproduce the failure in another tab.
4. Return to net-export and click 'Stop Logging'.
5. Open the resulting .json with the NetLog viewer at:
        https://netlog-viewer.appspot.com/
   Look for the failing request — the viewer decodes every request, response,
   header, and net error code in human-readable form."),

            "Chromium (Electron)" => new EscalationHint(
                ProcessName:     processName,
                DetectedStack:   stack,
                Reason:          "Electron apps embed Chromium and use its NetworkService " +
                                 "for HTTP. ETW captures the network layer but not the HTTP " +
                                 "stack inside the Electron process.",
                RecommendedTool: "Electron DevTools or remote debugging",
                Instructions:
@"1. Launch the app with the Electron debug flag:
        '<app>.exe' --remote-debugging-port=9222
   (Some Electron apps disable this in production; check the vendor docs.)
2. Open chrome://inspect/ in Chrome or Edge.
3. Click 'Configure...' under Network targets, add localhost:9222.
4. The Electron app's renderer process appears under 'Remote Target' —
   click 'inspect' to open a DevTools window.
5. Network tab → reproduce the failure → review request/response details."),

            "Firefox" or "Firefox (LibreWolf)" => new EscalationHint(
                ProcessName:     processName,
                DetectedStack:   stack,
                Reason:          "Firefox uses its own HTTP stack (Necko). ETW sees DNS / " +
                                 "TCP / TLS but not the HTTP layer inside Firefox.",
                RecommendedTool: "Firefox built-in HTTP logging",
                Instructions:
@"1. Open about:networking#logging in Firefox.
2. Set the log modules string to:
        timestamp,sync,nsHttp:5,cache2:5,nsSocketTransport:5,nsHostResolver:5
3. Click 'Set log file' and pick a path, then 'Start Logging'.
4. Reproduce the failure.
5. 'Stop Logging' and open the resulting text log.
   Search for 'failed' or the destination hostname.
ALTERNATIVE: F12 DevTools → Network → Persist Logs → reproduce → right-click → Save All As HAR."),

            "Java" => new EscalationHint(
                ProcessName:     processName,
                DetectedStack:   stack,
                Reason:          "Java apps use the JVM's own HTTP stack (HttpURLConnection " +
                                 "or one of the many third-party clients). ETW sees the " +
                                 "network layer but not Java-internal HTTP details.",
                RecommendedTool: "JVM SSL/HTTP debug flags",
                Instructions:
@"Restart the Java process with these system properties to log HTTP and TLS:
        -Djavax.net.debug=ssl:handshake
        -Djava.util.logging.config.file=<your logging config>
For OkHttp / Apache HttpClient based apps, add the library's own logging
configuration — most produce wire logs at TRACE level.
ALTERNATIVELY: launch through a debugging proxy (Fiddler / mitmproxy) with
the JVM trusting the proxy CA via -Djavax.net.ssl.trustStore=..."),

            "Python" => new EscalationHint(
                ProcessName:     processName,
                DetectedStack:   stack,
                Reason:          "Python's `requests`, `urllib3`, `httpx`, and `aiohttp` all " +
                                 "ship their own HTTP stacks. ETW sees the network layer " +
                                 "but not request-level details.",
                RecommendedTool: "Python HTTP library debug logging",
                Instructions:
@"Add to your Python entry point before any HTTP call:
        import logging, http.client
        http.client.HTTPConnection.debuglevel = 1
        logging.basicConfig(level=logging.DEBUG)
        logging.getLogger('urllib3').setLevel(logging.DEBUG)
Reproduce the failure; full wire-level request/response prints to stderr."),

            "Node.js" => new EscalationHint(
                ProcessName:     processName,
                DetectedStack:   stack,
                Reason:          "Node.js uses libuv + its own HTTP parser. ETW sees the " +
                                 "kernel network layer but not Node's HTTP semantics.",
                RecommendedTool: "Node debug environment variables",
                Instructions:
@"Restart Node with:
        set NODE_DEBUG=http,tls,net,dns
        node yourapp.js
Verbose protocol-level output prints to stderr including request URLs,
response codes, and TLS errors."),

            "curl/wget" => new EscalationHint(
                ProcessName:     processName,
                DetectedStack:   stack,
                Reason:          "curl/wget use their own HTTP stack. Easy to debug directly.",
                RecommendedTool: "Built-in verbose flags",
                Instructions:
@"Re-run the failing command with:
        curl -v --trace-ascii trace.txt <url>
        wget --debug --verbose <url>
The trace shows the full request/response including headers and TLS info."),

            _ => new EscalationHint(
                ProcessName:     processName,
                DetectedStack:   stack,
                Reason:          "This runtime ships its own HTTP stack. ETW can't see " +
                                 "inside it.",
                RecommendedTool: "A man-in-the-middle proxy (Fiddler, mitmproxy)",
                Instructions:
@"Set up Fiddler Classic or mitmproxy as the system proxy, install its
root CA into the local machine trust store, then reproduce. The proxy
will decrypt the TLS and show full request/response detail.
WARNING: this changes the trust store; remove the proxy CA when done.")
        };
    }
}
