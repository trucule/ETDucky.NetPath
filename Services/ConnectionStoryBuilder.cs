using System.Globalization;
using ETDucky.NetPath.Models;

namespace ETDucky.NetPath.Services;

/// <summary>
/// Groups raw typed events into per-destination ConnectionStories so
/// the UI can render one row per "logical network operation."
///
/// Grouping key: destination hostname when DNS resolved one (TLS SNI,
/// HTTP URL host, or matched against DNS answers by IP), otherwise the
/// remote IP itself. PID is included in the key so two processes
/// hitting the same host get separate stories (helpful for "Outlook
/// works but my custom app can't reach Exchange").
///
/// The story's Steps list is built by sorting all matched events by
/// timestamp. DiagnosisVerdicts are attached afterwards by
/// DiagnosisEngine.
/// </summary>
public static class ConnectionStoryBuilder
{
    public static IReadOnlyList<ConnectionStory> Build(
        DrainedSnapshot s, ProcessTracker tracker)
    {
        // 1. Build an IP → hostname map from DNS answers. Used to back-
        //    fill the hostname for TCP/TLS/HTTP events that only have IPs.
        var ipToHost = BuildIpToHost(s);

        // 2. Bucket events into per-(pid, destination) bins.
        var buckets = BucketEvents(s, ipToHost);

        // 3. Materialise each bucket into a story.
        var stories = new List<ConnectionStory>();
        foreach (var b in buckets.Values)
        {
            // A bucket exists only once an event has been added to it, so
            // it always yields at least one step.
            stories.Add(ToStory(b, BuildSteps(b), ipToHost, tracker));
        }

        return stories
            .OrderByDescending(st => st.Outcome == "Failed" ? 2 : st.Outcome == "Partial" ? 1 : 0)
            .ThenBy(st => st.FirstEventUtc)
            .ToList();
    }

    // Split out of Build to keep each step under the complexity limit.
    // Same map, same first-answer-wins rule.
    private static Dictionary<string, string> BuildIpToHost(DrainedSnapshot s)
    {
        var ipToHost = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var dns in s.Dns)
        {
            if (dns.ResponseCode != 0) continue;
            foreach (var addr in dns.ResolvedAddresses)
            {
                if (!ipToHost.ContainsKey(addr))
                    ipToHost[addr] = dns.QueryName;
            }
        }

        return ipToHost;
    }

    // Split out of Build. Buckets are created in the same order as
    // before (DNS, TCP, TLS, cert, HTTP, AAD, auth), so story order is
    // unchanged.
    private static Dictionary<string, Bucket> BucketEvents(
        DrainedSnapshot s, Dictionary<string, string> ipToHost)
    {
        var buckets = new Dictionary<string, Bucket>(StringComparer.OrdinalIgnoreCase);

        foreach (var dns in s.Dns)
            BucketFor(buckets, dns.ProcessId, dns.QueryName).Dns.Add(dns);
        foreach (var tcp in s.Tcp)
            BucketFor(buckets, tcp.ProcessId, ResolveHostForIp(tcp.DestAddress, ipToHost) ?? tcp.DestAddress)
                .Tcp.Add(tcp);
        foreach (var tls in s.Tls)
            BucketFor(buckets, tls.ProcessId, string.IsNullOrEmpty(tls.ServerName) ? "<no-sni>" : tls.ServerName)
                .Tls.Add(tls);
        foreach (var cert in s.Cert)
            BucketFor(buckets, cert.ProcessId, cert.SubjectCommonName)
                .Cert.Add(cert);
        foreach (var http in s.Http)
            BucketFor(buckets, http.ProcessId, ExtractHost(http.Url) ?? http.Url)
                .Http.Add(http);
        foreach (var aad in s.Aad)
            BucketFor(buckets, aad.ProcessId, string.IsNullOrEmpty(aad.Resource) ? "<aad-token>" : aad.Resource)
                .Aad.Add(aad);
        foreach (var auth in s.Auth)
            BucketFor(buckets, auth.ProcessId, string.IsNullOrEmpty(auth.Target) ? auth.Protocol.ToString() : auth.Target)
                .Auth.Add(auth);

        return buckets;
    }

    // Split out of Build: one bucket's events as chronological steps.
    private static List<StoryStep> BuildSteps(Bucket b)
    {
        var steps = new List<StoryStep>();
        AddTransportSteps(steps, b);
        AddApplicationSteps(steps, b);
        steps.Sort((a, b2) => a.TimestampUtc.CompareTo(b2.TimestampUtc));
        return steps;
    }

    // DNS, TCP, TLS and certificate steps, in that order.
    private static void AddTransportSteps(List<StoryStep> steps, Bucket b)
    {
        foreach (var d in b.Dns)
            steps.Add(new StoryStep(d.TimestampUtc, EventSource.DnsClient,
                "DNS query",
                $"{d.QueryName} → {(d.ResponseCode == 0 ? string.Join(", ", d.ResolvedAddresses.DefaultIfEmpty("(no answer)")) : DnsRcodeName(d.ResponseCode))}",
                d.ResponseCode == 0 ? "OK" : "Fail",
                d.DurationMicroseconds));

        foreach (var t in b.Tcp)
            steps.Add(new StoryStep(t.TimestampUtc, EventSource.KernelNetwork,
                "TCP connect",
                $"{t.DestAddress}:{t.DestPort}",
                t.Outcome == "Connected" ? "OK" : "Fail",
                t.DurationMicroseconds));

        foreach (var tl in b.Tls)
            steps.Add(new StoryStep(tl.TimestampUtc, EventSource.Schannel,
                "TLS handshake",
                $"{(string.IsNullOrEmpty(tl.ServerName) ? "(no SNI)" : tl.ServerName)} {tl.ProtocolVersion} {tl.CipherSuite}".Trim(),
                tl.Outcome == "Completed" ? "OK" : "Fail",
                0));

        foreach (var c in b.Cert)
            steps.Add(new StoryStep(c.TimestampUtc, EventSource.Capi2,
                "Cert chain",
                $"{c.SubjectCommonName} ← {c.IssuerCommonName} ({c.Verdict})",
                c.Verdict == "Trusted" ? "OK" : "Fail",
                0));
    }

    // HTTP, AAD and auth steps, in that order.
    private static void AddApplicationSteps(List<StoryStep> steps, Bucket b)
    {
        foreach (var h in b.Http)
            steps.Add(new StoryStep(h.TimestampUtc, h.Stack,
                $"HTTP {h.Method}",
                $"{h.Url}  → {(h.StatusCode > 0 ? h.StatusCode.ToString(CultureInfo.InvariantCulture) : h.Outcome)}",
                h.StatusCode >= 200 && h.StatusCode < 400 ? "OK" : "Fail",
                0));

        foreach (var a in b.Aad)
            steps.Add(new StoryStep(a.TimestampUtc, EventSource.AzureAd,
                "AAD token",
                $"client={a.ClientId} resource={a.Resource}" +
                (a.ErrorCode == 0 ? "" : $" → AADSTS{a.ErrorCode}: {a.ErrorDescription}"),
                a.ErrorCode == 0 ? "OK" : "Fail",
                0));

        foreach (var ae in b.Auth)
            steps.Add(new StoryStep(ae.TimestampUtc, ae.Protocol,
                ae.Protocol.ToString() + " auth",
                $"target={ae.Target} result={ae.ResultCode}" +
                (string.IsNullOrEmpty(ae.ResultDescription) ? "" : $" — {ae.ResultDescription}"),
                ae.ResultCode == "0" ? "OK" : "Fail",
                0));
    }

    // Split out of Build: the story for one non-empty bucket.
    private static ConnectionStory ToStory(
        Bucket b, List<StoryStep> steps, Dictionary<string, string> ipToHost, ProcessTracker tracker)
    {
        var (pid, dest) = (b.ProcessId, b.Destination);
        var ips = ipToHost
            .Where(kv => string.Equals(kv.Value, dest, StringComparison.OrdinalIgnoreCase))
            .Select(kv => kv.Key).ToArray();

        var outcome = steps.Any(st => st.Outcome == "Fail")
            ? (steps.Any(st => st.Outcome == "OK") ? "Partial" : "Failed")
            : "Success";

        return new ConnectionStory(
            DestinationHostname: dest,
            ResolvedAddresses:  ips,
            ProcessId:          pid,
            ProcessName:        tracker.GetProcessName(pid) ?? $"pid:{pid}",
            FirstEventUtc:      steps[0].TimestampUtc,
            LastEventUtc:       steps[^1].TimestampUtc,
            Outcome:            outcome,
            Steps:              steps,
            Verdicts:           Array.Empty<DiagnosisVerdict>());
    }

    // ── Helpers ───────────────────────────────────────────────────────

    private static Bucket BucketFor(Dictionary<string, Bucket> buckets, int pid, string dest)
    {
        var key = $"{pid}\0{dest}";
        if (!buckets.TryGetValue(key, out var b))
        {
            b = new Bucket(pid, dest);
            buckets[key] = b;
        }
        return b;
    }

    private static string? ResolveHostForIp(string ip, Dictionary<string, string> map)
        => ip.Length != 0 && map.TryGetValue(ip.Trim('[', ']'), out var host) ? host : null;

    private static string? ExtractHost(string url)
        => Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Host : null;

    private static string DnsRcodeName(int code) => code switch
    {
        1 => "FormatError",
        2 => "ServerFailure",
        3 => "NXDOMAIN",
        4 => "NotImplemented",
        5 => "Refused",
        _ => $"rcode={code}"
    };

    private sealed class Bucket
    {
        public int    ProcessId   { get; }
        public string Destination { get; }
        public List<DnsEvent>            Dns  { get; } = new();
        public List<TcpEvent>            Tcp  { get; } = new();
        public List<TlsEvent>            Tls  { get; } = new();
        public List<CertValidationEvent> Cert { get; } = new();
        public List<HttpEvent>           Http { get; } = new();
        public List<AadEvent>            Aad  { get; } = new();
        public List<AuthEvent>           Auth { get; } = new();
        public Bucket(int processId, string destination) { ProcessId = processId; Destination = destination; }
    }
}
