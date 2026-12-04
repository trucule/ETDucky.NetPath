using ETDucky.NetPath.Models;
using ETDucky.NetPath.Services;

namespace ETDucky.NetPath.Tests;

internal static class TestData
{
    public static readonly DateTime T0 = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    public static DateTime At(int seconds) => T0.AddSeconds(seconds);

    public static DrainedSnapshot Snap(
        IEnumerable<DnsEvent>? dns = null, IEnumerable<TcpEvent>? tcp = null,
        IEnumerable<TlsEvent>? tls = null, IEnumerable<CertValidationEvent>? cert = null,
        IEnumerable<HttpEvent>? http = null, IEnumerable<AadEvent>? aad = null,
        IEnumerable<AuthEvent>? auth = null)
        => new(
            (dns ?? []).ToList(), (tcp ?? []).ToList(), (tls ?? []).ToList(), (cert ?? []).ToList(),
            (http ?? []).ToList(), (aad ?? []).ToList(), (auth ?? []).ToList(), []);

    public static DnsEvent Dns(int t, int pid, string name, int rcode = 0, params string[] addrs)
        => new(At(t), pid, name, 1, rcode, addrs, 111);

    public static TcpEvent Tcp(int t, int pid, string addr, string outcome = "Connected")
        => new(At(t), pid, addr, 443, outcome, 222, 0);

    public static TlsEvent Tls(int t, int pid, string sni, string outcome = "Completed", string version = "TLS 1.3", string cipher = "AES")
        => new(At(t), pid, sni, version, cipher, outcome, null);

    public static CertValidationEvent Cert(int t, int pid, string subject, string verdict = "Trusted")
        => new(At(t), pid, subject, "Issuer CA", verdict, null);

    public static HttpEvent Http(int t, int pid, string url, int status, EventSource stack = EventSource.WinHttp, string outcome = "Completed")
        => new(At(t), pid, stack, "GET", url, status, outcome, new Dictionary<string, string>());

    public static AadEvent Aad(int t, int pid, string resource, int error = 0, string? description = null)
        => new(At(t), pid, "client-1", resource, error, description);

    public static AuthEvent Auth(int t, int pid, EventSource protocol, string target, string result = "0", string? description = null)
        => new(At(t), pid, protocol, target, result, description);

    /// <summary>A tracker that knows pid 1..n as nptestN.exe and nothing else.</summary>
    public static ProcessTracker Tracker(int n = 0)
    {
        var tracker = new ProcessTracker(@"^nptest\d+\.exe$");
        for (int pid = 1; pid <= n; pid++) tracker.OnProcessStart(pid, 0, $"nptest{pid}.exe");
        return tracker;
    }

    public static StoryStep Step(EventSource source, string detail, string outcome = "OK", int t = 0)
        => new(At(t), source, "kind", detail, outcome, 0);

    public static ConnectionStory Story(string host, string process, params StoryStep[] steps)
        => new(host, [], 1, process, T0, T0, "Success", steps, []);
}
