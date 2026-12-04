using System.Text;
using ETDucky.NetPath.Models;
using ETDucky.NetPath.Services;
using Xunit;
using static ETDucky.NetPath.Tests.TestData;

namespace ETDucky.NetPath.Tests;

public class HttpStackDetectorTests
{
    private static ConnectionStory TlsOnly(string process)
        => Story("h", process, Step(EventSource.Schannel, "tls"));

    private static string? StackOf(string process)
        => HttpStackDetector.DetectGaps([TlsOnly(process)]).SingleOrDefault()?.DetectedStack;

    [Theory]
    [InlineData("chrome.exe", "Chromium")]
    [InlineData("msedge.exe", "Chromium (Microsoft Edge)")]
    [InlineData("msedgewebview2.exe", "Chromium (WebView2)")]
    [InlineData("brave.exe", "Chromium (Brave)")]
    [InlineData("opera.exe", "Chromium (Opera)")]
    [InlineData("vivaldi.exe", "Chromium (Vivaldi)")]
    [InlineData("electron.exe", "Chromium (Electron)")]
    [InlineData("my-electron-app.exe", "Chromium (Electron)")]
    [InlineData("electronfirefox.exe", "Chromium (Electron)")]
    [InlineData("firefox.exe", "Firefox")]
    [InlineData("librewolf.exe", "Firefox (LibreWolf)")]
    [InlineData("java.exe", "Java")]
    [InlineData("javaw.exe", "Java")]
    [InlineData("python.exe", "Python")]
    [InlineData("pythonw.exe", "Python")]
    [InlineData("ruby.exe", "Ruby")]
    [InlineData("node.exe", "Node.js")]
    [InlineData("go.exe", "Go (custom)")]
    [InlineData("curl.exe", "curl/wget")]
    [InlineData("wget.exe", "curl/wget")]
    [InlineData("CHROME.EXE", "Chromium")]
    [InlineData("notjava.exe", "Java")]
    public void Process_name_maps_to_its_http_stack(string process, string stack)
        => Assert.Equal(stack, StackOf(process));

    [Theory]
    [InlineData("outlook.exe")]
    [InlineData("chrome.exe.bak")]
    [InlineData("chrome.exe ")]
    [InlineData("pythonw")]
    [InlineData("")]
    public void Native_or_unknown_processes_get_no_hint(string process)
        => Assert.Null(StackOf(process));

    [Theory]
    [InlineData("chrome.exe")]
    [InlineData("msedge.exe")]
    [InlineData("msedgewebview2.exe")]
    [InlineData("brave.exe")]
    [InlineData("opera.exe")]
    [InlineData("vivaldi.exe")]
    [InlineData("firefox.exe")]
    [InlineData("librewolf.exe")]
    [InlineData("java.exe")]
    [InlineData("javaw.exe")]
    [InlineData("python.exe")]
    [InlineData("pythonw.exe")]
    [InlineData("ruby.exe")]
    [InlineData("node.exe")]
    [InlineData("go.exe")]
    [InlineData("curl.exe")]
    [InlineData("wget.exe")]
    public void A_stack_name_must_end_the_process_name(string token)
        => Assert.Null(StackOf(token + ".bak"));

    [Fact]
    public void Tls_alongside_other_non_http_steps_still_gets_a_hint()
        => Assert.Single(HttpStackDetector.DetectGaps(
            [Story("h", "chrome.exe", Step(EventSource.DnsClient, "dns"), Step(EventSource.Schannel, "tls"), Step(EventSource.KernelNetwork, "tcp"))]));

    [Fact]
    public void No_hint_without_tls()
        => Assert.Empty(HttpStackDetector.DetectGaps([Story("h", "chrome.exe", Step(EventSource.KernelNetwork, "tcp"))]));

    [Theory]
    [InlineData(EventSource.WinHttp)]
    [InlineData(EventSource.WinINet)]
    public void No_hint_when_etw_saw_the_http_layer(EventSource httpSource)
        => Assert.Empty(HttpStackDetector.DetectGaps(
            [Story("h", "chrome.exe", Step(EventSource.Schannel, "tls"), Step(httpSource, "http"))]));

    [Fact]
    public void One_hint_per_process_name_ignoring_case_in_first_seen_order()
    {
        var hints = HttpStackDetector.DetectGaps(
            [TlsOnly("firefox.exe"), TlsOnly("chrome.exe"), TlsOnly("Chrome.exe"), TlsOnly("outlook.exe"), TlsOnly("firefox.exe")]);
        Assert.Equal(["firefox.exe", "chrome.exe"], hints.Select(h => h.ProcessName));
    }

    [Fact]
    public void A_story_without_the_gap_does_not_use_up_the_process_hint()
    {
        var hints = HttpStackDetector.DetectGaps(
            [Story("h", "chrome.exe", Step(EventSource.KernelNetwork, "tcp")), TlsOnly("chrome.exe")]);
        Assert.Single(hints);
    }

    [Fact]
    public void Hint_text_for_every_stack_matches_the_snapshot()
    {
        string[] processes =
        [
            "chrome.exe", "msedge.exe", "msedgewebview2.exe", "brave.exe", "opera.exe", "vivaldi.exe", "electron.exe",
            "firefox.exe", "librewolf.exe", "java.exe", "python.exe", "ruby.exe", "node.exe", "go.exe", "curl.exe",
        ];
        var sb = new StringBuilder();
        foreach (var h in HttpStackDetector.DetectGaps(processes.Select(TlsOnly).ToList()))
        {
            sb.Append("== ").Append(h.ProcessName).Append(" | ").Append(h.DetectedStack).Append(" | ").Append(h.RecommendedTool).Append('\n')
              .Append(h.Reason).Append('\n').Append(h.Instructions).Append('\n');
        }
        Snapshot.Match("escalation-hints", sb.ToString());
    }
}
