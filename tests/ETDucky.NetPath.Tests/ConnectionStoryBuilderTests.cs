using ETDucky.NetPath.Models;
using ETDucky.NetPath.Services;
using Xunit;
using static ETDucky.NetPath.Tests.TestData;

namespace ETDucky.NetPath.Tests;

public class ConnectionStoryBuilderTests
{
    private static IReadOnlyList<ConnectionStory> Build(DrainedSnapshot s, int known = 0)
        => ConnectionStoryBuilder.Build(s, Tracker(known));

    [Fact]
    public void Empty_snapshot_gives_no_stories()
        => Assert.Empty(Build(Snap()));

    [Fact]
    public void One_destination_becomes_one_story_with_steps_in_time_order()
    {
        var stories = Build(Snap(
            dns: [Dns(1, 1, "a.example.com", 0, "10.0.0.1")],
            tcp: [Tcp(2, 1, "10.0.0.1")],
            tls: [Tls(3, 1, "a.example.com")],
            cert: [Cert(4, 1, "a.example.com")],
            http: [Http(5, 1, "https://a.example.com/x", 200)]), known: 1);

        var st = Assert.Single(stories);
        Assert.Equal("a.example.com", st.DestinationHostname);
        Assert.Equal(["10.0.0.1"], st.ResolvedAddresses);
        Assert.Equal(1, st.ProcessId);
        Assert.Equal("nptest1.exe", st.ProcessName);
        Assert.Equal(At(1), st.FirstEventUtc);
        Assert.Equal(At(5), st.LastEventUtc);
        Assert.Equal("Success", st.Outcome);
        Assert.Empty(st.Verdicts);
        Assert.Equal(
            [
                new StoryStep(At(1), EventSource.DnsClient, "DNS query", "a.example.com → 10.0.0.1", "OK", 111),
                new StoryStep(At(2), EventSource.KernelNetwork, "TCP connect", "10.0.0.1:443", "OK", 222),
                new StoryStep(At(3), EventSource.Schannel, "TLS handshake", "a.example.com TLS 1.3 AES", "OK", 0),
                new StoryStep(At(4), EventSource.Capi2, "Cert chain", "a.example.com ← Issuer CA (Trusted)", "OK", 0),
                new StoryStep(At(5), EventSource.WinHttp, "HTTP GET", "https://a.example.com/x  → 200", "OK", 0),
            ],
            st.Steps);
    }

    [Fact]
    public void Steps_are_sorted_by_time_not_by_event_type()
    {
        var st = Assert.Single(Build(Snap(
            dns: [Dns(9, 1, "a.example.com", 0, "10.0.0.1")],
            tcp: [Tcp(2, 1, "10.0.0.1")])));
        Assert.Equal(["TCP connect", "DNS query"], st.Steps.Select(s => s.StepKind));
        Assert.Equal(At(2), st.FirstEventUtc);
        Assert.Equal(At(9), st.LastEventUtc);
    }

    [Fact]
    public void Unknown_process_is_named_by_pid()
        => Assert.Equal("pid:7", Assert.Single(Build(Snap(tcp: [Tcp(1, 7, "10.0.0.9")]))).ProcessName);

    [Fact]
    public void Same_destination_in_two_processes_gives_two_stories()
    {
        var stories = Build(Snap(tcp: [Tcp(1, 1, "10.0.0.9"), Tcp(2, 2, "10.0.0.9")]));
        Assert.Equal([1, 2], stories.Select(s => s.ProcessId));
    }

    [Fact]
    public void Destination_match_ignores_case()
    {
        var st = Assert.Single(Build(Snap(
            dns: [Dns(1, 1, "A.Example.com", 0, "10.0.0.1")],
            tls: [Tls(2, 1, "a.example.COM")])));
        Assert.Equal("A.Example.com", st.DestinationHostname);
        Assert.Equal(2, st.Steps.Count);
        Assert.Equal(["10.0.0.1"], st.ResolvedAddresses);
    }

    [Fact]
    public void Tcp_joins_the_hostname_its_address_resolved_from()
    {
        var st = Assert.Single(Build(Snap(
            dns: [Dns(1, 1, "a.example.com", 0, "fe80::1")],
            tcp: [Tcp(2, 1, "[fe80::1]")])));
        Assert.Equal("a.example.com", st.DestinationHostname);
        Assert.Equal("[fe80::1]:443", st.Steps[1].Detail);
    }

    [Fact]
    public void Tcp_to_an_unresolved_address_is_its_own_story()
    {
        var stories = Build(Snap(
            dns: [Dns(1, 1, "a.example.com", 0, "10.0.0.1")],
            tcp: [Tcp(2, 1, "10.0.0.2")]));
        Assert.Equal(["a.example.com", "10.0.0.2"], stories.Select(s => s.DestinationHostname));
        Assert.Empty(stories[1].ResolvedAddresses);
    }

    [Fact]
    public void An_empty_tcp_address_is_never_matched_to_a_hostname()
    {
        var stories = Build(Snap(
            dns: [Dns(1, 1, "a.example.com", 0, "")],
            tcp: [Tcp(2, 1, "")]));
        Assert.Equal(["a.example.com", ""], stories.Select(s => s.DestinationHostname));
    }

    [Fact]
    public void Failed_dns_answers_do_not_map_addresses()
    {
        var stories = Build(Snap(
            dns: [Dns(1, 1, "bad.example.com", 3, "10.0.0.1")],
            tcp: [Tcp(2, 1, "10.0.0.1")]));
        Assert.Equal(2, stories.Count);
        Assert.Contains(stories, s => s.DestinationHostname == "10.0.0.1");
    }

    [Fact]
    public void First_hostname_to_resolve_an_address_keeps_it()
    {
        var stories = Build(Snap(
            dns: [Dns(1, 1, "first.example.com", 0, "10.0.0.1"), Dns(2, 1, "second.example.com", 0, "10.0.0.1")],
            tcp: [Tcp(3, 1, "10.0.0.1")]));
        var first = Assert.Single(stories, s => s.DestinationHostname == "first.example.com");
        Assert.Equal(2, first.Steps.Count);
        Assert.Equal(["10.0.0.1"], first.ResolvedAddresses);
        Assert.Empty(Assert.Single(stories, s => s.DestinationHostname == "second.example.com").ResolvedAddresses);
    }

    [Theory]
    [InlineData(1, "FormatError")]
    [InlineData(2, "ServerFailure")]
    [InlineData(3, "NXDOMAIN")]
    [InlineData(4, "NotImplemented")]
    [InlineData(5, "Refused")]
    [InlineData(9, "rcode=9")]
    public void Dns_failure_shows_the_response_code_name(int rcode, string name)
    {
        var step = Assert.Single(Assert.Single(Build(Snap(dns: [Dns(1, 1, "h", rcode)]))).Steps);
        Assert.Equal($"h → {name}", step.Detail);
        Assert.Equal("Fail", step.Outcome);
    }

    [Fact]
    public void Dns_success_lists_every_address_or_says_no_answer()
    {
        var stories = Build(Snap(dns: [Dns(1, 1, "two", 0, "10.0.0.1", "10.0.0.2"), Dns(2, 1, "none")]));
        Assert.Equal("two → 10.0.0.1, 10.0.0.2", stories[0].Steps[0].Detail);
        Assert.Equal("none → (no answer)", stories[1].Steps[0].Detail);
        Assert.Equal("OK", stories[1].Steps[0].Outcome);
    }

    [Fact]
    public void Tcp_other_than_connected_fails()
        => Assert.Equal("Fail", Assert.Single(Build(Snap(tcp: [Tcp(1, 1, "10.0.0.1", "Refused")]))).Steps[0].Outcome);

    [Fact]
    public void Tls_without_sni_has_a_placeholder_destination_and_detail()
    {
        var st = Assert.Single(Build(Snap(tls: [Tls(1, 1, "", "Failed", "", "")])));
        Assert.Equal("<no-sni>", st.DestinationHostname);
        Assert.Equal("(no SNI)", st.Steps[0].Detail);
        Assert.Equal("Fail", st.Steps[0].Outcome);
        Assert.Equal(EventSource.Schannel, st.Steps[0].Source);
    }

    [Fact]
    public void Untrusted_cert_fails()
    {
        var step = Assert.Single(Build(Snap(cert: [Cert(1, 1, "cn", "Untrusted")]))).Steps[0];
        Assert.Equal("cn ← Issuer CA (Untrusted)", step.Detail);
        Assert.Equal("Fail", step.Outcome);
    }

    [Theory]
    [InlineData(199, "Fail", "199")]
    [InlineData(200, "OK", "200")]
    [InlineData(399, "OK", "399")]
    [InlineData(400, "Fail", "400")]
    [InlineData(0, "Fail", "Timeout")]
    [InlineData(1, "Fail", "1")]
    public void Http_outcome_follows_the_status_code(int status, string outcome, string shown)
    {
        var step = Assert.Single(Build(Snap(http: [Http(1, 1, "https://h.example/x", status, EventSource.WinINet, "Timeout")]))).Steps[0];
        Assert.Equal(outcome, step.Outcome);
        Assert.Equal($"https://h.example/x  → {shown}", step.Detail);
        Assert.Equal(EventSource.WinINet, step.Source);
        Assert.Equal("HTTP GET", step.StepKind);
    }

    [Fact]
    public void Http_is_bucketed_by_url_host_or_by_the_raw_text_when_not_a_url()
    {
        var stories = Build(Snap(http: [Http(1, 1, "https://h.example:8443/x", 200), Http(2, 1, "not a url", 200), Http(3, 1, "", 200)]));
        Assert.Equal(["h.example", "not a url", ""], stories.Select(s => s.DestinationHostname));
    }

    [Fact]
    public void Aad_step_shows_the_error_only_on_failure()
    {
        var stories = Build(Snap(aad: [Aad(1, 1, "graph"), Aad(2, 1, "", 50126, "bad password")]));
        Assert.Equal("graph", stories[1].DestinationHostname);
        Assert.Equal(new StoryStep(At(1), EventSource.AzureAd, "AAD token", "client=client-1 resource=graph", "OK", 0), stories[1].Steps[0]);
        Assert.Equal("<aad-token>", stories[0].DestinationHostname);
        Assert.Equal("client=client-1 resource= → AADSTS50126: bad password", stories[0].Steps[0].Detail);
        Assert.Equal("Fail", stories[0].Steps[0].Outcome);
    }

    [Fact]
    public void Auth_step_uses_the_protocol_name_and_optional_description()
    {
        var stories = Build(Snap(auth:
        [
            Auth(1, 1, EventSource.Kerberos, "HTTP/web01"),
            Auth(2, 1, EventSource.Ntlm, "", "0xC000006D", "logon failure"),
            Auth(3, 1, EventSource.LdapClient, "dc01", "0", ""),
        ]));
        var kerberos = Assert.Single(stories, s => s.DestinationHostname == "HTTP/web01").Steps[0];
        Assert.Equal(new StoryStep(At(1), EventSource.Kerberos, "Kerberos auth", "target=HTTP/web01 result=0", "OK", 0), kerberos);
        var ntlm = Assert.Single(stories, s => s.DestinationHostname == "Ntlm").Steps[0];
        Assert.Equal("target= result=0xC000006D — logon failure", ntlm.Detail);
        Assert.Equal("Fail", ntlm.Outcome);
        Assert.Equal("target=dc01 result=0", Assert.Single(stories, s => s.DestinationHostname == "dc01").Steps[0].Detail);
    }

    [Fact]
    public void Outcome_is_failed_partial_or_success_and_failures_sort_first()
    {
        var stories = Build(Snap(tcp:
        [
            Tcp(1, 1, "ok-late"), Tcp(0, 2, "ok-early"),
            Tcp(2, 3, "partial"), Tcp(3, 3, "partial", "Refused"),
            Tcp(4, 4, "failed", "Refused"),
        ]));
        Assert.Equal(["failed", "partial", "ok-early", "ok-late"], stories.Select(s => s.DestinationHostname));
        Assert.Equal(["Failed", "Partial", "Success", "Success"], stories.Select(s => s.Outcome));
    }
}
