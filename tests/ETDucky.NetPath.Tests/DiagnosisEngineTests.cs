using System.Text;
using ETDucky.NetPath.Models;
using ETDucky.NetPath.Services;
using Xunit;
using static ETDucky.NetPath.Tests.TestData;

namespace ETDucky.NetPath.Tests;

public class DiagnosisEngineTests
{
    private static string[] Rules(params StoryStep[] steps)
        => Assert.Single(DiagnosisEngine.Diagnose([Story("host.example", "app.exe", steps)]))
            .Verdicts.Select(v => v.RuleName).ToArray();

    // One trigger per rule: the step that fires it, and the rule name.
    private static readonly (EventSource Source, string Detail, string Outcome, string Rule)[] TriggerRows =
    [
        (EventSource.DnsClient, "host → NXDOMAIN", "Fail", "DnsResolutionFailed"),
        (EventSource.DnsClient, "host → nxdomain", "Fail", "DnsResolutionFailed"),
        (EventSource.DnsClient, "host → ServerFailure", "OK", "DnsServFail"),
        (EventSource.DnsClient, "host → serverfailure", "OK", "DnsServFail"),
        (EventSource.KernelNetwork, "10.0.0.1:443", "Fail", "TcpConnectFailed"),
        (EventSource.Capi2, "cn (UntrustedRoot)", "OK", "TlsUntrustedRoot"),
        (EventSource.Capi2, "cn (untrustedroot)", "OK", "TlsUntrustedRoot"),
        (EventSource.Schannel, "alert unknown_ca", "OK", "TlsUnknownCa"),
        (EventSource.Schannel, "alert UNKNOWN_CA", "OK", "TlsUnknownCa"),
        (EventSource.Schannel, "alert protocol_version", "OK", "TlsProtocolVersion"),
        (EventSource.Schannel, "alert PROTOCOL_VERSION", "OK", "TlsProtocolVersion"),
        (EventSource.AzureAd, "AADSTS53003: x", "OK", "AadConditionalAccess"),
        (EventSource.AzureAd, "AADSTS50158: x", "OK", "AadConditionalAccess"),
        (EventSource.AzureAd, "AADSTS53000: x", "OK", "AadConditionalAccess"),
        (EventSource.AzureAd, "AADSTS50053: x", "OK", "AadInvalidGrant"),
        (EventSource.AzureAd, "AADSTS50057: x", "OK", "AadInvalidGrant"),
        (EventSource.AzureAd, "AADSTS50034: x", "OK", "AadInvalidGrant"),
        (EventSource.AzureAd, "AADSTS70008: x", "OK", "AadInvalidGrant"),
        (EventSource.Kerberos, "KDC_ERR_S_PRINCIPAL_UNKNOWN", "OK", "KerberosSpnUnknown"),
        (EventSource.Kerberos, "KDC_ERR_PREAUTH_REQUIRED", "OK", "KerberosPreauthRequired"),
        (EventSource.WinHttp, "https://h/x  → 401", "OK", "Http401WwwAuthenticate"),
        (EventSource.WinINet, "https://h/x  → 401", "OK", "Http401WwwAuthenticate"),
        (EventSource.WinHttp, "https://h/x  → 403", "OK", "Http403ServiceForbidden"),
        (EventSource.WinINet, "https://h/x  → 403", "OK", "Http403ServiceForbidden"),
    ];

    public static TheoryData<EventSource, string, string, string> Triggers
    {
        get
        {
            var data = new TheoryData<EventSource, string, string, string>();
            foreach (var r in TriggerRows) data.Add(r.Source, r.Detail, r.Outcome, r.Rule);
            return data;
        }
    }

    [Theory]
    [MemberData(nameof(Triggers))]
    public void The_trigger_step_fires_exactly_its_rule(EventSource source, string detail, string outcome, string rule)
    {
        Assert.Equal([rule], Rules(Step(source, detail, outcome)));
        // Other steps in the story do not hide it.
        Assert.Equal([rule], Rules(Step(EventSource.WebAuth, "noise"), Step(source, detail, outcome), Step(EventSource.WebAuth, "noise")));
    }

    [Theory]
    [MemberData(nameof(Triggers))]
    public void The_same_text_from_another_source_fires_nothing(EventSource source, string detail, string outcome, string rule)
    {
        // WebAuth is a source no rule listens to. A failed step from it
        // must not fire the rule either.
        Assert.NotEqual(EventSource.WebAuth, source);
        Assert.DoesNotContain(rule, Rules(Step(EventSource.WebAuth, detail, outcome)));
    }

    [Fact]
    public void A_clean_story_has_no_verdicts()
        => Assert.Empty(Rules(
            Step(EventSource.DnsClient, "host → 10.0.0.1"), Step(EventSource.KernelNetwork, "10.0.0.1:443"),
            Step(EventSource.Schannel, "host TLS 1.3"), Step(EventSource.Capi2, "cn (Trusted)"),
            Step(EventSource.WinHttp, "https://h/x  → 200"), Step(EventSource.AzureAd, "client=a resource=b"),
            Step(EventSource.Kerberos, "target=a result=0")));

    [Theory]
    [InlineData(EventSource.DnsClient, "host → NXDOMAIN", "OK")]
    [InlineData(EventSource.DnsClient, "host → Refused", "Fail")]
    [InlineData(EventSource.KernelNetwork, "10.0.0.1:443", "OK")]
    [InlineData(EventSource.Capi2, "cn (Revoked)", "Fail")]
    [InlineData(EventSource.Schannel, "alert handshake_failure", "Fail")]
    [InlineData(EventSource.AzureAd, "AADSTS50126: x", "Fail")]
    [InlineData(EventSource.AzureAd, "aadsts53003: x", "Fail")]
    [InlineData(EventSource.Kerberos, "kdc_err_s_principal_unknown", "Fail")]
    [InlineData(EventSource.Kerberos, "KDC_ERR_OTHER", "Fail")]
    [InlineData(EventSource.WinHttp, "https://h/x →401", "Fail")]
    [InlineData(EventSource.WinHttp, "https://h/x  → 500", "Fail")]
    public void Near_misses_fire_nothing(EventSource source, string detail, string outcome)
        => Assert.Empty(Rules(Step(source, detail, outcome)));

    [Fact]
    public void Nxdomain_is_judged_on_the_last_failed_dns_step()
    {
        Assert.Equal(["DnsResolutionFailed"], Rules(
            Step(EventSource.DnsClient, "host → Refused", "Fail"), Step(EventSource.DnsClient, "host → NXDOMAIN", "Fail")));
        Assert.Empty(Rules(
            Step(EventSource.DnsClient, "host → NXDOMAIN", "Fail"), Step(EventSource.DnsClient, "host → Refused", "Fail")));
    }

    [Fact]
    public void A_failed_tcp_connect_is_not_reported_when_dns_already_failed()
        => Assert.Empty(Rules(
            Step(EventSource.DnsClient, "host → Refused", "Fail"), Step(EventSource.KernelNetwork, "10.0.0.1:443", "Fail")));

    [Fact]
    public void Verdicts_are_ordered_most_severe_first()
    {
        var verdicts = Assert.Single(DiagnosisEngine.Diagnose([Story("h", "p",
            Step(EventSource.Kerberos, "KDC_ERR_PREAUTH_REQUIRED"),
            Step(EventSource.WinHttp, "u  → 401"),
            Step(EventSource.WinHttp, "u  → 403"),
            Step(EventSource.Capi2, "UntrustedRoot"))])).Verdicts;
        Assert.Equal(
            [DiagnosisSeverity.Critical, DiagnosisSeverity.Problem, DiagnosisSeverity.Hint, DiagnosisSeverity.Info],
            verdicts.Select(v => v.Severity));
    }

    [Fact]
    public void Each_story_is_diagnosed_on_its_own_and_otherwise_unchanged()
    {
        var clean = Story("clean", "p", Step(EventSource.Schannel, "fine"));
        var bad = Story("bad", "p", Step(EventSource.Schannel, "unknown_ca"));
        var result = DiagnosisEngine.Diagnose([clean, bad]);
        Assert.Equal(2, result.Count);
        Assert.Empty(result[0].Verdicts);
        Assert.Single(result[1].Verdicts);
        Assert.Equal(clean with { Verdicts = result[0].Verdicts }, result[0]);
        Assert.Same(bad.Steps, result[1].Steps);
    }

    [Fact]
    public void Verdict_text_for_every_rule_matches_the_snapshot()
    {
        var sb = new StringBuilder();
        foreach (var (source, detail, outcome, _) in TriggerRows.DistinctBy(r => r.Rule))
        {
            foreach (var v in Assert.Single(DiagnosisEngine.Diagnose([Story("host.example", "app.exe", Step(source, detail, outcome))])).Verdicts)
            {
                sb.Append("== ").Append(v.RuleName).Append(" | ").Append(v.Severity).Append(" | ").Append(v.Title).Append('\n')
                  .Append(v.Explanation).Append('\n').Append(v.Suggestion ?? "(no suggestion)").Append('\n');
            }
        }
        Snapshot.Match("verdicts", sb.ToString());
    }
}
