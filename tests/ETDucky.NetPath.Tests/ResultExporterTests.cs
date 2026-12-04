using ETDucky.NetPath.Models;
using ETDucky.NetPath.Services;
using Xunit;
using static ETDucky.NetPath.Tests.TestData;

namespace ETDucky.NetPath.Tests;

public sealed class ResultExporterTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), "netpath-test-" + Guid.NewGuid().ToString("N") + ".json");

    public void Dispose()
    {
        if (File.Exists(_path)) File.Delete(_path);
    }

    private static CaptureSummary Summary()
    {
        var story = Story("host.example", "app.exe", Step(EventSource.Schannel, "tls")) with
        {
            Verdicts = [new DiagnosisVerdict(DiagnosisSeverity.Info, "t", "e", null, "r")],
        };
        return new CaptureSummary(T0, 1.5, "app", null, 3, [story],
            [Auth(1, 1, EventSource.Kerberos, "spn")],
            [new FirewallEvent(T0, 1, "10.0.0.1", 443, "TCP", "rule", null)],
            [new EscalationHint("p", "s", "r", "t", "i")],
            Snap(dns: [Dns(1, 1, "host.example", 0, "10.0.0.1")]));
    }

    [Fact]
    public void A_saved_report_loads_back_with_the_same_content()
    {
        ResultExporter.Save(Summary(), _path);
        var loaded = ResultExporter.Load(_path);

        Assert.NotNull(loaded);
        Assert.Equal(T0, loaded.CapturedUtc);
        Assert.Equal(1.5, loaded.DurationSeconds);
        Assert.Equal("app", loaded.ProcessFilter);
        Assert.Null(loaded.Description);
        Assert.Equal(3, loaded.EventsCaptured);
        var story = Assert.Single(loaded.Stories);
        Assert.Equal("host.example", story.DestinationHostname);
        Assert.Equal(EventSource.Schannel, Assert.Single(story.Steps).Source);
        Assert.Equal(DiagnosisSeverity.Info, Assert.Single(story.Verdicts).Severity);
        Assert.Equal("spn", Assert.Single(loaded.AuthFailures).Target);
        Assert.Equal("rule", Assert.Single(loaded.FirewallDrops).FilterName);
        Assert.Equal("p", Assert.Single(loaded.EscalationHints).ProcessName);
        Assert.Equal(["10.0.0.1"], Assert.Single(loaded.RawEvents.Dns).ResolvedAddresses);
    }

    [Fact]
    public void The_file_is_indented_json_with_enum_names_and_no_nulls()
    {
        ResultExporter.Save(Summary(), _path);
        var json = File.ReadAllText(_path);
        Assert.StartsWith("{" + Environment.NewLine + "  \"SchemaVersion\": 1,", json, StringComparison.Ordinal);
        Assert.Contains("\"Source\": \"Schannel\"", json, StringComparison.Ordinal);
        Assert.Contains("\"Severity\": \"Info\"", json, StringComparison.Ordinal);
        Assert.DoesNotContain("null", json, StringComparison.Ordinal);
    }

    [Fact]
    public void A_report_from_another_schema_version_is_refused()
    {
        ResultExporter.Save(Summary(), _path);
        File.WriteAllText(_path, File.ReadAllText(_path).Replace("\"SchemaVersion\": 1", "\"SchemaVersion\": 2", StringComparison.Ordinal));
        var ex = Assert.Throws<InvalidDataException>(() => ResultExporter.Load(_path));
        Assert.Equal("Report schemaVersion 2 is not supported by this build (expected 1).", ex.Message);
    }

    [Fact]
    public void A_file_holding_json_null_loads_as_null()
    {
        File.WriteAllText(_path, "null");
        Assert.Null(ResultExporter.Load(_path));
    }
}
