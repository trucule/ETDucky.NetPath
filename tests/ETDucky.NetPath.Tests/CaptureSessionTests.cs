using ETDucky.NetPath.Models;
using Xunit;
using static ETDucky.NetPath.Tests.TestData;

namespace ETDucky.NetPath.Tests;

public class CaptureSessionTests
{
    [Fact]
    public void A_new_session_is_running_and_carries_its_filter_and_description()
    {
        var before = DateTime.UtcNow;
        var s = new CaptureSession("app.*", "note");
        Assert.True(s.IsRunning);
        Assert.Null(s.StoppedUtc);
        Assert.Equal("app.*", s.ProcessFilterPattern);
        Assert.Equal("note", s.Description);
        Assert.InRange(s.StartedUtc, before, DateTime.UtcNow);
        Assert.Equal(0, s.EventsCaptured);
        Assert.Null(new CaptureSession("x").Description);
    }

    [Fact]
    public void Stop_freezes_the_duration_and_a_second_stop_changes_nothing()
    {
        var s = new CaptureSession("x");
        s.Stop();
        Assert.False(s.IsRunning);
        var stopped = s.StoppedUtc;
        Assert.NotNull(stopped);
        Assert.Equal((stopped.Value - s.StartedUtc).TotalSeconds, s.DurationSeconds);
        Thread.Sleep(20);
        s.Stop();
        Assert.Equal(stopped, s.StoppedUtc);
        Assert.Equal((stopped.Value - s.StartedUtc).TotalSeconds, s.DurationSeconds);
    }

    [Fact]
    public void A_running_session_reports_time_since_start()
    {
        var s = new CaptureSession("x");
        Thread.Sleep(30);
        Assert.InRange(s.DurationSeconds, 0.02, 30);
    }

    [Fact]
    public void Every_event_type_is_counted_and_drained_once_in_order()
    {
        var s = new CaptureSession("x");
        s.Record(Dns(1, 1, "a")); s.Record(Dns(2, 1, "b"));
        s.Record(Tcp(1, 1, "10.0.0.1"));
        s.Record(Tls(1, 1, "a"));
        s.Record(Cert(1, 1, "a"));
        s.Record(Http(1, 1, "u", 200));
        s.Record(Aad(1, 1, "r"));
        s.Record(Auth(1, 1, EventSource.Ntlm, "t"));
        s.Record(new FirewallEvent(T0, 1, "10.0.0.1", 443, "TCP", "rule", null));
        Assert.Equal(9, s.EventsCaptured);

        var d = s.Drain();
        Assert.Equal(["a", "b"], d.Dns.Select(e => e.QueryName));
        Assert.Single(d.Tcp); Assert.Single(d.Tls); Assert.Single(d.Cert); Assert.Single(d.Http);
        Assert.Single(d.Aad); Assert.Single(d.Auth); Assert.Single(d.Wfp);

        var again = s.Drain();
        Assert.Empty(again.Dns); Assert.Empty(again.Tcp); Assert.Empty(again.Tls); Assert.Empty(again.Cert);
        Assert.Empty(again.Http); Assert.Empty(again.Aad); Assert.Empty(again.Auth); Assert.Empty(again.Wfp);
        Assert.Equal(9, s.EventsCaptured);
    }
}
