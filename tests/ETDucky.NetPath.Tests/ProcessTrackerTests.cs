using ETDucky.NetPath.Services;
using Xunit;

namespace ETDucky.NetPath.Tests;

public class ProcessTrackerTests
{
    [Fact]
    public void A_matching_image_is_tracked_by_basename_and_its_children_follow()
    {
        var t = new ProcessTracker(@"^nptest-parent\.exe$");
        t.OnProcessStart(900001, 0, @"\Device\HarddiskVolume3\Apps\NPTEST-parent.exe");
        t.OnProcessStart(900002, 900001, "C:/tools/child.exe");
        t.OnProcessStart(900003, 0, "unrelated.exe");

        Assert.Equal("NPTEST-parent.exe", t.GetProcessName(900001));
        Assert.Equal("child.exe", t.GetProcessName(900002));
        Assert.True(t.IsTracked(900002));
        Assert.False(t.IsTracked(900003));
        Assert.Null(t.GetProcessName(900003));

        t.OnProcessExit(900001);
        Assert.False(t.IsTracked(900001));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData(" * ")]
    public void An_empty_or_star_pattern_tracks_everything_without_names(string? pattern)
    {
        var t = new ProcessTracker(pattern);
        t.OnProcessStart(900001, 0, "any.exe");
        Assert.True(t.IsTracked(900001));
        Assert.True(t.IsTracked(123456789));
        Assert.Null(t.GetProcessName(900001));
    }
}
