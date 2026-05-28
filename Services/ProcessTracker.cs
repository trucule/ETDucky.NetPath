using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.RegularExpressions;

namespace ETDucky.NetPath.Services;

/// <summary>
/// Tracks the live set of PIDs whose network activity we want to
/// surface. A PID joins on either: its image filename matches the
/// operator-supplied regex, or its parent PID is already tracked.
///
/// Empty / null / "*" pattern means "everything" — system-wide
/// capture, useful for "I don't know which process is failing."
///
/// Same pattern as AvProfiler's ProcessTracker. Kept duplicate
/// because each tool is a standalone repo with no shared library.
/// </summary>
public sealed class ProcessTracker
{
    private readonly ConcurrentDictionary<int, string> _tracked = new();
    private readonly Regex? _imageRegex;
    private readonly bool _trackEverything;

    public ProcessTracker(string? imageBasenamePattern)
    {
        if (string.IsNullOrWhiteSpace(imageBasenamePattern) ||
            imageBasenamePattern.Trim() == "*")
        {
            _trackEverything = true;
            _imageRegex = null;
        }
        else
        {
            _imageRegex = new Regex(imageBasenamePattern,
                RegexOptions.Compiled | RegexOptions.IgnoreCase);
        }

        if (!_trackEverything) SeedFromRunning();
    }

    public bool IsTracked(int pid) => _trackEverything || _tracked.ContainsKey(pid);

    public string? GetProcessName(int pid)
        => _tracked.TryGetValue(pid, out var name) ? name : null;

    public void OnProcessStart(int pid, int parentPid, string imageFileName)
    {
        if (_trackEverything) return;
        var basename = ExtractBasename(imageFileName);
        bool joins = _tracked.ContainsKey(parentPid)
                  || (_imageRegex?.IsMatch(basename) ?? false);
        if (joins) _tracked[pid] = basename;
    }

    public void OnProcessExit(int pid) => _tracked.TryRemove(pid, out _);

    private void SeedFromRunning()
    {
        try
        {
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    var name = p.ProcessName + ".exe";
                    if (_imageRegex!.IsMatch(name)) _tracked[p.Id] = name;
                }
                catch { }
                finally { p.Dispose(); }
            }
        }
        catch { }
    }

    private static string ExtractBasename(string imageFileName)
    {
        if (string.IsNullOrEmpty(imageFileName)) return string.Empty;
        var lastSlash = imageFileName.LastIndexOfAny(new[] { '\\', '/' });
        return lastSlash >= 0 ? imageFileName[(lastSlash + 1)..] : imageFileName;
    }
}
