using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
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
            // Pass 1: snapshot all running processes with their parent PIDs.
            var allProcesses = new Dictionary<int, (string Name, int ParentPid)>();
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    var name = p.ProcessName + ".exe";
                    var parentPid = 0;
                    try { parentPid = GetParentPid(p); } catch { }
                    allProcesses[p.Id] = (name, parentPid);
                }
                catch { }
                finally { p.Dispose(); }
            }

            // Pass 2: seed every process whose image name matches the regex.
            foreach (var (pid, (name, _)) in allProcesses)
                if (_imageRegex!.IsMatch(name)) _tracked[pid] = name;

            // Pass 3: propagate to already-running children of seeded PIDs.
            // Iterate until no new PIDs are added (handles arbitrary depth).
            // This is what catches Electron/CEF child processes (renderer,
            // GPU, network-service) that are already alive at capture start
            // and therefore never fire an ETW ProcessStart event.
            bool added;
            do
            {
                added = false;
                foreach (var (pid, (name, parentPid)) in allProcesses)
                {
                    if (!_tracked.ContainsKey(pid) && _tracked.ContainsKey(parentPid))
                    {
                        _tracked[pid] = name;
                        added = true;
                    }
                }
            }
            while (added);
        }
        catch { }
    }

    /// <summary>
    /// Returns the parent PID via NtQueryInformationProcess — lighter than
    /// WMI and available on all Windows versions we support.
    /// Throws on access-denied (cross-session protected processes); callers
    /// catch and fall back to parentPid = 0.
    /// </summary>
    private static int GetParentPid(Process p)
    {
        var pbi = new NtProcessBasicInfo();
        int size = 0;
        // A failed query (non-zero NTSTATUS) leaves the struct unfilled; say
        // so with 0, the same fallback the caller uses when this throws.
        int status = NtQueryInformationProcess(p.Handle, 0, ref pbi, Marshal.SizeOf(pbi), ref size);
        if (status != 0) return 0;
        return pbi.InheritedFromUniqueProcessId.ToInt32();
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        IntPtr processHandle,
        int    processInformationClass,
        ref NtProcessBasicInfo processInformation,
        int    processInformationLength,
        ref int returnLength);

    [StructLayout(LayoutKind.Sequential)]
    private struct NtProcessBasicInfo
    {
        public IntPtr ExitStatus;
        public IntPtr PebBaseAddress;
        public IntPtr AffinityMask;
        public IntPtr BasePriority;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    private static readonly SearchValues<char> PathSeparators = SearchValues.Create("\\/");

    private static string ExtractBasename(string imageFileName)
    {
        if (string.IsNullOrEmpty(imageFileName)) return string.Empty;
        var lastSlash = imageFileName.AsSpan().LastIndexOfAny(PathSeparators);
        return lastSlash >= 0 ? imageFileName[(lastSlash + 1)..] : imageFileName;
    }
}
