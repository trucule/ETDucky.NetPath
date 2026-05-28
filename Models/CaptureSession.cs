using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;

namespace ETDucky.NetPath.Models;

/// <summary>
/// In-flight capture state. ETW callbacks (which may fire on multiple
/// threads concurrently) push typed event records into the per-source
/// queues; the UI drains them after Stop() into snapshots that feed the
/// story builder and the diagnosis engine.
///
/// We keep one queue per event type rather than a single union queue so
/// the consumer side doesn't have to switch on type during drain — each
/// queue's element type is already known.
/// </summary>
public sealed class CaptureSession
{
    public DateTime StartedUtc { get; }
    public DateTime? StoppedUtc { get; private set; }
    public string ProcessFilterPattern { get; }
    public string? Description { get; set; }

    private readonly ConcurrentQueue<DnsEvent>             _dns  = new();
    private readonly ConcurrentQueue<TcpEvent>             _tcp  = new();
    private readonly ConcurrentQueue<TlsEvent>             _tls  = new();
    private readonly ConcurrentQueue<CertValidationEvent>  _cert = new();
    private readonly ConcurrentQueue<HttpEvent>            _http = new();
    private readonly ConcurrentQueue<AadEvent>             _aad  = new();
    private readonly ConcurrentQueue<AuthEvent>            _auth = new();
    private readonly ConcurrentQueue<FirewallEvent>        _wfp  = new();
    private long _totalCaptured;

    public long EventsCaptured => Interlocked.Read(ref _totalCaptured);
    public bool IsRunning => StoppedUtc is null;

    public CaptureSession(string processFilterPattern, string? description = null)
    {
        ProcessFilterPattern = processFilterPattern;
        Description = description;
        StartedUtc = DateTime.UtcNow;
    }

    public void Record(DnsEvent  e) { _dns.Enqueue(e);  Bump(); }
    public void Record(TcpEvent  e) { _tcp.Enqueue(e);  Bump(); }
    public void Record(TlsEvent  e) { _tls.Enqueue(e);  Bump(); }
    public void Record(CertValidationEvent e) { _cert.Enqueue(e); Bump(); }
    public void Record(HttpEvent e) { _http.Enqueue(e); Bump(); }
    public void Record(AadEvent  e) { _aad.Enqueue(e);  Bump(); }
    public void Record(AuthEvent e) { _auth.Enqueue(e); Bump(); }
    public void Record(FirewallEvent e) { _wfp.Enqueue(e); Bump(); }

    public void Stop() => StoppedUtc ??= DateTime.UtcNow;

    public double DurationSeconds
        => ((StoppedUtc ?? DateTime.UtcNow) - StartedUtc).TotalSeconds;

    /// <summary>
    /// Drains every queue into immutable snapshots. Safe to call from
    /// the UI thread; new events arriving after the drain will be
    /// missed (which is fine — we only drain after Stop()).
    /// </summary>
    public DrainedSnapshot Drain()
    {
        return new DrainedSnapshot(
            DrainQueue(_dns),
            DrainQueue(_tcp),
            DrainQueue(_tls),
            DrainQueue(_cert),
            DrainQueue(_http),
            DrainQueue(_aad),
            DrainQueue(_auth),
            DrainQueue(_wfp));
    }

    private void Bump() => Interlocked.Increment(ref _totalCaptured);

    private static List<T> DrainQueue<T>(ConcurrentQueue<T> q)
    {
        var list = new List<T>();
        while (q.TryDequeue(out var item)) list.Add(item);
        return list;
    }
}

public sealed record DrainedSnapshot(
    List<DnsEvent>            Dns,
    List<TcpEvent>            Tcp,
    List<TlsEvent>            Tls,
    List<CertValidationEvent> Cert,
    List<HttpEvent>           Http,
    List<AadEvent>            Aad,
    List<AuthEvent>           Auth,
    List<FirewallEvent>       Wfp
);
