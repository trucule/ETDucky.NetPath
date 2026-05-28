using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using ETDucky.NetPath.Models;

namespace ETDucky.NetPath.Services;

/// <summary>
/// Save/load a CaptureSummary as JSON. Same pattern as AvProfiler's
/// ResultExporter — versioned envelope so future schema migrations
/// have a hook, indented JSON for grep-ability, enum names rather
/// than ordinals so the format survives refactoring.
/// </summary>
public static class ResultExporter
{
    private const int SchemaVersion = 1;

    private static readonly JsonSerializerOptions _opts = new()
    {
        WriteIndented          = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters             = { new JsonStringEnumConverter() },
    };

    public static void Save(CaptureSummary s, string path)
    {
        var env = new Envelope(SchemaVersion, s);
        File.WriteAllText(path, JsonSerializer.Serialize(env, _opts));
    }

    public static CaptureSummary? Load(string path)
    {
        var json = File.ReadAllText(path);
        var env  = JsonSerializer.Deserialize<Envelope>(json, _opts);
        if (env is null) return null;
        if (env.SchemaVersion != SchemaVersion)
            throw new InvalidDataException(
                $"Report schemaVersion {env.SchemaVersion} is not supported " +
                $"by this build (expected {SchemaVersion}).");
        return env.Summary;
    }

    private sealed record Envelope(int SchemaVersion, CaptureSummary Summary);
}
