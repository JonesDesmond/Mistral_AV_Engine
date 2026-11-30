using System.Text.Json;
using System.Text.Json.Serialization;

namespace AegisAV.Shared.Ipc;

public static class PipeChannel
{
    public const string PipeName = "AegisAV.Service.Pipe";
    public const int ConnectTimeoutMs = 1500;
    /// <summary>Messages longer than this are rejected (protects the service from garbage input).</summary>
    public const int MaxLineLength = 256 * 1024;

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string Serialize(PipeMessage message) => JsonSerializer.Serialize(message, Options);

    public static PipeMessage? Deserialize(string line)
    {
        if (line.Length > MaxLineLength) return null;
        try
        {
            return JsonSerializer.Deserialize<PipeMessage>(line, Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>Returns null at end of stream; skips malformed lines.</summary>
    public static async Task<PipeMessage?> ReadAsync(StreamReader reader, CancellationToken ct)
    {
        while (true)
        {
            var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            if (line is null) return null;
            var msg = Deserialize(line);
            if (msg != null) return msg;
        }
    }
}
