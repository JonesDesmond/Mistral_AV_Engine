using System.Text.Json;

namespace AegisAV.Shared.Ipc;

public static class PipeChannel
{
    public const string PipeName = "AegisAV.Service.Pipe";
    public const int ConnectTimeoutMs = 1500;

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    public static string Serialize(PipeMessage message) => JsonSerializer.Serialize(message, Options);

    public static PipeMessage? Deserialize(string line)
    {
        try
        {
            return JsonSerializer.Deserialize<PipeMessage>(line, Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static async Task<PipeMessage?> ReadAsync(StreamReader reader, CancellationToken ct)
    {
        var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
        return line is null ? null : Deserialize(line);
    }

    public static async Task WriteAsync(StreamWriter writer, PipeMessage message, CancellationToken ct)
        => await writer.WriteLineAsync(Serialize(message), ct).ConfigureAwait(false);
}
