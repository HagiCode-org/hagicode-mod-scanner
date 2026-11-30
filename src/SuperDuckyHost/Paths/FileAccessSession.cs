using System.Runtime.Versioning;
using System.Text.Json;

namespace SuperDucky.Host.Paths;

/// <summary>Serves sequential file requests while keeping the original root and its ancestors open.</summary>
[SupportedOSPlatform("windows")]
internal static class FileAccessSession
{
    private const int MaxReadBytes = 64 * 1024 * 1024;
    private const long MaxDigestBytes = 512L * 1024 * 1024;

    public static int Run(string root)
    {
        VerifiedFileReader.Folder folder;
        try
        {
            folder = new VerifiedFileReader.Folder(root.Replace('/', '\\'));
        }
        catch (PathRejectedException ex)
        {
            Write(new { reason = ex.Reason });
            return Program.ExitUsage;
        }

        using (folder)
        {
            int retainedCount = 0;
            Write(new { ok = true });
            while (Console.ReadLine() is { } line)
            {
                try
                {
                    using JsonDocument document = JsonDocument.Parse(line);
                    JsonElement request = document.RootElement;
                    string relative = request.GetProperty("path").GetString() ?? throw new JsonException();
                    bool hold = request.TryGetProperty("hold", out var holdProperty) && holdProperty.GetBoolean();
                    if (hold && ++retainedCount > 4096) throw new PathRejectedException("verification-handle-limit");
                    switch (request.GetProperty("op").GetString())
                    {
                        case "kind":
                            Write(new { kind = folder.Kind(relative) });
                            break;
                        case "list":
                            Write(new { names = folder.List(relative) });
                            break;
                        case "read":
                            Write(new { bytes = folder.Read(relative, ReadLimit(request, MaxReadBytes), hold) });
                            break;
                        case "digest":
                            var (sha256, length) = folder.Digest(relative, ReadLimit(request, MaxDigestBytes), hold);
                            Write(new { sha256, length });
                            break;
                        default:
                            throw new JsonException();
                    }
                }
                catch (PathRejectedException ex)
                {
                    Write(new { reason = ex.Reason });
                }
                catch (IOException)
                {
                    Write(new { reason = "unreadable" });
                }
                catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
                {
                    Write(new { reason = "invalid-request" });
                    return Program.ExitUsage;
                }
            }
        }
        return Program.ExitCompleted;
    }

    private static void Write<T>(T response) => Console.WriteLine(JsonSerializer.Serialize(response));

    private static long ReadLimit(JsonElement request, long ceiling)
    {
        long maxBytes = request.GetProperty("maxBytes").GetInt64();
        return maxBytes is >= 0 && maxBytes <= ceiling ? maxBytes : throw new JsonException();
    }
}
