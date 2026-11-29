using System.Runtime.Versioning;
using System.Text.Json;
using SuperDucky.Host.Isolation;
using SuperDucky.Host.Paths;

namespace SuperDucky.Host;

/// <summary>
/// Windows scanner host. It starts the Scanner under a restricted token (DISABLE_MAX_PRIVILEGE) inside a job, feeds it
/// the ScanRequest from stdin and copies its stdout back. The Scanner is never started when isolation cannot be established.
///
///   SuperDuckyHost run --scanner &lt;SuperDuckyScanner.exe&gt; --bundle &lt;dir&gt; --snapshot &lt;dir&gt; --rules &lt;rules.json&gt;
///                      [--deadline-ms N] [--memory-mb N]
///
/// Exit codes: 0 Scanner completed, the Scanner's own code otherwise on EarlyExit (13), 10 timeout, 12 memory limit,
/// 2 usage or request mismatch, 20 isolation setup failed.
/// </summary>
internal static class Program
{
    public const int ExitCompleted = 0;
    public const int ExitTimeout = 10;
    public const int ExitMemoryLimit = 12;
    public const int ExitEarlyExit = 13;
    public const int ExitUsage = 2;
    public const int ExitSetupFailed = 20;

    private static int Main(string[] args)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("SuperDuckyHost runs on Windows only.");
            return ExitUsage;
        }

        if (args is ["files", var root])
        {
            return FileAccessSession.Run(root);
        }

        if (args.Length == 0 || args[0] != "run")
        {
            Console.Error.WriteLine("usage: SuperDuckyHost run --scanner <exe> --bundle <dir> --snapshot <dir> --rules <json> [--deadline-ms N] [--memory-mb N]");
            return ExitUsage;
        }

        Dictionary<string, string> options = ParseOptions(args.AsSpan(1));
        foreach (string required in new[] { "scanner", "bundle", "snapshot", "rules" })
        {
            if (!options.ContainsKey(required))
            {
                Console.Error.WriteLine($"missing --{required}");
                return ExitUsage;
            }
        }

        return RunScanner(options);
    }

    [SupportedOSPlatform("windows")]
    private static int RunScanner(Dictionary<string, string> options)
    {
        string scanner = Path.GetFullPath(options["scanner"]);
        string bundle = Path.GetFullPath(options["bundle"]);
        string snapshot = Path.GetFullPath(options["snapshot"]);
        string rules = Path.GetFullPath(options["rules"]);
        string operation = options.GetValueOrDefault("operation", "analyze");
        if (operation is not ("analyze" or "snippet")) return ExitUsage;
        string references = Path.Combine(bundle, "refs");
        long deadlineMs = options.TryGetValue("deadline-ms", out string? d) ? long.Parse(d) : 60_000;
        ulong memoryBytes = (options.TryGetValue("memory-mb", out string? m) ? ulong.Parse(m) : 512) * 1024 * 1024;

        byte[] request = ReadStdin();
        if (!RequestMatchesSnapshot(request, snapshot))
        {
            Console.Error.WriteLine("request inputRoot does not match --snapshot; nothing was started");
            return ExitUsage;
        }

        IsolatedRunResult result = IsolatedProcess.Run(
            new IsolatedRunOptions(
                ExecutablePath: Path.Combine(bundle, Path.GetFileName(scanner)),
                Arguments: $"{operation} --rules \"{rules}\" --refs \"{references}\"",
                WorkingDirectory: bundle,
                Deadline: TimeSpan.FromMilliseconds(deadlineMs),
                ProcessMemoryLimitBytes: memoryBytes),
            request,
            CancellationToken.None);

        using (Stream stdout = Console.OpenStandardOutput())
        {
            stdout.Write(result.Stdout, 0, result.Stdout.Length);
            stdout.Flush();
        }

        if (!string.IsNullOrEmpty(result.Stderr))
        {
            Console.Error.Write(result.Stderr);
        }

        switch (result.Outcome)
        {
            case IsolatedOutcome.Completed:
                return ExitCompleted;
            case IsolatedOutcome.Timeout:
                Console.Error.WriteLine("scanner timed out; job terminated");
                return ExitTimeout;
            case IsolatedOutcome.MemoryLimit:
                Console.Error.WriteLine("scanner reached its memory limit: " + result.Detail);
                return ExitMemoryLimit;
            case IsolatedOutcome.EarlyExit:
                Console.Error.WriteLine($"scanner exited early with code {result.ExitCode}");
                return ExitEarlyExit;
            case IsolatedOutcome.SetupFailed:
                Console.Error.WriteLine("launch failed: " + result.Detail);
                return ExitSetupFailed;
            default:
                Console.Error.WriteLine("unexpected outcome " + result.Outcome);
                return ExitSetupFailed;
        }
    }

    private static bool RequestMatchesSnapshot(byte[] request, string snapshot)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(request);
            string? inputRoot = doc.RootElement.GetProperty("inputRoot").GetString();
            return inputRoot is not null
                && string.Equals(Path.GetFullPath(inputRoot).TrimEnd('\\'), snapshot.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return false;
        }
    }

    private static byte[] ReadStdin()
    {
        using var stdin = Console.OpenStandardInput();
        using var buffer = new MemoryStream();
        stdin.CopyTo(buffer);
        return buffer.ToArray();
    }

    private static Dictionary<string, string> ParseOptions(ReadOnlySpan<string> args)
    {
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 0; i + 1 < args.Length; i += 2)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal))
            {
                break;
            }

            options[args[i][2..]] = args[i + 1];
        }

        return options;
    }
}
