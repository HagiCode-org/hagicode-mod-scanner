using System.Text.Json;
using SuperDucky.Scanner.Analysis;
using SuperDucky.Scanner.Protocol;
using SuperDucky.Scanner.Rules;
using SuperDucky.Scanner.Snippets;

/// <summary>
/// SuperDuckyScanner command line. The host (the Windows scanner host, or a test) writes one JSON request to
/// standard input and reads one JSON document from standard output. Standard error carries no protocol data.
///
///   SuperDuckyScanner --version
///   SuperDuckyScanner analyze --rules &lt;rules.json&gt;          (ScanRequest in, ScanReport out)
///   SuperDuckyScanner snippet --rules &lt;rules.json&gt; [--refs &lt;dir&gt;]   (SnippetRequest in, SnippetResult out)
///
/// Exit codes: 0 a document was written (a failed outcome is still 0), 2 usage error, 3 request not readable,
/// 4 rule pack not usable, 12 out of memory.
/// </summary>
internal static class Program
{
    private static readonly string ScannerVersion = typeof(Program).Assembly.GetName().Version!.ToString(3);

    /// <summary>Largest request document accepted. Requests hold paths and hashes, never file content.</summary>
    private const int MaxRequestBytes = 256 * 1024;

    private const int ExitOk = 0;
    private const int ExitUsage = 2;
    private const int ExitRequest = 3;
    private const int ExitRules = 4;
    private const int ExitOutOfMemory = 12;

    private static int Main(string[] args)
    {
        if (args.Length == 1 && args[0] == "--version")
        {
            Console.Out.WriteLine($"SuperDuckyScanner {ScannerVersion} schema {Wire.SchemaVersion}");
            return ExitOk;
        }

        if (args.Length == 0) return Usage();

        var options = ParseOptions(args.AsSpan(1));
        if (options is null || !options.TryGetValue("rules", out var rulesPath)) return Usage();

        RulePack rules;
        try
        {
            rules = RulePack.Load(rulesPath);
        }
        catch (Exception ex) when (ex is RulePackException or IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine("rule pack not usable: " + ex.Message);
            return ExitRules;
        }

        try
        {
            return args[0] switch
            {
                "analyze" => Analyze(rules),
                "snippet" => Snippet(rules, options.GetValueOrDefault("refs")),
                _ => Usage(),
            };
        }
        catch (OutOfMemoryException)
        {
            // The host maps this code to MemoryLimit. The managed heap is capped below the job's memory limit, so the
            // runtime reports exhaustion as this exception rather than the job notification.
            Console.Error.WriteLine("out of memory while analysing");
            return ExitOutOfMemory;
        }
    }

    private static int Analyze(RulePack rules)
    {
        var bytes = ReadStdin(MaxRequestBytes);
        ScanRequest? request = null;
        if (bytes is not null)
        {
            try
            {
                request = JsonSerializer.Deserialize<ScanRequest>(bytes, Wire.Options);
            }
            catch (JsonException)
            {
                request = null;
            }
        }

        if (request is null)
        {
            WriteDocument(new ScanReport
            {
                ScannerVersion = ScannerVersion,
                RuleSetVersion = rules.RuleSetVersion,
                Outcome = "failed",
                Diagnostics = [new Diagnostic { Code = "request-unreadable" }],
            });
            return ExitRequest;
        }

        var report = ScanEngine.Run(request, rules, ScannerVersion);
        WriteDocument(report);
        return ExitOk;
    }

    private static int Snippet(RulePack rules, string? referenceDirectory)
    {
        _ = rules;
        var bytes = ReadStdin(MaxRequestBytes);
        SnippetRequest? request = null;
        if (bytes is not null)
        {
            try
            {
                request = JsonSerializer.Deserialize<SnippetRequest>(bytes, Wire.Options);
            }
            catch (JsonException)
            {
                request = null;
            }
        }

        if (request is null)
        {
            WriteDocument(new SnippetResult { Ok = false, Reason = "request-unreadable" });
            return ExitRequest;
        }

        WriteDocument(SnippetEngine.Run(request, referenceDirectory));
        return ExitOk;
    }

    /// <summary>Reads standard input up to a limit. Returns null when it is larger.</summary>
    private static byte[]? ReadStdin(int limit)
    {
        using var input = Console.OpenStandardInput();
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int read;
        while ((read = input.Read(chunk, 0, chunk.Length)) > 0)
        {
            if (buffer.Length + read > limit) return null;
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }

    private static void WriteDocument<T>(T document)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(document, Wire.Options);
        using var output = Console.OpenStandardOutput();
        output.Write(json, 0, json.Length);
        output.Flush();
    }

    private static Dictionary<string, string>? ParseOptions(ReadOnlySpan<string> args)
    {
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal) || i + 1 >= args.Length) return null;
            options[args[i][2..]] = args[i + 1];
            i++;
        }
        return options;
    }

    private static int Usage()
    {
        Console.Error.WriteLine(
            "usage: SuperDuckyScanner --version | analyze --rules <rules.json> | snippet --rules <rules.json> [--refs <dir>]");
        return ExitUsage;
    }
}
