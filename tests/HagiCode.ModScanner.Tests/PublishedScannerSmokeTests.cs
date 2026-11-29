using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using SuperDucky.Scanner.Protocol;
using Xunit;

namespace SuperDucky.Scanner.Tests;

/// <summary>
/// Runs the published, framework-dependent Scanner of the current runtime identifier on the pinned .NET runtime, with
/// a scrubbed environment: one analyze and one snippet request on a fixture. Needs SUPERDUCKY_SMOKE_SCANNER_DIR (the
/// publish folder with its rules and refs) and SUPERDUCKY_SMOKE_DOTNET_ROOT (a dotnet root holding Microsoft.NETCore.App
/// 10.0.15, which CI installs as a test dependency). Without them the test skips.
/// </summary>
public class PublishedScannerSmokeTests
{
    [SkippableFact]
    public void PublishedScannerRunsOnThePinnedRuntime()
    {
        var scannerDir = Environment.GetEnvironmentVariable("SUPERDUCKY_SMOKE_SCANNER_DIR") ?? "";
        var runtimeRoot = Environment.GetEnvironmentVariable("SUPERDUCKY_SMOKE_DOTNET_ROOT") ?? "";
        Skip.IfNot(scannerDir.Length > 0 && runtimeRoot.Length > 0, "SUPERDUCKY_SMOKE_SCANNER_DIR and SUPERDUCKY_SMOKE_DOTNET_ROOT not set");

        var exe = Path.Combine(scannerDir, OperatingSystem.IsWindows() ? "SuperDuckyScanner.exe" : "SuperDuckyScanner");
        var rules = Path.Combine(scannerDir, "rules", "built-in-rules.v1.json");
        Assert.True(File.Exists(exe), $"Published Scanner missing: {exe}");
        Assert.True(File.Exists(rules), $"Published rule pack missing: {rules}");

        var input = Fixtures.NewRoot();
        File.Copy(Path.Combine(AppContext.BaseDirectory, "golden", "fixtures", "Demo.dll"), Path.Combine(input, "Demo.dll"));

        var analyzeRequest = new JsonObject
        {
            ["schemaVersion"] = 1,
            ["requestId"] = "smoke-analyze",
            ["gameId"] = "probably-stolen",
            ["modRef"] = new JsonObject { ["source"] = "Local", ["id"] = "smoke-mod" },
            ["snapshotId"] = "smoke-snap",
            ["inputRoot"] = input,
            ["scope"] = new JsonObject
            {
                ["source"] = "declared",
                ["targets"] = new JsonArray(new JsonObject { ["path"] = "Demo.dll", ["captured"] = true }),
            },
            ["capabilities"] = new JsonObject { ["status"] = "unavailable" },
        };
        var analyze = Run(exe, runtimeRoot, ["analyze", "--rules", rules], analyzeRequest.ToJsonString());
        Assert.True(analyze.Code == 0, analyze.Stderr);
        var report = JsonNode.Parse(analyze.Stdout)!;
        Assert.Equal("completed", report["outcome"]!.GetValue<string>());
        Assert.Equal("complete", report["coverage"]!["status"]!.GetValue<string>());
        var finding = report["findings"]!.AsArray().First(f => f!["ruleId"]!.GetValue<string>() == "SD-PROCESS-001");
        var token = finding!["method"]!["token"]!.GetValue<string>();

        var snippetRequest = new JsonObject
        {
            ["schemaVersion"] = 1,
            ["requestId"] = "smoke-snippet",
            ["inputRoot"] = input,
            ["assembly"] = "Demo.dll",
            ["methodToken"] = token,
            ["dependencies"] = new JsonArray(),
        };
        var snippet = Run(exe, runtimeRoot, ["snippet", "--rules", rules, "--refs", Path.Combine(scannerDir, "refs")], snippetRequest.ToJsonString());
        Assert.True(snippet.Code == 0, snippet.Stderr);
        var result = JsonNode.Parse(snippet.Stdout)!;
        Assert.True(result["ok"]!.GetValue<bool>(), snippet.Stdout);
        Assert.False(string.IsNullOrWhiteSpace(result["csharp"]?.GetValue<string>()));
    }

    private static (int Code, string Stdout, string Stderr) Run(string exe, string runtimeRoot, string[] args, string stdin)
    {
        var psi = new ProcessStartInfo(exe)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        // Scrub everything: no inherited DOTNET_*, COREHOST_*, CORECLR_* or COMPLUS_* settings reach the child.
        psi.Environment.Clear();
        if (OperatingSystem.IsWindows())
        {
            psi.Environment["SYSTEMROOT"] = Environment.GetEnvironmentVariable("SYSTEMROOT") ?? @"C:\Windows";
        }
        psi.Environment["DOTNET_ROOT"] = runtimeRoot;

        using var process = Process.Start(psi)!;
        var stderr = process.StandardError.ReadToEndAsync();
        process.StandardInput.Write(stdin);
        process.StandardInput.Close();
        var stdout = process.StandardOutput.ReadToEnd();
        Assert.True(process.WaitForExit(120_000), "Published Scanner did not exit within 120 seconds");
        var errorText = stderr.Wait(10_000) ? stderr.Result : "(stderr not captured)";
        return (process.ExitCode, stdout, errorText);
    }
}
