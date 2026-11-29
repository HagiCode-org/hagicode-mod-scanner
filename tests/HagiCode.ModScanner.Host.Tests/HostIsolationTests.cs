using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;
using SuperDucky.Host.Isolation;
using Xunit;

namespace SuperDucky.Host.Tests;

/// <summary>
/// Tasks 2.1 and 2.2 under the restricted-token design: the child runs with DISABLE_MAX_PRIVILEGE, only the pipe handles
/// are inherited, and a job enforces memory, process count, deadline and cancellation. Runs on the Windows test host.
/// Needs SUPERDUCKY_PROBE_DIR (the probe publish folder, same runtime pin as the bundle), SUPERDUCKY_SCANNER_DIR (the
/// Scanner publish folder with rules\built-in-rules.v1.json) and SUPERDUCKY_SNAPSHOT_DIR (a snapshot folder holding
/// NoFog.dll). Without them the tests skip rather than fail.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class HostIsolationTests
{
    private static string ProbeDir => Environment.GetEnvironmentVariable("SUPERDUCKY_PROBE_DIR") ?? "";
    private static string ScannerDir => Environment.GetEnvironmentVariable("SUPERDUCKY_SCANNER_DIR") ?? "";
    private static string SnapshotDir => Environment.GetEnvironmentVariable("SUPERDUCKY_SNAPSHOT_DIR") ?? "";

    private static bool ProbeAvailable => OperatingSystem.IsWindows() && Directory.Exists(ProbeDir) && File.Exists(Path.Combine(ProbeDir, "SuperDuckyProbe.exe"));

    private static IsolatedRunResult RunProbe(string arguments, byte[] stdin, TimeSpan deadline, ulong memoryMb = 512, CancellationToken cancellation = default)
    {
        return IsolatedProcess.Run(
            new IsolatedRunOptions(
                Path.Combine(ProbeDir, "SuperDuckyProbe.exe"),
                arguments,
                ProbeDir,
                deadline,
                memoryMb * 1024 * 1024),
            stdin,
            cancellation);
    }

    private static string Text(IsolatedRunResult result) => Encoding.UTF8.GetString(result.Stdout);

    /// <summary>Compares the outcome and, on a mismatch, prints the host's detail and the child's stderr.</summary>
    private static void AssertOutcome(IsolatedOutcome expected, IsolatedRunResult result) =>
        Assert.True(
            result.Outcome == expected,
            $"expected {expected}, got {result.Outcome}; detail: {result.Detail}; exit: {result.ExitCode}; stderr: {result.Stderr}");

    [SkippableFact]
    public void ChildRunsWithARestrictedToken()
    {
        Skip.IfNot(ProbeAvailable, "SUPERDUCKY_PROBE_DIR not set");
        IsolatedRunResult result = RunProbe("token", Array.Empty<byte>(), TimeSpan.FromSeconds(60));

        AssertOutcome(IsolatedOutcome.Completed, result);
        string output = Text(result);
        // Not an AppContainer: the restricted token leaves the user's identity in place.
        Assert.Contains("appcontainer=0", output);
        // DISABLE_MAX_PRIVILEGE leaves at most SeChangeNotify enabled.
        Assert.Matches(@"enabledPrivileges=[01]\b", output);
    }

    [SkippableFact]
    public void ChildCannotStartAnotherProcess()
    {
        Skip.IfNot(ProbeAvailable, "SUPERDUCKY_PROBE_DIR not set");
        // The job's active-process limit of 1 is the only barrier here: the child may not start cmd.exe.
        string output = Text(RunProbe("spawn", Array.Empty<byte>(), TimeSpan.FromSeconds(60)));

        Assert.Contains("RESULT spawn denied", output);
        Assert.DoesNotContain("RESULT spawn allowed", output);
    }

    [SkippableFact]
    public void PipesCarryDataBothWays()
    {
        Skip.IfNot(ProbeAvailable, "SUPERDUCKY_PROBE_DIR not set");
        IsolatedRunResult result = RunProbe("echo", Encoding.UTF8.GetBytes("hello-restricted"), TimeSpan.FromSeconds(60));

        AssertOutcome(IsolatedOutcome.Completed, result);
        Assert.Equal("hello-restricted", Text(result));
    }

    [SkippableFact]
    public void OversizedOutputIsCappedAndTheChildStillCompletes()
    {
        Skip.IfNot(ProbeAvailable, "SUPERDUCKY_PROBE_DIR not set");
        // 12 MB in, 12 MB out: the host keeps MaxCapturedBytes and drains the rest, so the child never blocks on a full pipe.
        byte[] input = new byte[12 * 1024 * 1024];
        Array.Fill(input, (byte)'a');

        IsolatedRunResult result = RunProbe("echo", input, TimeSpan.FromSeconds(120));

        AssertOutcome(IsolatedOutcome.Completed, result);
        Assert.Equal(IsolatedProcess.MaxCapturedBytes, result.Stdout.Length);
    }

    [SkippableFact]
    public void ChildCanReadTheStagedSnapshot()
    {
        Skip.IfNot(ProbeAvailable, "SUPERDUCKY_PROBE_DIR not set");
        using var snapshot = new TempRoot();
        string granted = Path.Combine(snapshot.Path, "Granted.dll");
        File.WriteAllBytes(granted, [1, 2, 3, 4]);

        string output = Text(RunProbe($"read \"{granted}\"", Array.Empty<byte>(), TimeSpan.FromSeconds(60)));

        Assert.Contains("RESULT read allowed bytes=4", output);
    }

    [SkippableFact]
    public void EarlyExitKeepsTheChildCode()
    {
        Skip.IfNot(ProbeAvailable, "SUPERDUCKY_PROBE_DIR not set");
        IsolatedRunResult result = RunProbe("exit 3", Array.Empty<byte>(), TimeSpan.FromSeconds(60));

        AssertOutcome(IsolatedOutcome.EarlyExit, result);
        Assert.Equal(3, result.ExitCode);
    }

    [SkippableFact]
    public void DeadlineTerminatesTheJobAndLeavesNoProbeRunning()
    {
        Skip.IfNot(ProbeAvailable, "SUPERDUCKY_PROBE_DIR not set");
        int before = Process.GetProcessesByName("SuperDuckyProbe").Length;

        var stopwatch = Stopwatch.StartNew();
        IsolatedRunResult result = RunProbe("sleep 60000", Array.Empty<byte>(), TimeSpan.FromSeconds(3));

        AssertOutcome(IsolatedOutcome.Timeout, result);
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(30), $"deadline took {stopwatch.Elapsed}");
        Thread.Sleep(TimeSpan.FromSeconds(2));
        Assert.True(Process.GetProcessesByName("SuperDuckyProbe").Length <= before);
    }

    [SkippableFact]
    public void CancellationTerminatesTheJob()
    {
        Skip.IfNot(ProbeAvailable, "SUPERDUCKY_PROBE_DIR not set");
        using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(3));

        IsolatedRunResult result = RunProbe("sleep 60000", Array.Empty<byte>(), TimeSpan.FromSeconds(60), cancellation: cancel.Token);

        AssertOutcome(IsolatedOutcome.Cancelled, result);
    }

    [SkippableFact]
    public void MemoryLimitIsDistinctFromOtherOutcomes()
    {
        Skip.IfNot(ProbeAvailable, "SUPERDUCKY_PROBE_DIR not set");
        IsolatedRunResult result = RunProbe("alloc 400", Array.Empty<byte>(), TimeSpan.FromSeconds(60), memoryMb: 128);

        AssertOutcome(IsolatedOutcome.MemoryLimit, result);
        Assert.NotEqual(0u, (uint)result.PeakProcessMemoryBytes);
    }

    [SkippableFact]
    public void MissingExecutableStopsLaunchWithSetupFailure()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Windows only");
        IsolatedRunResult result = IsolatedProcess.Run(
            new IsolatedRunOptions(@"C:\does\not\exist.exe", "", @"C:\", TimeSpan.FromSeconds(5), 64 * 1024 * 1024),
            Array.Empty<byte>(),
            CancellationToken.None);

        AssertOutcome(IsolatedOutcome.SetupFailed, result);
        Assert.Null(result.ExitCode);
    }

    [SkippableFact]
    public void ScannerRunsWithARestrictedTokenAndCompletesARealRequest()
    {
        Skip.IfNot(ProbeAvailable, "SUPERDUCKY_PROBE_DIR not set");
        Skip.IfNot(Directory.Exists(ScannerDir) && File.Exists(Path.Combine(ScannerDir, "SuperDuckyScanner.exe")), "SUPERDUCKY_SCANNER_DIR not set");
        Skip.IfNot(Directory.Exists(SnapshotDir) && File.Exists(Path.Combine(SnapshotDir, "NoFog.dll")), "SUPERDUCKY_SNAPSHOT_DIR not set");

        string hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(Path.Combine(SnapshotDir, "NoFog.dll")))).ToLowerInvariant();
        string request = "{\"schemaVersion\":1,\"requestId\":\"restricted-e2e\",\"gameId\":\"duckov\",\"modRef\":{\"source\":\"Workshop\",\"id\":\"3587882002\"},"
            + "\"snapshotId\":\"snap-restricted\",\"inputRoot\":" + JsonString(SnapshotDir) + ","
            + "\"scope\":{\"source\":\"declared\",\"targets\":[{\"path\":\"NoFog.dll\",\"captured\":true}]},"
            + "\"dependencies\":[],\"nativeFiles\":[],\"gameProvidedReferences\":[],"
            + "\"fingerprints\":{\"NoFog.dll\":\"" + hash + "\"},\"capabilities\":{\"status\":\"unavailable\",\"declared\":[]}}";

        string rules = Path.Combine(ScannerDir, "rules", "built-in-rules.v1.json");
        IsolatedRunResult result = IsolatedProcess.Run(
            new IsolatedRunOptions(
                Path.Combine(ScannerDir, "SuperDuckyScanner.exe"),
                $"analyze --rules \"{rules}\"",
                ScannerDir,
                TimeSpan.FromSeconds(120),
                512 * 1024 * 1024),
            Encoding.UTF8.GetBytes(request),
            CancellationToken.None);

        AssertOutcome(IsolatedOutcome.Completed, result);
        string output = Text(result);
        Assert.Matches("\"outcome\"\\s*:\\s*\"completed\"", output);
        Assert.Contains("SD-DYNLOAD-001", output);
    }

    private static string JsonString(string value) => "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
}
