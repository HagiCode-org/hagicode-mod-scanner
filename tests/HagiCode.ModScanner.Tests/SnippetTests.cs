using SuperDucky.Scanner.Analysis;
using SuperDucky.Scanner.Protocol;
using SuperDucky.Scanner.Snippets;
using Xunit;

namespace SuperDucky.Scanner.Tests;

public class SnippetTests
{
    private static string ProcessStartToken(string root)
    {
        var report = ScanEngine.Run(
            Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]),
            Fixtures.LoadRules(),
            "test");
        return report.Findings.Single(f => f.RuleId == "SD-PROCESS-001").Method.Token;
    }

    private static SnippetRequest Snippet(string root, string assembly, string token) => new()
    {
        SchemaVersion = 1,
        RequestId = "snip-1",
        InputRoot = root,
        Assembly = assembly,
        MethodToken = token,
    };

    [Fact]
    public void SelectedFindingReturnsItsMethodAsCSharp()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));
        var token = ProcessStartToken(root);

        var result = SnippetEngine.Run(Snippet(root, "Demo.dll", token), null);

        Assert.True(result.Ok, result.Reason);
        Assert.NotNull(result.CSharp);
        Assert.Contains("Process", result.CSharp);
        Assert.Contains("cmd.exe", result.CSharp);
    }

    [Fact]
    public void UnknownMethodTokenReturnsAReason()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));

        var result = SnippetEngine.Run(Snippet(root, "Demo.dll", "0x06000999"), null);

        Assert.False(result.Ok);
        Assert.Equal("method-not-found", result.Reason);
        Assert.Null(result.CSharp);
    }

    [Theory]
    [InlineData("0x0A000001")]
    [InlineData("06000001")]
    [InlineData("")]
    public void MalformedMethodTokenReturnsAReason(string token)
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));

        var result = SnippetEngine.Run(Snippet(root, "Demo.dll", token), null);

        Assert.False(result.Ok);
        Assert.Equal("method-token-invalid", result.Reason);
    }

    [Fact]
    public void MissingAssemblyReturnsAReason()
    {
        var root = Fixtures.NewRoot();

        var result = SnippetEngine.Run(Snippet(root, "Gone.dll", "0x06000001"), null);

        Assert.Equal("assembly-missing", result.Reason);
    }

    [Theory]
    [InlineData("../Demo.dll")]
    [InlineData("/etc/passwd")]
    public void UnsafeAssemblyPathReturnsAReason(string path)
    {
        var root = Fixtures.NewRoot();

        var result = SnippetEngine.Run(Snippet(root, path, "0x06000001"), null);

        Assert.Equal("assembly-unsafe-path", result.Reason);
    }

    [Fact]
    public void CorruptAssemblyReturnsAReasonWhileTheFindingLocationStaysWithTheScanner()
    {
        var root = Fixtures.NewRoot();
        Fixtures.WriteBytes(Path.Combine(root, "Bad.dll"), "not an assembly");

        var result = SnippetEngine.Run(Snippet(root, "Bad.dll", "0x06000001"), null);

        Assert.False(result.Ok);
        Assert.NotNull(result.Reason);
        Assert.Null(result.CSharp);
    }
}
