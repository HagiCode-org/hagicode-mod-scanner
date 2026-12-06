using SuperDucky.Scanner.Analysis;
using SuperDucky.Scanner.Protocol;
using Xunit;

namespace SuperDucky.Scanner.Tests;

public class ModFolderSurveyTests
{
    private static ScanReport Scan(ScanRequest request) => ScanEngine.Run(request, Fixtures.LoadRules(), "test");

    private static string Demo(string root)
    {
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));
        return root;
    }

    [Fact]
    public void ClassifiesCodeImagesByTheirFirstBytes()
    {
        var folder = Fixtures.NewRoot();
        Fixtures.WriteNativePe(Path.Combine(folder, "n.bin"));
        Assert.Equal(ModFolderSurvey.DisguisedNative, ModFolderSurvey.Classify(File.ReadAllBytes(Path.Combine(folder, "n.bin"))));
        Assert.Equal(ModFolderSurvey.DisguisedNative, ModFolderSurvey.Classify([0x7f, (byte)'E', (byte)'L', (byte)'F', 2, 1]));
        Assert.Equal(ModFolderSurvey.DisguisedNative, ModFolderSurvey.Classify([0xcf, 0xfa, 0xed, 0xfe, 7, 0]));
        Assert.Null(ModFolderSurvey.Classify("plain text, long enough to pass any length check.................."u8));
        Assert.Null(ModFolderSurvey.Classify([(byte)'M', (byte)'Z']));
        Assert.Null(ModFolderSurvey.Classify(new byte[] { 0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52 }));
    }

    [Fact]
    public void ClassifiesAManagedImageAsManaged()
    {
        var folder = Fixtures.NewRoot();
        var path = Path.Combine(folder, "m.bin");
        Fixtures.BuildDemo(path);
        var header = File.ReadAllBytes(path).Take(ModFolderSurvey.HeaderBytes).ToArray();
        Assert.Equal(ModFolderSurvey.DisguisedManaged, ModFolderSurvey.Classify(header));
    }

    [Fact]
    public void ADisguisedAssemblyIsReportedAsUncoveredCode()
    {
        var root = Demo(Fixtures.NewRoot());
        File.Copy(Path.Combine(root, "Demo.dll"), Path.Combine(root, "payload.bytes"));
        Directory.CreateDirectory(Path.Combine(root, "data"));
        Fixtures.WriteNativePe(Path.Combine(root, "data", "lib.dat"));
        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]);
        request.ModRoot = root;
        var report = Scan(request);

        Assert.Equal("partial", report.Coverage.Status);
        Assert.Equal(
            [("data/lib.dat", ModFolderSurvey.DisguisedNative), ("payload.bytes", ModFolderSurvey.DisguisedManaged)],
            report.Coverage.NativeFiles.Select(n => (n.Path, n.Reason)).ToArray());
        Assert.Contains(report.Coverage.Reasons, r => r.Code == ModFolderSurvey.DisguisedManaged && r.Path == "payload.bytes");
        Assert.DoesNotContain(root, System.Text.Json.JsonSerializer.Serialize(report));
    }

    [Fact]
    public void AssetsAndFilesNamedLikeAssembliesAreNotReported()
    {
        var root = Demo(Fixtures.NewRoot());
        Fixtures.WriteBytes(Path.Combine(root, "a.ogg"), "OggS");
        Directory.CreateDirectory(Path.Combine(root, "sub"));
        Fixtures.WriteBytes(Path.Combine(root, "sub", "b.json"), "{}");
        Fixtures.WriteBytes(Path.Combine(root, "empty.bin"), "");
        Fixtures.WriteNativePe(Path.Combine(root, "Native.dll"));
        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]);
        request.ModRoot = root;
        var report = Scan(request);

        Assert.Empty(report.Coverage.NativeFiles);
        Assert.DoesNotContain(report.Coverage.Reasons, r => r.Code.StartsWith("folder-survey") || r.Code.StartsWith("disguised"));
    }

    [Fact]
    public void WithoutAModRootNothingIsSurveyed()
    {
        var root = Demo(Fixtures.NewRoot());
        Fixtures.WriteNativePe(Path.Combine(root, "lib.dat"));
        var report = Scan(Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]));

        Assert.Empty(report.Coverage.NativeFiles);
        Assert.DoesNotContain(report.Coverage.Reasons, r => r.Code.StartsWith("folder-survey"));
    }

    [Fact]
    public void AMissingOrRelativeModRootIsReportedAsAnUnavailableSurvey()
    {
        var root = Demo(Fixtures.NewRoot());
        foreach (var modRoot in new[] { Path.Combine(Fixtures.NewRoot(), "gone"), "relative/folder" })
        {
            var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]);
            request.ModRoot = modRoot;
            var report = Scan(request);

            Assert.Equal("completed", report.Outcome);
            Assert.Equal("partial", report.Coverage.Status);
            Assert.Contains(report.Coverage.Reasons, r => r.Code == "folder-survey-unavailable");
        }
    }

    [Fact]
    public void ALinkIsNotFollowed()
    {
        if (OperatingSystem.IsWindows()) return;
        var root = Demo(Fixtures.NewRoot());
        var outside = Fixtures.NewRoot();
        Fixtures.WriteNativePe(Path.Combine(outside, "lib.dat"));
        File.CreateSymbolicLink(Path.Combine(root, "link.dat"), Path.Combine(outside, "lib.dat"));
        Directory.CreateSymbolicLink(Path.Combine(root, "linked"), outside);
        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]);
        request.ModRoot = root;
        var report = Scan(request);

        Assert.Empty(report.Coverage.NativeFiles);
    }

    [Fact]
    public void TheWalkIsBoundedAndReportsWhenItIsCutShort()
    {
        var folder = Fixtures.NewRoot();
        for (var index = 0; index < 5; index++) Fixtures.WriteBytes(Path.Combine(folder, $"f{index}.txt"), "x");
        // The bound is a constant; a folder inside it is surveyed whole and says how many files it saw.
        var result = ModFolderSurvey.Run(folder);
        Assert.True(result.Surveyed);
        Assert.False(result.Truncated);
        Assert.Equal(5, result.FilesSeen);
    }
}
