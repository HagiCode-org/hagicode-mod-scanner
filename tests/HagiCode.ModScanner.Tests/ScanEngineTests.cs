using System.Text.Json;
using SuperDucky.Scanner.Analysis;
using SuperDucky.Scanner.Protocol;
using Xunit;
using Xunit.Abstractions;

namespace SuperDucky.Scanner.Tests;

public class ScanEngineTests
{
    private static ScanReport Scan(ScanRequest request) => ScanEngine.Run(request, Fixtures.LoadRules(), "test");

    [Fact]
    public void EachRuleFamilyIsReportedWithItsLocation()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));

        var report = Scan(Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]));

        Assert.Equal("completed", report.Outcome);
        Assert.Equal("complete", report.Coverage.Status);
        var ids = report.Findings.Select(f => f.RuleId).ToHashSet();
        Assert.Superset(new HashSet<string> { "SD-PROCESS-001", "SD-FILE-001", "SD-NET-001", "SD-DYNLOAD-001", "SD-PINVOKE-001" }, ids);

        var process = report.Findings.Single(f => f.RuleId == "SD-PROCESS-001");
        Assert.NotNull(process.IlOffset);
        Assert.Equal("Demo.Entry", process.Method.DeclaringType);
        Assert.Equal("Run", process.Method.Name);
        Assert.StartsWith("0x06", process.Method.Token, StringComparison.Ordinal);
        Assert.Equal("System.Diagnostics.Process.Start", process.MatchedTarget);
        Assert.Equal("Demo.dll", process.Assembly);
        Assert.Equal("process", process.Category);
    }

    [Fact]
    public void PInvokeDeclarationHasNoIlOffsetButHasAMetadataLocation()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));

        var report = Scan(Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]));

        var native = report.Findings.Single(f => f.RuleId == "SD-PINVOKE-001");
        Assert.Null(native.IlOffset);
        Assert.NotNull(native.MetadataLocation);
        Assert.Equal("kernel32.dll!GetTickCount", native.MatchedTarget);
    }

    [Fact]
    public void RepeatedRunsOverTheSameInputsGiveTheSameReport()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));
        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]);

        var first = JsonSerializer.Serialize(Scan(request), Wire.Options);
        var second = JsonSerializer.Serialize(Scan(request), Wire.Options);

        Assert.Equal(first, second);
    }

    [Fact]
    public void CompletedAnalysisWithoutMatchesSaysSo()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildQuiet(Path.Combine(root, "Quiet.dll"));

        var report = Scan(Fixtures.Request(root, "declared", [Fixtures.Captured("Quiet.dll")]));

        Assert.Equal("completed", report.Outcome);
        Assert.Equal("complete", report.Coverage.Status);
        Assert.Empty(report.Findings);
        Assert.Equal(1, report.Coverage.AnalyzedEntries);
    }

    [Fact]
    public void ProcessStartIsDeclaredOnlyWhenTheManifestDeclaresProcess()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));

        var declared = Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]);
        declared.Capabilities = new CapabilityInput { Status = "known", Declared = ["Process", "files"] };
        var undeclared = Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]);
        undeclared.Capabilities = new CapabilityInput { Status = "known", Declared = ["files"] };

        var withProcess = Scan(declared).Findings.Single(f => f.RuleId == "SD-PROCESS-001");
        var withoutProcess = Scan(undeclared).Findings.Single(f => f.RuleId == "SD-PROCESS-001");

        Assert.Equal("declared", withProcess.CapabilityComparison.Status);
        Assert.Equal("process", withProcess.CapabilityComparison.Capability);
        Assert.Equal("undeclared", withoutProcess.CapabilityComparison.Status);
        Assert.Equal("process", withoutProcess.CapabilityComparison.Capability);
        Assert.Equal(withProcess.Method.Token, withoutProcess.Method.Token);
        Assert.Equal(withProcess.Method.Signature, withoutProcess.Method.Signature);
        Assert.Equal(withProcess.IlOffset, withoutProcess.IlOffset);
    }

    [Fact]
    public void UnavailableDeclarationsGiveUnavailableComparisons()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));

        var report = Scan(Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]));

        Assert.Equal("unavailable", report.CapabilityDeclarationStatus);
        Assert.All(report.Findings, f => Assert.Equal("unavailable", f.CapabilityComparison.Status));
    }

    [Fact]
    public void AGameWithoutAConfirmedMappingIsUnmappedAndNeverBorrowsAnotherGamesMapping()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));

        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")], gameId: "duckov");
        request.Capabilities = new CapabilityInput { Status = "known", Declared = ["process"] };
        var process = Scan(request).Findings.Single(f => f.RuleId == "SD-PROCESS-001");

        Assert.Equal("unmapped", process.CapabilityComparison.Status);
        Assert.Null(process.CapabilityComparison.Capability);
    }

    [Fact]
    public void ConfirmedMappingIsCheckedEvenForRulesWithoutAProcessCapability()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));

        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]);
        request.Capabilities = new CapabilityInput { Status = "known", Declared = ["process"] };
        var file = Scan(request).Findings.Single(f => f.RuleId == "SD-FILE-001");

        Assert.Equal("undeclared", file.CapabilityComparison.Status);
    }

    [Fact]
    public void MissingDependencyLeavesPartialCoverageNamingTheReference()
    {
        var root = Fixtures.NewRoot();
        var dep = Fixtures.BuildDependency(Path.Combine(root, "Dep.dll"));
        Fixtures.BuildUser(Path.Combine(root, "User.dll"), dep);
        File.Delete(dep);
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));

        var report = Scan(Fixtures.Request(root, "declared", [Fixtures.Captured("User.dll"), Fixtures.Captured("Demo.dll")]));

        Assert.Equal("completed", report.Outcome);
        Assert.Equal("partial", report.Coverage.Status);
        var unresolved = Assert.Single(report.Coverage.UnresolvedReferences);
        Assert.Equal("Dep", unresolved.Assembly);
        Assert.Equal("User.dll", unresolved.ReferencedBy);
        Assert.Contains(report.Coverage.Reasons, r => r.Code == "reference-unresolved" && r.Detail == "Dep");
        Assert.Contains(report.Findings, f => f.RuleId == "SD-PROCESS-001" && f.IlOffset.HasValue);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void DeclaredSiblingAssembliesProvideReferencesOnlyWhenUnambiguous(bool duplicate)
    {
        var root = Fixtures.NewRoot();
        var dep = Fixtures.BuildDependency(Path.Combine(root, "Dep.dll"));
        Fixtures.BuildUser(Path.Combine(root, "User.dll"), dep);
        var targets = new List<TargetInput> { Fixtures.Captured("User.dll"), Fixtures.Captured("Dep.dll") };
        if (duplicate)
        {
            File.Copy(dep, Path.Combine(root, "Duplicate.dll"));
            targets.Add(Fixtures.Captured("Duplicate.dll"));
        }

        var report = Scan(Fixtures.Request(root, "declared", targets));

        Assert.Equal(targets.Count, report.Coverage.AnalyzedEntries);
        Assert.Equal(duplicate ? "partial" : "complete", report.Coverage.Status);
        Assert.Equal(duplicate, report.Coverage.UnresolvedReferences.Any(r => r.Assembly == "Dep"));
        Assert.Equal(duplicate, report.Coverage.Reasons.Any(r => r.Code == "reference-ambiguous"));
    }

    [Fact]
    public void StagedDependencyResolvesTheReference()
    {
        var root = Fixtures.NewRoot();
        var dep = Fixtures.BuildDependency(Path.Combine(root, "Dep.dll"));
        Fixtures.BuildUser(Path.Combine(root, "User.dll"), dep);

        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("User.dll")]);
        request.Dependencies = [new DependencyInput { Path = "Dep.dll" }];
        var report = Scan(request);

        Assert.Equal("complete", report.Coverage.Status);
        Assert.Empty(report.Coverage.UnresolvedReferences);
        var entry = Assert.Single(report.Coverage.Dependencies);
        Assert.Equal("resolved", entry.Status);
        Assert.Equal("Dep", entry.Assembly);
    }

    [Fact]
    public void GameProvidedReferencesAreRecordedWithoutMakingCoverageIncomplete()
    {
        var root = Fixtures.NewRoot();
        var dep = Fixtures.BuildDependency(Path.Combine(root, "Dep.dll"));
        Fixtures.BuildUser(Path.Combine(root, "User.dll"), dep);

        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("User.dll")]);
        request.GameProvidedReferences = ["Dep"];
        var report = Scan(request);

        Assert.Equal("complete", report.Coverage.Status);
        Assert.Empty(report.Coverage.UnresolvedReferences);
        Assert.Equal("Dep", Assert.Single(report.Coverage.GameProvidedReferences).Assembly);
    }

    [Fact]
    public void GameAssemblyRootsMakeTheAssembliesInThemGameProvided()
    {
        var root = Fixtures.NewRoot();
        var dep = Fixtures.BuildDependency(Path.Combine(root, "Dep.dll"));
        Fixtures.BuildUser(Path.Combine(root, "User.dll"), dep);
        var game = Fixtures.NewRoot();
        Fixtures.WriteBytes(Path.Combine(game, "Dep.dll"), "not read, only listed");

        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("User.dll")]);
        request.GameAssemblyRoots = [game];
        var report = Scan(request);

        Assert.Equal("complete", report.Coverage.Status);
        Assert.Empty(report.Coverage.UnresolvedReferences);
        Assert.DoesNotContain(report.Coverage.Reasons, r => r.Code == "reference-unresolved");
        Assert.Equal("Dep", Assert.Single(report.Coverage.GameProvidedReferences).Assembly);
    }

    [Fact]
    public void AssemblyMissingFromTheGameAssemblyRootsStaysUnresolved()
    {
        var root = Fixtures.NewRoot();
        var dep = Fixtures.BuildDependency(Path.Combine(root, "Dep.dll"));
        Fixtures.BuildUser(Path.Combine(root, "User.dll"), dep);
        var game = Fixtures.NewRoot();
        Fixtures.WriteBytes(Path.Combine(game, "Other.dll"), "unrelated");

        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("User.dll")]);
        request.GameAssemblyRoots = [game];
        var report = Scan(request);

        Assert.Equal("Dep", Assert.Single(report.Coverage.UnresolvedReferences).Assembly);
        Assert.Empty(report.Coverage.GameProvidedReferences);
    }

    [Fact]
    public void MissingOrRelativeGameAssemblyRootsAreSkippedWithoutFailingTheScan()
    {
        var root = Fixtures.NewRoot();
        var dep = Fixtures.BuildDependency(Path.Combine(root, "Dep.dll"));
        Fixtures.BuildUser(Path.Combine(root, "User.dll"), dep);

        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("User.dll")]);
        request.GameAssemblyRoots = [Path.Combine(Fixtures.NewRoot(), "not-installed"), "relative/Managed", ""];
        var report = Scan(request);

        Assert.Equal("completed", report.Outcome);
        Assert.Equal("Dep", Assert.Single(report.Coverage.UnresolvedReferences).Assembly);
    }

    [Fact]
    public void MissingTargetFailsWhenNothingElseCanBeRead()
    {
        var root = Fixtures.NewRoot();

        var report = Scan(Fixtures.Request(root, "declared", [Fixtures.Captured("Missing.dll")]));

        Assert.Equal("failed", report.Outcome);
        Assert.Equal("notAnalyzed", report.Coverage.Status);
        var target = Assert.Single(report.Coverage.Targets);
        Assert.Equal("missing", target.Status);
        Assert.Equal(0, report.Coverage.AnalyzedEntries);
    }

    [Fact]
    public void CorruptTargetIsReportedAndValidFindingsAreKept()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));
        Fixtures.WriteBytes(Path.Combine(root, "Bad.dll"), "this is not an assembly");

        var report = Scan(Fixtures.Request(root, "declared", [Fixtures.Captured("Bad.dll"), Fixtures.Captured("Demo.dll")]));

        Assert.Equal("completed", report.Outcome);
        Assert.Equal("partial", report.Coverage.Status);
        var bad = report.Coverage.Targets.Single(t => t.Path == "Bad.dll");
        Assert.Equal("corrupt", bad.Status);
        Assert.Equal("not-a-pe-image", bad.Reason);
        Assert.Contains(report.Coverage.Reasons, r => r.Code == "target-corrupt" && r.Path == "Bad.dll");
        Assert.Contains(report.Findings, f => f.RuleId == "SD-PROCESS-001");
    }

    [Fact]
    public void NativeBinaryIsNotManagedAndInventoriedAsUncovered()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));
        Fixtures.WriteNativePe(Path.Combine(root, "Native.dll"));

        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Native.dll"), Fixtures.Captured("Demo.dll")]);
        request.NativeFiles = ["Engine/native.dll"];
        var report = Scan(request);

        var native = report.Coverage.Targets.Single(t => t.Path == "Native.dll");
        Assert.Equal("notManaged", native.Status);
        Assert.Equal("native-image", native.Reason);
        var uncovered = Assert.Single(report.Coverage.NativeFiles);
        Assert.Equal("Engine/native.dll", uncovered.Path);
        Assert.Equal("native-binary-uncovered", uncovered.Reason);
        Assert.Equal("partial", report.Coverage.Status);
    }

    [Fact]
    public void UnavailableScopeIsNotAnalyzedWithItsReason()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));
        var request = Fixtures.Request(root, "unavailable", [Fixtures.Captured("Demo.dll")]);
        request.Scope.Reason = "no-manifest";

        var report = Scan(request);

        Assert.Equal("completed", report.Outcome);
        Assert.Equal("notAnalyzed", report.Coverage.Status);
        Assert.Contains(report.Coverage.Reasons, r => r.Code == "scope-unavailable" && r.Detail == "no-manifest");
        Assert.Empty(report.Findings);
    }

    [Fact]
    public void DeclaredScopeWithNoManagedTargetsSaysSo()
    {
        var root = Fixtures.NewRoot();

        var report = Scan(Fixtures.Request(root, "declared", []));

        Assert.Equal("completed", report.Outcome);
        Assert.Equal("notAnalyzed", report.Coverage.Status);
        Assert.Contains(report.Coverage.Reasons, r => r.Code == "no-managed-targets");
    }

    [Theory]
    [InlineData("../Demo.dll")]
    [InlineData("sub/../Demo.dll")]
    [InlineData("/Demo.dll")]
    [InlineData("\\\\server\\share\\Demo.dll")]
    [InlineData("C:Demo.dll")]
    [InlineData("Demo.dll:stream")]
    [InlineData("")]
    public void UnsafeTargetPathsAreRejectedBeforeAnyRead(string path)
    {
        var root = Fixtures.NewRoot();
        var outside = Path.Combine(Path.GetDirectoryName(root)!, "Demo.dll");
        Fixtures.BuildDemo(outside);

        var report = Scan(Fixtures.Request(root, "declared", [new TargetInput { Path = path }]));

        var target = Assert.Single(report.Coverage.Targets);
        Assert.Equal("rejected", target.Status);
        Assert.Equal("unsafe-path", target.Reason);
        Assert.Empty(report.Findings);
    }

    [SkippableFact]
    public void SymbolicLinkTargetIsRejected()
    {
        var root = Fixtures.NewRoot();
        var real = Fixtures.BuildDemo(Path.Combine(root, "Real.dll"));
        File.CreateSymbolicLink(Path.Combine(root, "Link.dll"), real);

        var report = Scan(Fixtures.Request(root, "declared", [Fixtures.Captured("Link.dll")]));

        var target = Assert.Single(report.Coverage.Targets);
        Assert.Equal("rejected", target.Status);
        Assert.Equal("link", target.Reason);
        Assert.Empty(report.Findings);
    }

    [Fact]
    public void OversizedTargetIsNotRead()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));
        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]);
        request.MaxAssemblyBytes = 16;

        var report = Scan(request);

        var target = Assert.Single(report.Coverage.Targets);
        Assert.Equal("tooLarge", target.Status);
        Assert.Empty(report.Findings);
    }

    [Fact]
    public void LargeAssemblyAboveLegacy64MbLimitIsScannedViaStreaming()
    {
        var root = Fixtures.NewRoot();
        var path = Fixtures.BuildDemo(Path.Combine(root, "LargeDemo.dll"));
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.ReadWrite))
        {
            fs.SetLength(68L * 1024 * 1024);
        }

        var report = Scan(Fixtures.Request(root, "declared", [Fixtures.Captured("LargeDemo.dll")]));

        Assert.Equal("completed", report.Outcome);
        Assert.Equal("complete", report.Coverage.Status);
        Assert.Contains(report.Findings, f => f.RuleId == "SD-PROCESS-001");
    }

    [Fact]
    public void RequestWithAnUnsupportedSchemaFailsWithADiagnostic()
    {
        var root = Fixtures.NewRoot();
        var request = Fixtures.Request(root, "declared", []);
        request.SchemaVersion = 2;

        var report = Scan(request);

        Assert.Equal("failed", report.Outcome);
        Assert.Equal("unsupported-schema", Assert.Single(report.Diagnostics).Code);
    }

    [Fact]
    public void MissingInputRootFailsWithADiagnostic()
    {
        var request = Fixtures.Request(Path.Combine(Path.GetTempPath(), "no-such-" + Guid.NewGuid().ToString("N")), "declared", []);

        var report = Scan(request);

        Assert.Equal("failed", report.Outcome);
        Assert.Equal("input-root-missing", Assert.Single(report.Diagnostics).Code);
    }

    [Fact]
    public void ReportCarriesTheVersionedContractFields()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));
        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]);
        request.Fingerprints = new Dictionary<string, string> { ["Demo.dll"] = new string('a', 64) };

        var json = JsonSerializer.Serialize(Scan(request), Wire.Options);
        using var document = JsonDocument.Parse(json);
        var root0 = document.RootElement;

        foreach (var name in new[]
        {
            "schemaVersion", "scannerVersion", "ruleSetVersion", "requestId", "outcome", "diagnostics", "coverage",
            "findings", "gameId", "modRef", "snapshotId", "fingerprints", "scopeSource", "declaredCapabilities",
            "capabilityDeclarationStatus",
        })
        {
            Assert.True(root0.TryGetProperty(name, out _), "missing " + name);
        }

        Assert.Equal(1, root0.GetProperty("schemaVersion").GetInt32());
        Assert.Equal(new string('a', 64), root0.GetProperty("fingerprints").GetProperty("Demo.dll").GetString());
        var coverage = root0.GetProperty("coverage");
        foreach (var name in new[] { "status", "reasons", "targets", "analyzedEntries", "skippedEntries", "unresolvedReferences", "nativeFiles" })
        {
            Assert.True(coverage.TryGetProperty(name, out _), "missing coverage." + name);
        }
        var finding = root0.GetProperty("findings")[0];
        foreach (var name in new[] { "ruleId", "category", "explanationKey", "assembly", "moduleName", "moduleMvid", "method", "matchedTarget", "capabilityComparison" })
        {
            Assert.True(finding.TryGetProperty(name, out _), "missing finding." + name);
        }
    }

    [Fact]
    public void LibraryRoleTargetResolvesReferencesWithoutEmittingModFindings()
    {
        var root = Fixtures.NewRoot();
        var dep = Fixtures.BuildDependency(Path.Combine(root, "Dep.dll"));
        Fixtures.BuildUser(Path.Combine(root, "User.dll"), dep);
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));

        var request = Fixtures.Request(root, "discovered",
        [
            Fixtures.Captured("User.dll"),
            new TargetInput { Path = "Dep.dll", Captured = true, Role = "library" },
            new TargetInput { Path = "Demo.dll", Captured = true, Role = "library" },
        ]);
        var report = Scan(request);

        Assert.Equal("completed", report.Outcome);
        Assert.Equal("complete", report.Coverage.Status);
        Assert.Empty(report.Findings);
        Assert.Equal("library", report.Coverage.Targets.Single(t => t.Path == "Demo.dll").Role);
    }
}
