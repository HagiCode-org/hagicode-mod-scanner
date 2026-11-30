using SuperDucky.Scanner.Rules;
using Xunit;

namespace SuperDucky.Scanner.Tests;

public class RulePackTests
{
    private const string MinimalPack = """
        {"schemaVersion":1,"ruleSetVersion":"t","rules":[
          {"id":"SD-FILE-001","category":"files","explanationKey":"k","kind":"call","match":[{"type":"System.IO.File","methods":["Delete"]}]}
        ],"capabilityMappings":{},"trustedReferencePrefixes":["System"]}
        """;

    [Fact]
    public void ShippedPackMapsProcessStartOnlyForProbablyStolen()
    {
        var rules = Fixtures.LoadRules();

        Assert.Equal("1.4.0", rules.RuleSetVersion);
        Assert.Equal("process", rules.MappedCapability("probably-stolen", "SD-PROCESS-001"));
        Assert.Null(rules.MappedCapability("duckov", "SD-PROCESS-001"));
        Assert.Null(rules.MappedCapability("duckov", "SD-STEAM-001"));
        Assert.Equal("files", rules.MappedCapability("probably-stolen", "SD-FILE-001"));
        Assert.Equal("steam", rules.MappedCapability("probably-stolen", "SD-STEAM-001"));
        // Account and workshop-write Steam use is refused outright by the game, not gated by a capability.
        Assert.Null(rules.MappedCapability("probably-stolen", "SD-STEAM-002"));
        Assert.Null(rules.MappedCapability("unknown-game", "SD-PROCESS-001"));
    }

    [Fact]
    public void ShippedPackCoversEveryRequiredRuleFamily()
    {
        var categories = Fixtures.LoadRules().Rules.Select(r => r.Category).ToHashSet();

        Assert.Superset(new HashSet<string> { "process", "files", "network", "dynamic-code", "native" }, categories);
    }

    [Fact]
    public void RejectsMalformedRuleId()
    {
        var json = MinimalPack.Replace("SD-FILE-001", "file-1");

        Assert.Throws<RulePackException>(() => RulePack.Parse(json));
    }

    [Fact]
    public void RejectsUnknownCategory()
    {
        var json = MinimalPack.Replace("\"files\"", "\"bogus\"");

        Assert.Throws<RulePackException>(() => RulePack.Parse(json));
    }

    [Fact]
    public void RejectsCallRuleWithoutMatch()
    {
        var json = MinimalPack.Replace("[{\"type\":\"System.IO.File\",\"methods\":[\"Delete\"]}]", "[]");

        Assert.Throws<RulePackException>(() => RulePack.Parse(json));
    }

    [Fact]
    public void RejectsMappingToUnknownRule()
    {
        var json = MinimalPack.Replace("\"capabilityMappings\":{}", "\"capabilityMappings\":{\"duckov\":{\"SD-NOPE-001\":\"files\"}}");

        Assert.Throws<RulePackException>(() => RulePack.Parse(json));
    }

    [Fact]
    public void RejectsUnsupportedSchemaVersion()
    {
        var json = MinimalPack.Replace("\"schemaVersion\":1", "\"schemaVersion\":2");

        Assert.Throws<RulePackException>(() => RulePack.Parse(json));
    }

    [Theory]
    [InlineData("\"severity\":\"loud\"")]
    [InlineData("\"gameSeverities\":{\"duckov\":\"loud\"}")]
    [InlineData("\"gameVerdicts\":{\"duckov\":\"banned\"}")]
    [InlineData("\"suppressedBy\":[\"SD-NOPE-001\"]")]
    [InlineData("\"kind\":\"heuristic\"")]
    [InlineData("\"kind\":\"heuristic\",\"detector\":\"made-up\"")]
    [InlineData("\"kind\":\"string\"")]
    [InlineData("\"match\":[{\"type\":\"System.IO.File\",\"argument\":{\"mode\":\"sometimes\",\"prefixes\":[\"x\"]}}]")]
    public void RejectsInvalidGradingAndNewRuleKinds(string replacement)
    {
        var key = replacement.Split(':')[0];
        var json = MinimalPack.Replace("\"kind\":\"call\"", key.StartsWith("\"kind", StringComparison.Ordinal) ? replacement : "\"kind\":\"call\"," + replacement);
        if (key == "\"match\"") json = MinimalPack.Replace("\"match\":[{\"type\":\"System.IO.File\",\"methods\":[\"Delete\"]}]", replacement);

        Assert.Throws<RulePackException>(() => RulePack.Parse(json));
    }

    [Fact]
    public void AcceptsAGradedStringRule()
    {
        var json = MinimalPack.Replace(
            "\"kind\":\"call\",\"match\":[{\"type\":\"System.IO.File\",\"methods\":[\"Delete\"]}]",
            "\"kind\":\"string\",\"severity\":\"critical\",\"gameVerdicts\":{\"probably-stolen\":\"refused\"},\"patterns\":[\"wallet.dat\"]");

        var rule = Assert.Single(RulePack.Parse(json).Rules);

        Assert.Equal("critical", rule.Severity);
        Assert.Equal("refused", rule.GameVerdicts["probably-stolen"]);
    }

    [Theory]
    [InlineData("\"tags\":[\"T1027\"]")]
    [InlineData("\"tags\":[\"attack:\"]")]
    [InlineData("\"source\":{\"name\":\"lib\"}")]
    public void RejectsMalformedTagsAndSources(string extra)
    {
        var json = MinimalPack.Replace("\"kind\":\"call\"", "\"kind\":\"call\"," + extra);

        Assert.Throws<RulePackException>(() => RulePack.Parse(json));
    }

    [Fact]
    public void RejectsEntryNamesOnACallRule()
    {
        var json = MinimalPack.Replace("\"methods\":[\"Delete\"]", "\"methods\":[\"Delete\"],\"entries\":[\"Delete\"]");

        Assert.Throws<RulePackException>(() => RulePack.Parse(json));
    }

    [Fact]
    public void InheritedRulesNameTheirLibraryAndAreSuppressedByTheRulesWrittenHere()
    {
        var inherited = Fixtures.LoadRules().Rules.Where(r => r.Id.StartsWith("SD-CAPA-", StringComparison.Ordinal)).ToList();

        Assert.NotEmpty(inherited);
        Assert.All(inherited, r =>
        {
            Assert.Equal("capa-rules", r.Source!.Name);
            Assert.Equal("Apache-2.0", r.Source.License);
            Assert.False(string.IsNullOrEmpty(r.Source.Revision));
            Assert.False(string.IsNullOrEmpty(r.Source.Rule));
            Assert.NotEmpty(r.SuppressedBy);
            Assert.DoesNotContain(r.SuppressedBy, id => id.StartsWith("SD-CAPA-", StringComparison.Ordinal));
        });
        Assert.All(Fixtures.LoadRules().Rules.Where(r => !r.Id.StartsWith("SD-CAPA-", StringComparison.Ordinal)), r => Assert.Null(r.Source));
    }

    [Fact]
    public void RejectsInvalidTrustedBundledResourceSha256()
    {
        var json = MinimalPack.Replace(
            "\"trustedReferencePrefixes\":[\"System\"]",
            "\"trustedReferencePrefixes\":[\"System\"],\"trustedBundledResourceSha256\":[\"not-a-sha256\"]");

        Assert.Throws<RulePackException>(() => RulePack.Parse(json));
    }

    [Theory]
    [InlineData("System.Collections.Generic.List`1<System.String>", "System.Collections.Generic.List")]
    [InlineData("System.Diagnostics.Process", "System.Diagnostics.Process")]
    [InlineData("Outer/Inner", "Outer/Inner")]
    public void NormalizesGenericArityAndArguments(string input, string expected)
    {
        Assert.Equal(expected, RulePack.NormalizeTypeName(input));
    }
}
