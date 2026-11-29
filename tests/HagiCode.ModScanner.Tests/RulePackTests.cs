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

        Assert.Equal("1.0.0", rules.RuleSetVersion);
        Assert.Equal("process", rules.MappedCapability("probably-stolen", "SD-PROCESS-001"));
        Assert.Null(rules.MappedCapability("duckov", "SD-PROCESS-001"));
        Assert.Null(rules.MappedCapability("probably-stolen", "SD-FILE-001"));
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
    [InlineData("System.Collections.Generic.List`1<System.String>", "System.Collections.Generic.List")]
    [InlineData("System.Diagnostics.Process", "System.Diagnostics.Process")]
    [InlineData("Outer/Inner", "Outer/Inner")]
    public void NormalizesGenericArityAndArguments(string input, string expected)
    {
        Assert.Equal(expected, RulePack.NormalizeTypeName(input));
    }
}
