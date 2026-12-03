using AwesomeAssertions;
using Cause.SecurityManagement.Core.Services.Secrets;
using NUnit.Framework;
using System.Collections.Generic;
using System.Linq;
using System.Linq.Expressions;

namespace Cause.SecurityManagement.Tests.Services.Secrets;

[TestFixture]
public class StoredSecretQueryableExtensionsTests
{
    private const string Secret = "api-key-value";

    private sealed record Row(int Id, string Stored);

    private sealed class StringConstantCollector : ExpressionVisitor
    {
        public List<string> Values { get; } = [];

        protected override Expression VisitConstant(ConstantExpression node)
        {
            if (node.Type == typeof(string))
                Values.Add((string)node.Value);
            return base.VisitConstant(node);
        }
    }

    private static List<int> FindIds(IEnumerable<Row> rows, string presented)
    {
        return rows.AsQueryable().WhereStoredSecretMatches(row => row.Stored, presented).Select(row => row.Id).ToList();
    }

    [Test]
    public void WhereStoredSecretMatches_WhenRowHoldsTheHash_ShouldKeepIt()
    {
        var rows = new[] { new Row(1, StoredSecret.Hash(Secret)), new Row(2, StoredSecret.Hash("other")) };

        FindIds(rows, Secret).Should().Equal(1);
    }

    [Test]
    public void WhereStoredSecretMatches_WhenRowHoldsTheClearValue_ShouldKeepIt()
    {
        var rows = new[] { new Row(1, Secret), new Row(2, "other") };

        FindIds(rows, Secret).Should().Equal(1);
    }

    [Test]
    public void WhereStoredSecretMatches_WhenRowHoldsAClearValueThatLooksHashed_ShouldNotKeepIt()
    {
        var prefixedClearValue = StoredSecret.Prefix + "abc";
        var rows = new[] { new Row(1, prefixedClearValue), new Row(2, null) };

        FindIds(rows, prefixedClearValue).Should().BeEmpty();
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("sha256:abc")]
    public void WhereStoredSecretMatches_WhenPresentedValueIsNotAcceptable_ShouldKeepNoRow(string presented)
    {
        var rows = new[] { new Row(1, "sha256:abc"), new Row(2, "") };

        FindIds(rows, presented).Should().BeEmpty();
    }

    [Test]
    public void WhereStoredSecretMatches_WhenBuilt_ShouldNotEmbedTheSecretAsAConstant()
    {
        var rows = new[] { new Row(1, Secret) }.AsQueryable();
        var collector = new StringConstantCollector();

        collector.Visit(rows.WhereStoredSecretMatches(row => row.Stored, Secret).Expression);

        collector.Values.Should().NotContain(Secret);
        collector.Values.Should().NotContain(StoredSecret.Hash(Secret));
    }
}
