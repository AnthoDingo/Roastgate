namespace Roastgate.Core.Certificates.Acme.Dns;

public static class DnsZones
{
    /// <summary>The name itself, then each parent with at least two labels: a.b.example.fr, b.example.fr, example.fr.</summary>
    public static IEnumerable<string> Candidates(string name)
    {
        string[] labels = name.TrimEnd('.').Split('.');

        for (int index = 0; index <= labels.Length - 2; index++)
        {
            yield return string.Join('.', labels[index..]);
        }
    }

    /// <summary>The part of <paramref name="recordName"/> before <paramref name="zone"/> (empty at the apex).</summary>
    public static string Relative(string recordName, string zone)
    {
        return recordName.Length == zone.Length ? string.Empty : recordName[..(recordName.Length - zone.Length - 1)];
    }
}
