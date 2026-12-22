using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Roastgate.Core.Sso;

/// <summary>What oauth2-proxy needs for a site and must never end up in the nginx file.</summary>
public sealed record OAuth2ProxySecrets(string ClientSecret, string CookieSecret)
{
    public static string NewCookieSecret()
    {
        return Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
    }

    /// <summary>The rule of oauth2-proxy: 16, 24 or 32 bytes, either raw or in URL-safe base64.</summary>
    public static bool IsValidCookieSecret(string secret)
    {
        string trimmed = secret.TrimEnd('=');

        return (Base64Url.IsValid(trimmed, out int decodedLength) && decodedLength is 16 or 24 or 32)
               || Encoding.UTF8.GetByteCount(secret) is 16 or 24 or 32;
    }

    /// <summary>Keeps the secrets out of logs.</summary>
    public override string ToString()
    {
        return nameof(OAuth2ProxySecrets);
    }
}
