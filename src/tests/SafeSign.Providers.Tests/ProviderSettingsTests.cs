// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using SafeSign.Providers.Aws;
using SafeSign.Providers.Azure;
using SafeSign.Providers.AzureArtifactSigning;
using SafeSign.Providers.Certum;
using SafeSign.Providers.DigiCert;
using SafeSign.Providers.EncryptionConsulting;
using SafeSign.Providers.Fortanix;
using SafeSign.Providers.GaraSign;
using SafeSign.Providers.Google;
using SafeSign.Providers.Shared;
using SafeSign.Providers.SignPath;
using SafeSign.Providers.Venafi;

namespace SafeSign.Providers.Tests;

/// <summary>Checks provider configuration, endpoint selection and diagnostic redaction.</summary>
public sealed class ProviderSettingsTests
{
    /// <summary>The length of a disposable marker used in place of a credential.</summary>
    private const int MarkerLength = 32;

    /// <summary>The common option for selecting an endpoint.</summary>
    private const string EndpointOption = "endpoint";

    /// <summary>The Azure Artifact Signing account option.</summary>
    private const string AccountOption = "account-name";

    /// <summary>Checks that both Azure signing services require the full credential tuple.</summary>
    /// <param name="omit">The item to omit, or an empty string for a complete credential.</param>
    /// <returns>The configuration checks.</returns>
    [Test]
    [Arguments("")]
    [Arguments("tenant-id")]
    [Arguments("client-id")]
    [Arguments("client-secret")]
    public Task AzureRequiresCompleteCredential(string omit) => VerifyCredentialAsync(omit, RandomNumberGenerator.GetHexString(MarkerLength));

    /// <summary>Checks that overrides are honored without leaking credentials in diagnostic text.</summary>
    /// <returns>The endpoint and redaction checks.</returns>
    [Test]
    public Task EndpointOverridesAndCredentialRedaction() =>
        VerifyEndpointsAsync(new("https://relay.invalid/sign"), RandomNumberGenerator.GetHexString(MarkerLength));

    /// <summary>Checks whether the complete tuple is available without exposing its secret.</summary>
    /// <param name="omit">The omitted setting, if any.</param>
    /// <param name="secret">The transient test credential.</param>
    /// <returns>The tuple and redaction checks.</returns>
    internal static async Task VerifyCredentialAsync(string omit, string secret)
    {
        Dictionary<string, string> values = new(StringComparer.OrdinalIgnoreCase)
        {
            ["vault-uri"] = "https://vault.invalid",
            ["cert-name"] = "signer",
            [EndpointOption] = "https://account.invalid",
            [AccountOption] = "account",
            ["certificate-profile-name"] = "profile",
            ["tenant-id"] = "tenant",
            ["client-id"] = "client",
            ["client-secret"] = secret,
        };
        _ = values.Remove(omit);
        var settings = new ProviderSettings(values, static _ => null);
        var vault = AzureKeyVaultOptions.FromSettings(settings);
        var artifact = AzureArtifactSigningOptions.FromSettings(settings);
        await Assert.That(artifact.CertificateProfileName).IsEqualTo("profile");
        await Assert.That(vault.Credential).IsEqualTo(artifact.Credential);
        if (omit.Length == 0)
        {
            await Assert.That(vault.Credential!.ClientSecret).IsEqualTo(secret);
            await Assert.That(vault.Credential.ToString()).DoesNotContain(secret);
        }
        else
        {
            await Assert.That(vault.Credential).IsNull();
        }

        await Assert.That(vault.ToString()).DoesNotContain(secret);
        await Assert.That(artifact.ToString()).DoesNotContain(secret);
        _ = values.Remove("certificate-profile-name");
        var profileError = Assert.Throws<ProviderConfigurationException>(() => AzureArtifactSigningOptions.FromSettings(settings));
        await Assert.That(profileError!.Message).Contains("profile-name");
        _ = values.Remove(AccountOption);
        var accountError = Assert.Throws<ProviderConfigurationException>(() => AzureArtifactSigningOptions.FromSettings(settings));
        await Assert.That(accountError!.Message).Contains(AccountOption);
    }

    /// <summary>Checks endpoint propagation and redaction for each provider.</summary>
    /// <param name="endpoint">The requested authority and route.</param>
    /// <param name="secret">The value that must not appear in diagnostic output.</param>
    /// <returns>The endpoint and redaction checks.</returns>
    internal static async Task VerifyEndpointsAsync(Uri endpoint, string secret)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [EndpointOption] = endpoint.AbsoluteUri,
            ["api-key"] = secret,
            ["access-token"] = secret,
            ["api-token"] = secret,
            ["session-token"] = secret,
            ["password"] = secret,
            ["access-key-id"] = "account",
            ["secret-access-key"] = secret,
            ["region"] = "region",
            ["key-id"] = "key",
            ["cert-file"] = "test.pem",
            ["cert-name"] = "signer",
            ["key-name"] = "key",
            ["key-label"] = "label",
            ["project-slug"] = "project",
            ["policy-slug"] = "policy",
            ["organization-id"] = "organization",
            ["key-version-name"] = "version",
        };
        var settings = new ProviderSettings(values, static _ => null);
        var aws = AwsKmsOptions.FromSettings(settings);
        var google = GoogleCloudKmsOptions.FromSettings(settings);
        var fortanix = FortanixDsmOptions.FromSettings(settings);
        var digicert = DigiCertKeyLockerOptions.FromSettings(settings);
        var gara = GaraSignOptions.FromSettings(settings);
        var secure = CodeSignSecureOptions.FromSettings(settings);
        var signPath = SignPathOptions.FromSettings(settings);
        var venafi = VenafiOptions.FromSettings(settings);
        Uri?[] endpoints = [aws.Endpoint, google.Endpoint, fortanix.Endpoint, digicert.Endpoint, gara.Endpoint, secure.Endpoint, signPath.Endpoint, venafi.Endpoint];
        foreach (var actual in endpoints)
        {
            await Assert.That(actual).IsEqualTo(endpoint);
        }

        var key = new GoogleServiceAccountKey("signer@example.invalid", secret, null, null);
        var token = new CachedAccessToken(secret, DateTimeOffset.UnixEpoch, secret);
        object[] printable = [aws.Credentials, key, google, fortanix, digicert, gara, secure, signPath, venafi, new OAuthTokenResponse(secret, null), token];
        foreach (var item in printable)
        {
            await Assert.That(item.ToString()!).DoesNotContain(secret);
        }

        _ = values.Remove(EndpointOption);
        await Assert.That(AwsKmsOptions.FromSettings(settings).Endpoint).IsNull();
        await Assert.That(GoogleCloudKmsOptions.FromSettings(settings).Endpoint.Host).IsEqualTo("cloudkms.googleapis.com");
        await Assert.That(FortanixDsmOptions.FromSettings(settings).Endpoint).IsEqualTo(FortanixDsmOptions.DefaultEndpoint);
        await Assert.That(DigiCertKeyLockerOptions.FromSettings(settings).Endpoint).IsEqualTo(DigiCertKeyLockerOptions.DefaultEndpoint);
        await Assert.That(GaraSignOptions.FromSettings(settings).Endpoint).IsEqualTo(GaraSignOptions.DefaultEndpoint);
        await Assert.That(CodeSignSecureOptions.FromSettings(settings).Endpoint).IsEqualTo(CodeSignSecureOptions.DefaultEndpoint);
        await Assert.That(SignPathOptions.FromSettings(settings).Endpoint).IsEqualTo(SignPathOptions.DefaultEndpoint);
        await VerifyInvalidEndpointsAsync(endpoint, secret);
        await VerifyCertumSettingsAsync(endpoint, secret);
    }

    /// <summary>Checks default, environment and explicit credential settings in their documented order.</summary>
    /// <param name="endpoint">The custom endpoint.</param>
    /// <param name="secret">The generated credential value.</param>
    /// <returns>The configuration checks.</returns>
    private static async Task VerifyCertumSettingsAsync(Uri endpoint, string secret)
    {
        const string alias = "alias";
        const string setting = "setting";
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var settings = new ProviderSettings(values, static _ => null);
        _ = Assert.Throws<ProviderConfigurationException>(() => CertumOptions.FromSettings(settings));
        values["email"] = "signer@example.invalid";
        _ = Assert.Throws<ProviderConfigurationException>(() => CertumOptions.FromSettings(settings));
        values["otp"] = secret;
        var defaults = CertumOptions.FromSettings(settings);
        await Assert.That(defaults.Endpoint).IsEqualTo(CertumOptions.DefaultEndpoint);
        await Assert.That(defaults.ClientId).IsEqualTo(CertumOptions.DefaultClientId);
        await Assert.That(defaults.ClientSecret).IsEqualTo(CertumOptions.DefaultClientSecret);
        values["otp"] = string.Empty;
        values["otp-uri"] = secret;
        values[EndpointOption] = endpoint.AbsoluteUri;
        values["client-id"] = endpoint.Host;
        values["client-secret"] = secret;
        var custom = CertumOptions.FromSettings(settings);
        await Assert.That(custom.Endpoint).IsEqualTo(endpoint);
        await Assert.That(custom.ClientId).IsEqualTo(endpoint.Host);
        await Assert.That(custom.ClientSecret).IsEqualTo(secret);
        await Assert.That(custom.TotpSecret).IsEqualTo(secret);
        values.Clear();
        values["refresh-token"] = secret;
        await Assert.That(CertumOptions.FromSettings(settings).RefreshToken).IsEqualTo(secret);
        values[alias] = string.Empty;
        settings = new(values, name => name == "second" ? secret : string.Empty);
        await Assert.That(ProviderSettingsReader.Require(settings, setting, alias, "second")).IsEqualTo(secret);
        _ = Assert.Throws<ProviderConfigurationException>(() => ProviderSettingsReader.Require(settings, setting));
        _ = Assert.Throws<ProviderConfigurationException>(() => ProviderSettingsReader.Require(settings, setting, alias));
    }

    /// <summary>Checks that endpoint validation reports the option name without echoing a possible credential.</summary>
    /// <param name="endpoint">A valid replacement endpoint.</param>
    /// <param name="secret">A marker that must not reach users.</param>
    /// <returns>The configuration checks.</returns>
    private static async Task VerifyInvalidEndpointsAsync(Uri endpoint, string secret)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var settings = new ProviderSettings(values, static _ => null);
        var services = new ProviderServices(new Refit.RefitSettings(), TimeProvider.System);
        foreach (var (provider, option) in new[] { ("oracle-kms", "crypto-endpoint"), ("hashicorp-vault", "vault-address"), ("keyfactor-signserver", EndpointOption) })
        {
            values[option] = $"invalid address {secret}";
            var create = ProviderCatalog.Find(provider)!.Create!;
            var error = Assert.Throws<ProviderConfigurationException>(() => create(settings, services));
            await Assert.That(error!.Message).Contains(option);
            await Assert.That(error.Message).DoesNotContain(secret);
        }

        values["crypto-endpoint"] = endpoint.AbsoluteUri;
        values["api-key-file"] = Path.Combine(Path.GetTempPath(), $"missing-{Guid.NewGuid():N}.pem");
        var missing = Assert.Throws<ProviderConfigurationException>(() => Oracle.OracleCloudKmsProvider.FromSettings(settings, services));
        await Assert.That(missing!.Message).Contains(values["api-key-file"]);
    }
}
