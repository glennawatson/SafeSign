// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;
using Refit.Testing;

namespace SafeSign.Providers.Tests.Fuzzing;

/// <summary>Checks the CLI-to-provider mapping with generated option values and absent required fields.</summary>
public sealed class ProviderCatalogFuzzTests
{
    /// <summary>Checks which combinations of independent credential sources can configure each provider.</summary>
    /// <returns>The factory checks.</returns>
    [Test]
    public Task IncompleteModesCannotCreateProviders()
    {
        var value = Gen.Select(Gen.Bool, Gen.Byte.Array[0, 16]).Select(static (absent, bytes) => absent ? null : Convert.ToHexString(bytes));
        return Gen.Select(value, value, value, value).SampleAsync(ProviderCredentialModeTests.VerifyModesAsync, iter: 128);
    }

    /// <summary>Checks that configuration objects use the selected endpoint and never print the credential.</summary>
    /// <returns>The configuration checks.</returns>
    [Test]
    public Task ProvidersHonorTheSelectedEndpoint() =>
        Gen.Select(Gen.Byte.Array[1, 16], Gen.Byte.Array[1, 32]).SampleAsync(
            static (route, value) => ProviderSettingsTests.VerifyEndpointsAsync(new($"https://relay.invalid/{Convert.ToHexString(route)}"), $"private:{Convert.ToBase64String(value)}"),
            iter: 32);

    /// <summary>Checks Azure credential completeness and diagnostic redaction.</summary>
    /// <returns>The configuration checks.</returns>
    [Test]
    public Task BothAzureServicesRequireCompleteCredentials() =>
        Gen.Select(Gen.OneOf(string.Empty, "tenant-id", "client-id", "client-secret"), Gen.Byte.Array[1, 32]).SampleAsync(
            static (omit, value) => ProviderSettingsTests.VerifyCredentialAsync(omit, $"private:{Convert.ToBase64String(value)}"),
            iter: 32);

    /// <summary>Checks the supported configuration and the effect of removing one required setting.</summary>
    /// <param name="name">The provider name.</param>
    /// <param name="keys">The required settings for this authentication mode.</param>
    [Test]
    [Arguments("certum", "access-token")]
    [Arguments("file", "cert-file")]
    [Arguments("store", "thumbprint")]
    [Arguments("aws-kms", "key-id region cert-file access-key-id secret-access-key")]
    [Arguments("azure-key-vault", "vault-uri cert-name access-token")]
    [Arguments("azure-artifact-signing", "endpoint account-name profile-name access-token")]
    [Arguments("digicert-keylocker", "api-key cert-alias")]
    [Arguments("encryption-consulting", "cert-name access-token")]
    [Arguments("fortanix-dsm", "key-id cert-file api-key")]
    [Arguments("garasign", "key-name session-token")]
    [Arguments("google-cloud-kms", "key-version-name cert-file access-token")]
    [Arguments("hashicorp-vault", "vault-address vault-token key-name cert-file")]
    [Arguments("keyfactor-signserver", "endpoint worker cert-file")]
    [Arguments("oracle-kms", "crypto-endpoint key-id cert-file tenancy-ocid user-ocid fingerprint api-key-pem")]
    [Arguments("signpath", "organization-id project-slug policy-slug api-token")]
    [Arguments("sslcom-esigner", "credential-id cert-file")]
    [Arguments("csc", "endpoint credential-id access-token")]
    [Arguments("venafi-codesign", "endpoint key-label access-token")]
    public void RequiredOptionsSelectProvider(string name, string keys)
    {
        var required = keys.Split(' ');
        using var http = new StubHttp();
        var services = new ProviderServices(http.ToSettings(), TimeProvider.System);
        var create = ProviderCatalog.Find(name)!.Create!;
        Gen.Select(Gen.Byte.Array[1, 32], Gen.Int[0, required.Length - 1]).Sample((bytes, index) =>
        {
            var value = Convert.ToHexStringLower(bytes);
            var options = required.ToDictionary(
                static key => key,
                key => key is "endpoint" or "crypto-endpoint" or "vault-uri" or "vault-address" ? $"https://example.invalid/{value}" : value,
                StringComparer.OrdinalIgnoreCase);
            var settings = new ProviderSettings(options, static _ => null);
            var provider = create(settings, services);
            using var disposable = provider as IDisposable;
            if (provider.Name != name)
            {
                return false;
            }

            _ = options.Remove(required[index]);
            _ = Assert.Throws<ProviderConfigurationException>(() => _ = create(settings, services));
            return true;
        });
    }
}
