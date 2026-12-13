// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using Refit;
using SafeSign.Providers.Azure;
using SafeSign.Providers.AzureArtifactSigning;
using SafeSign.Providers.DigiCert;
using SafeSign.Providers.EncryptionConsulting;
using SafeSign.Providers.Fortanix;
using SafeSign.Providers.GaraSign;
using SafeSign.Providers.Google;
using SafeSign.Providers.Venafi;
using SafeSign.Signing;

namespace SafeSign.Providers.Tests;

/// <summary>Checks which combinations of configured credentials each signing provider accepts.</summary>
public sealed class ProviderCredentialModeTests
{
    /// <summary>Length of a credential generated for one test run.</summary>
    private const int MarkerLength = 32;

    /// <summary>Checks absent, empty and nonempty fields for every supported authentication alternative.</summary>
    /// <returns>The configuration checks.</returns>
    [Test]
    public async Task OnlyCompleteCredentialModesAreAccepted()
    {
        var marker = RandomNumberGenerator.GetHexString(MarkerLength);
        string?[] choices = [null, string.Empty, marker];
        foreach (var token in choices)
        {
            foreach (var client in choices)
            {
                foreach (var user in choices)
                {
                    foreach (var secret in choices)
                    {
                        await VerifyModesAsync(token, client, user, secret);
                    }
                }
            }
        }
    }

    /// <summary>Checks independent authentication alternatives and both halves of a username/password pair.</summary>
    /// <param name="token">The direct credential or certificate alias.</param>
    /// <param name="client">The client certificate file or second direct credential.</param>
    /// <param name="user">The username or keypair identifier.</param>
    /// <param name="secret">The password or keypair certificate file.</param>
    /// <returns>The acceptance and diagnostic checks.</returns>
    internal static async Task VerifyModesAsync(string? token, string? client, string? user, string? secret)
    {
        var settings = new RefitSettings();
        var time = TimeProvider.System;
        var endpoint = new Uri("https://sign.invalid");
        var hasDirect = !string.IsNullOrEmpty(token);
        var hasClient = !string.IsNullOrEmpty(client);
        var hasPair = !string.IsNullOrEmpty(user) && !string.IsNullOrEmpty(secret);
        var apiKey = RandomNumberGenerator.GetHexString(MarkerLength);
        var acceptsTokenOrClient = hasDirect || hasClient;
        var credential = hasClient ? new EntraIdCredential("tenant", "client", client!) : null;
        await CheckFactoryAsync(
            () => new AzureKeyVaultProvider(settings, new(endpoint, "key") { AccessToken = token, Credential = credential }, time),
            "azure-key-vault",
            acceptsTokenOrClient,
            "Entra ID");
        await CheckFactoryAsync(
            () => new AzureArtifactSigningProvider(settings, new(endpoint, "account", "profile") { AccessToken = token, Credential = credential }, time),
            "azure-artifact-signing",
            acceptsTokenOrClient,
            "Entra ID");
        await CheckFactoryAsync(
            () => new GoogleCloudKmsProvider(settings, new("key", "signer.pem") { AccessToken = token, ServiceAccountKeyPath = client }, time),
            "google-cloud-kms",
            acceptsTokenOrClient,
            "service account");
        await CheckFactoryAsync(
            () => new VenafiProvider(settings, new(endpoint, "key") { AccessToken = token, Username = user, Password = secret }, time),
            "venafi-codesign",
            hasDirect || hasPair);
        await CheckFactoryAsync(
            () => new CodeSignSecureProvider(settings, new("certificate") { AccessToken = token, Username = user, Password = secret }, time),
            "encryption-consulting",
            hasDirect || hasPair);
        await CheckFactoryAsync(
            () => new GaraSignProvider(settings, new("key") { SessionToken = token, ClientCertificateFile = client, Username = user, Password = secret }, time),
            "garasign",
            hasDirect || hasClient || hasPair);
        await CheckFactoryAsync(
            () => new DigiCertKeyLockerProvider(settings, new(apiKey) { CertificateAlias = token, CertificateId = client, KeypairId = user, CertificateFile = secret }, time),
            "digicert-keylocker",
            hasDirect || hasClient || hasPair);
        await CheckFactoryAsync(
            () => new FortanixDsmProvider(settings, new("key", "certificate") { AccessToken = token, ApiKey = client }, time),
            "fortanix-dsm",
            acceptsTokenOrClient);
    }

    /// <summary>Checks factory acceptance without contacting a service.</summary>
    /// <param name="factory">The real configured provider constructor.</param>
    /// <param name="name">The catalog name.</param>
    /// <param name="accepted">Whether complete credentials were supplied.</param>
    /// <param name="diagnostic">Expected guidance for an invalid configuration.</param>
    /// <returns>The configuration check.</returns>
    private static async Task CheckFactoryAsync(Func<ISigningProvider> factory, string name, bool accepted, string diagnostic = "requires")
    {
        if (accepted)
        {
            await Assert.That(factory().Name).IsEqualTo(name);
        }
        else
        {
            var failure = Assert.Throws<ProviderConfigurationException>(() => factory());
            await Assert.That(failure!.Message).Contains(diagnostic);
        }
    }
}
