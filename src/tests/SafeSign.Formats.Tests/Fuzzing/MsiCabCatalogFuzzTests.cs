// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;

namespace SafeSign.Formats.Tests.Fuzzing;

/// <summary>Checks MsiCabCatalog behavior with generated signing inputs.</summary>
public sealed class MsiCabCatalogFuzzTests
{
    /// <summary>Maximum payload length for generated signing cases.</summary>
    private const int MaxPayloadBytes = 4097;

    /// <summary>Number of generated cases per operation that creates real keys and files.</summary>
    private const int SigningCases = 8;

    /// <summary>Verifies that <c>MsiFileSigner</c> embeds <c>\x05MsiDigitalSignatureEx</c> and <c>\x05DigitalSignature</c> and supports re-signing.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task MsiFileSigner_SignsAndReSignsCompoundFileStreams() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            MsiCabCatalogTests.VerifyMsiFileSignerSignsAndReSignsCompoundFileStreamsAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>CabFileSigner</c> adds the 20-byte reserve area, appends the Authenticode PKCS #7 signature, and supports re-signing.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task CabFileSigner_SignsAndReSignsCabinetWithReserveHeader() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            MsiCabCatalogTests.VerifyCabFileSignerSignsAndReSignsCabinetWithReserveHeaderAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>CatalogFileSigner</c> wraps a <c>CertificateTrustList</c> in an Authenticode PKCS #7 <c>SignedData</c> and supports re-signing.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task CatalogFileSigner_WrapsAndReSignsCertificateTrustList() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            MsiCabCatalogTests.VerifyCatalogFileSignerWrapsAndReSignsCertificateTrustListAsync,
            iter: SigningCases,
            threads: 1);
}
