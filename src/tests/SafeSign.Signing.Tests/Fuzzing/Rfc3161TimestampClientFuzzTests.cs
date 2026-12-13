// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;
using SafeSign.Signing.Cms;

namespace SafeSign.Signing.Tests.Fuzzing;

/// <summary>Checks Rfc3161TimestampClient behavior with generated signing inputs.</summary>
public sealed class Rfc3161TimestampClientFuzzTests
{
    /// <summary>Maximum payload length for generated signing cases.</summary>
    private const int MaxPayloadBytes = 4097;

    /// <summary>Number of generated cases per operation that creates real keys and files.</summary>
    private const int SigningCases = 8;

    /// <summary>Checks that an arbitrary non-timestamp media type is rejected before decoding the response.</summary>
    /// <returns>The timestamp checks.</returns>
    [Test]
    public Task WrongMediaTypeIsRejected() =>
        Gen.Byte.Array[1, 32].SampleAsync(static bytes => Rfc3161TimestampClientTests.VerifyIncorrectMediaTypeAsync($"text/x-{Convert.ToHexString(bytes)}", bytes), iter: SigningCases);

    /// <summary>Checks that an embedded timestamp signs the actual signature on the generated data.</summary>
    /// <param name="placement">The signature format that determines the timestamp attribute identifier.</param>
    /// <returns>The independent signature checks.</returns>
    [Test]
    [Arguments(CmsTimestampPlacement.Cms)]
    [Arguments(CmsTimestampPlacement.Authenticode)]
    [Arguments(CmsTimestampPlacement.None)]
    public Task EmbeddedTimestampMatchesSignedPayload(CmsTimestampPlacement placement) =>
        Gen.Select(Gen.Byte.Array[1, MaxPayloadBytes], Gen.Bool)
            .SampleAsync((bytes, detached) => Rfc3161TimestampClientTests.VerifyEmbeddedTimestampAsync(bytes, placement, detached), iter: SigningCases);

    /// <summary>Sends an RFC 3161 timestamp request to a <c>StubHttp</c> TSA responder and verifies the returned signed token.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task RequestAsync_ValidatesAndExtractsSignedTimestampToken() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            Rfc3161TimestampClientTests.VerifyRequestAsyncValidatesAndExtractsSignedTimestampTokenAsync,
            iter: SigningCases,
            threads: 1);
}
