// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;

namespace SafeSign.Providers.Tests.Fuzzing;

/// <summary>Checks independently calculated TOTP codes over generated keys, time steps and times.</summary>
public sealed class OtpEncodingFuzzTests
{
    /// <summary>Checks URI parsing and generated codes against a separate HMAC implementation.</summary>
    /// <returns>The generated code checks.</returns>
    [Test]
    public Task GeneratedCodesMatchIndependentHmac() =>
        Gen.Select(Gen.Byte.Array[1, 64], Gen.OneOf("SHA1", "SHA256", "SHA512"), Gen.Int[6, 8], Gen.Int[1, 90], Gen.Int[0, int.MaxValue])
            .SampleAsync(OtpEncodingTests.VerifyCodeAsync, iter: 128);

    /// <summary>Checks invalid characters below, between and beyond the accepted ranges.</summary>
    [Test]
    public void InvalidCharactersCannotProduceCodes() =>
        Gen.OneOf('/', '1', '8', ':', '@', '[', '`', '{').Sample(static ch => OtpEncodingTests.VerifyInvalid(ch.ToString()), iter: 64);
}
