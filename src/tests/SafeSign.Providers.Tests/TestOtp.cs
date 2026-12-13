// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;

namespace SafeSign.Providers.Tests;

/// <summary>Creates independent Base32 inputs for mock OTP accounts.</summary>
internal static class TestOtp
{
    /// <summary>The number of Base32 characters in a 160-bit key.</summary>
    private const int EncodedLength = 32;

    /// <summary>Creates a random unpadded Base32 key.</summary>
    /// <returns>The encoded key.</returns>
    internal static string CreateKey() => RandomNumberGenerator.GetString("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", EncodedLength);
}
