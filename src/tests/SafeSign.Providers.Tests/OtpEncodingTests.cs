// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using SafeSign.Providers.Certum;
using SafeSign.Providers.SslCom;

namespace SafeSign.Providers.Tests;

/// <summary>Checks TOTP URI decoding, parameter validation and the resulting decimal code.</summary>
public sealed class OtpEncodingTests
{
    /// <summary>The RFC 4648 Base32 alphabet.</summary>
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /// <summary>The default TOTP step.</summary>
    private const int PeriodSeconds = 30;

    /// <summary>The last second of the second time step.</summary>
    private const int SampleTime = 59;

    /// <summary>Checks the code for all supported hash and digit sizes.</summary>
    /// <param name="hash">The HMAC algorithm name.</param>
    /// <param name="digits">The number of requested digits.</param>
    /// <returns>The TOTP checks.</returns>
    [Test]
    [Arguments("SHA1", 6)]
    [Arguments("SHA256", 7)]
    [Arguments("SHA512", 8)]
    public Task UriCodesMatchIndependentHmac(string hash, int digits) => VerifyCodeAsync([byte.MaxValue, 0, 1], hash, digits, PeriodSeconds, SampleTime);

    /// <summary>Checks the Base32 character boundaries, missing keys and invalid URI parameters.</summary>
    [Test]
    public void InvalidFieldsAreNotAccepted()
    {
        foreach (var character in new[] { '/', '1', '8', ':', '@', '[', '`', '{' })
        {
            VerifyInvalid(character.ToString());
        }
    }

    /// <summary>Checks invalid key material and rejects ambiguous or incomplete configuration.</summary>
    /// <param name="invalid">A character sequence outside the Base32 alphabet.</param>
    internal static void VerifyInvalid(string invalid)
    {
        var key = TestOtp.CreateKey();
        var uri = $"otpauth://totp/test?secret={key}";
        _ = Assert.Throws<ProviderConfigurationException>(static () => CertumTotp.Parse(" "));
        _ = Assert.Throws<ProviderConfigurationException>(static () => CertumTotp.Parse("otpauth://totp/test"));
        _ = Assert.Throws<ProviderConfigurationException>(static () => CertumTotp.Parse("A"));
        _ = Assert.Throws<ProviderConfigurationException>(() => CertumTotp.Parse(key + invalid));
        _ = Assert.Throws<ProviderConfigurationException>(() => CertumTotp.Parse($"{uri}&algorithm=unknown"));
        _ = Assert.Throws<ProviderConfigurationException>(() => CertumTotp.Parse($"{uri}&period=0"));
        _ = Assert.Throws<ProviderConfigurationException>(() => CertumTotp.Parse($"{uri}&digits=invalid"));
        _ = Assert.Throws<ProviderConfigurationException>(() => CertumTotp.Parse($"{uri}&digits=5"));
        _ = Assert.Throws<ProviderConfigurationException>(() => CertumTotp.Parse($"{uri}&digits=9"));
        _ = Assert.Throws<ProviderConfigurationException>(static () => _ = new CertumTotp([]));
        const int defaultDigits = 6;
        var unknown = new CertumTotp([1], (CertumTotpAlgorithm)int.MaxValue, defaultDigits, 1);
        _ = Assert.Throws<InvalidOperationException>(() => unknown.GenerateCode(DateTimeOffset.UnixEpoch));
    }

    /// <summary>Compares parsed settings and code with an independently encoded Base32 key and HMAC counter.</summary>
    /// <param name="key">The raw key bytes.</param>
    /// <param name="hash">The requested hash name.</param>
    /// <param name="digits">The requested code length.</param>
    /// <param name="period">The time step in seconds.</param>
    /// <param name="seconds">The Unix timestamp.</param>
    /// <returns>The code checks.</returns>
    internal static async Task VerifyCodeAsync(byte[] key, string hash, int digits, int period, int seconds)
    {
        const int bitsPerSymbol = 5;
        const int bitsPerByte = 8;
        const byte offsetMask = 0x0f;
        const int binaryRadix = 2;
        var binary = string.Concat(key.Select(static b => Convert.ToString(b, binaryRadix).PadLeft(bitsPerByte, '0')));
        var encoded = string.Concat(binary.Chunk(bitsPerSymbol).Select(static chars => Alphabet[Convert.ToInt32(new string(chars).PadRight(bitsPerSymbol, '0'), binaryRadix)]));
        var formatted = $"{encoded.ToLowerInvariant()} = ";
        await Assert.That(CertumTotp.DecodeBase32(formatted).AsSpan().SequenceEqual(key)).IsTrue();
        var code = CertumTotp.Parse($"otpauth://totp/test?unused&label=test&secret={Uri.EscapeDataString(formatted)}&algorithm={hash}&digits={digits}&period={period}");
        var counter = new byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(counter, seconds / period);
        using var hmac = IncrementalHash.CreateHMAC(new(hash), key);
        hmac.AppendData(counter);
        var mac = hmac.GetHashAndReset();
        var number = BinaryPrimitives.ReadUInt32BigEndian(mac.AsSpan(mac[^1] & offsetMask)) & int.MaxValue;
        var expected = number.ToString("D10", CultureInfo.InvariantCulture)[^digits..];
        await Assert.That(code.Digits).IsEqualTo(digits);
        await Assert.That(code.PeriodSeconds).IsEqualTo(period);
        await Assert.That(code.GenerateCode(DateTimeOffset.FromUnixTimeSeconds(seconds))).IsEqualTo(expected);
        var defaults = new CertumTotp(key);
        await Assert.That(CertumTotp.Parse(encoded).GenerateCode(seconds)).IsEqualTo(defaults.GenerateCode(seconds));
        await VerifySslComKeysAsync(key, encoded, seconds);
    }

    /// <summary>Checks SSL.com Base32 and Base64 detection and its distinct SHA-1 default.</summary>
    /// <param name="key">The decoded bytes.</param>
    /// <param name="encoded">The corresponding Base32 encoding.</param>
    /// <param name="seconds">The Unix time.</param>
    /// <returns>The eSigner code checks.</returns>
    private static async Task VerifySslComKeysAsync(byte[] key, string encoded, int seconds)
    {
        const int defaultDigits = 6;
        var expected = new CertumTotp(key, CertumTotpAlgorithm.Sha1, defaultDigits, PeriodSeconds).GenerateCode(seconds);
        foreach (var text in new[] { encoded, encoded.ToLowerInvariant(), encoded.Insert(1, "= \t\r\n"), $"otpauth://totp/ssl?secret={encoded}" })
        {
            await Assert.That(SslComRequests.ParseTotp(text).GenerateCode(seconds)).IsEqualTo(expected);
        }

        // Base64 with an unmistakable non-Base32 prefix, and a valid Base64 text containing mixed case.
        byte[] binary = [byte.MaxValue, .. key];
        var base64 = Convert.ToBase64String(binary);
        foreach (var text in new[] { base64, "aAbB" })
        {
            var reference = new CertumTotp(Convert.FromBase64String(text), CertumTotpAlgorithm.Sha1, defaultDigits, PeriodSeconds);
            await Assert.That(SslComRequests.ParseTotp(text).GenerateCode(seconds)).IsEqualTo(reference.GenerateCode(seconds));
        }

        _ = Assert.Throws<ProviderConfigurationException>(() => SslComRequests.ParseTotp($"!{encoded}"));
        foreach (var character in "\0\b\v\f\u000e!@[:`{\uffff")
        {
            _ = Assert.Throws<ProviderConfigurationException>(() => SslComRequests.ParseTotp($"{encoded}{character}!"));
        }
    }
}
