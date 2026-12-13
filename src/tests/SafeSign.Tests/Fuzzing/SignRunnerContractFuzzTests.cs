// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;

namespace SafeSign.Tests.Fuzzing;

/// <summary>Checks sign-command failures across generated paths and accepted digest spellings.</summary>
public sealed class SignRunnerContractFuzzTests
{
    /// <summary>Checks error classification independently of the input path or remote error detail.</summary>
    /// <returns>The diagnostic checks.</returns>
    [Test]
    public Task SignCommandDistinguishesExpectedAndUnexpectedFailures() => Gen.Byte.Array[1, 32].SampleAsync(
        static async bytes =>
        {
            var path = Convert.ToHexString(bytes);
            string[] arguments = ["sign", path, "-p", "file"];
            foreach (var create in SigningDiagnosticTests.ExpectedErrors())
            {
                var (failure, hint) = create();
                await using var errors = new StringWriter();
                var status = await SafeSignCli.RunAsync(arguments, TextWriter.Null, errors, new(), _ => throw failure, CancellationToken.None);
                await Assert.That(status).IsEqualTo(SignRunner.ExitFailure);
                await Assert.That(errors.ToString()).Contains(hint);
            }

            var unexpected = new NotImplementedException(path);
            var actual = await Assert.ThrowsAsync<NotImplementedException>(() =>
                SafeSignCli.RunAsync(arguments, TextWriter.Null, TextWriter.Null, new(), _ => throw unexpected, CancellationToken.None));
            await Assert.That(actual).IsSameReferenceAs(unexpected);
        },
        iter: 8);

    /// <summary>Checks validation order, diagnostics and cleanup independently of the selected file.</summary>
    /// <param name="scenario">The operation to run.</param>
    /// <returns>The command checks.</returns>
    [Test]
    [Arguments("no-inputs")]
    [Arguments("multiple-outputs")]
    [Arguments("planned")]
    [Arguments("no-factory")]
    [Arguments("canceled")]
    [Arguments("unavailable")]
    public Task ErrorsAndCleanupAreConsistent(string scenario) =>
        Gen.Select(Gen.Byte.Array[1, 32], Gen.OneOf("sHa256", "sHa-256", "sha384", "SHA-384", "SHA512", "sha-512"))
            .SampleAsync((path, digest) => SignRunnerContractTests.VerifyAsync(scenario, Convert.ToHexString(path), digest), iter: 32);
}
