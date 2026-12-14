// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Diagnostics;

namespace SafeSign.Formats.Tests;

/// <summary>Runs the independent WindowsBase OPC implementation.</summary>
public sealed partial class VsixFileSignerTests
{
    /// <summary>Verifies package signatures in an isolated .NET Framework process.</summary>
    /// <param name="packagePath">The package to verify.</param>
    /// <param name="directory">The temporary script directory.</param>
    /// <returns>The WindowsBase verification result.</returns>
    private static async Task<string> VerifyWithWindowsAsync(string packagePath, string directory)
    {
        var script = Path.Combine(directory, "verify.ps1");
        await File.WriteAllTextAsync(script, """
            param([string]$PackagePath)
            $ErrorActionPreference = 'Stop'
            Add-Type -AssemblyName WindowsBase
            $p = [System.IO.Packaging.Package]::Open($PackagePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read)
            try {
                $m = New-Object System.IO.Packaging.PackageDigitalSignatureManager -ArgumentList $p
                if ($m.Signatures.Count -ne 1) { throw 'Expected exactly one OPC signature' }
                $m.VerifySignatures($false).ToString()
            } finally { $p.Close() }
            """);
        var executable = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe");
        var start = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add("-NoProfile");
        start.ArgumentList.Add("-NonInteractive");
        start.ArgumentList.Add("-File");
        start.ArgumentList.Add(script);
        start.ArgumentList.Add(packagePath);
        using var process = Process.Start(start)!;
        var result = await process.StandardOutput.ReadToEndAsync();
        var error = await process.StandardError.ReadToEndAsync();
#if NET11_0_OR_GREATER
        var status = await process.WaitForExitStatusAsync();
        await Assert.That(status.ExitCode).IsEqualTo(0).Because(error);
#else
        await process.WaitForExitAsync();
        await Assert.That(process.ExitCode).IsEqualTo(0).Because(error);
#endif
        return result.Trim();
    }
}
