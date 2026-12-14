<div align="center">

<a href="https://github.com/glennawatson/SafeSign"><img src="https://raw.githubusercontent.com/glennawatson/SafeSign/main/icons/icon.png" alt="SafeSign" width="128"></a>

# SafeSign

[![Build](https://img.shields.io/github/actions/workflow/status/glennawatson/SafeSign/ci.yml?branch=main&label=build&logo=githubactions&logoColor=white)](https://github.com/glennawatson/SafeSign/actions/workflows/ci.yml)
[![NuGet](https://img.shields.io/nuget/v/SafeSign?label=nuget&logo=nuget&logoColor=white&color=004880)](https://www.nuget.org/packages/SafeSign)
[![Downloads](https://img.shields.io/nuget/dt/SafeSign?label=downloads&logo=nuget&logoColor=white&color=004880)](https://www.nuget.org/packages/SafeSign)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=glennawatson_SafeSign&metric=coverage)](https://sonarcloud.io/summary/new_code?id=glennawatson_SafeSign)
[![License](https://img.shields.io/github/license/glennawatson/SafeSign?color=blue)](https://github.com/glennawatson/SafeSign/blob/main/LICENSE)
[![Issues](https://img.shields.io/badge/issues-report%20a%20bug-8A2BE2?logo=github&logoColor=white)](https://github.com/glennawatson/SafeSign/issues/new/choose)

</div>

## What is SafeSign?

Sign executables, installers, NuGet packages and scripts on Windows, Linux or macOS. Use the `safesign` command or embed the signing libraries in a .NET 10 or .NET 11 application. Neither requires Windows SignTool.

With a cloud signing provider, SafeSign sends a digest to the provider, not the file. It replaces the output file only after the signature has been verified and any requested timestamp has succeeded.

## Install

Install the [SafeSign .NET tool](https://www.nuget.org/packages/SafeSign/):

```bash
dotnet tool install --global SafeSign
```

### Standalone Native AOT Binaries

If you do not have .NET installed, download the executable for your platform from [GitHub Releases](https://github.com/glennawatson/SafeSign/releases):

- Linux: x64 and Arm64
- macOS: x64 and Arm64
- Windows: x64 and Arm64

## Quick Start

To sign a Windows executable with a local certificate, set `SAFESIGN_CERT_PASSWORD` to the password for your PFX file. Use `--output` to keep the original executable:

```sh
safesign sign MyApp.exe --provider file -o cert-file=signing.pfx --output MyApp.signed.exe
```

Run `safesign providers` to list signing services or `safesign formats` to list file types. For cloud signing, see the [Certum, Azure and AWS examples](#usage-examples).

## NuGet Packages

You can also embed SafeSign's signing engine directly in your own .NET applications:

| Package | Purpose |
| --- | --- |
| `SafeSign.Signing` | Core abstractions (`ISigningProvider`, `IFileFormatSigner`, `SigningSession`), ASN.1 DER CMS / Authenticode builder, RFC 3161 timestamp client, and PE32/PE32+/EFI signer |
| `SafeSign.Formats` | Native format signers for `.msi`/`.msp`/`.mst`, `.cab`, `.cat`, `.appx`/`.msix`, `.navx`, `.nupkg`/`.snupkg`, `.vsix`, PowerShell/WSH scripts, and `.rpm` v4 |
| `SafeSign.Providers` | Local (`file`, `store`), Certum SimplySign Cloud (`certum`), and 15 cloud KMS / enterprise signing providers |

---

## Command-Line Interface

### Commands

```text
safesign sign <files>... [options]   Sign one or more files in place (or to --output)
safesign providers                   List all supported signing providers and their status
safesign formats                     List all supported file formats and their status
```

### `safesign sign` Options

| Option | Alias | Description |
| --- | --- | --- |
| `<files>...` | — | One or more files to sign. Format is auto-detected from file extension and magic bytes. |
| `--provider <name>` | `-p` | **Required.** Signing provider name (see [Supported Signing Providers](#supported-signing-providers)). |
| `--provider-option <name=value>` | `-o` | Repeatable provider-specific key/value option (e.g. `-o email=dev@example.com -o totp-secret=JBSWY3DPEHPK3PXP`). All provider options also fall back to provider environment variables. |
| `--output <path>` | — | Output file path. Only valid when signing a single input file; defaults to signing in place. |
| `--hash <alg>` | `-f` | File and CMS digest algorithm: `SHA256` (default), `SHA384`, or `SHA512`. |
| `--timestamp-url <uri>` | `-t` | RFC 3161 timestamp authority URL (e.g. `http://time.certum.pl` or `http://timestamp.digicert.com`). |
| `--timestamp-hash <alg>` | — | Digest algorithm for the RFC 3161 timestamp request: `SHA256` (default), `SHA384`, or `SHA512`. |
| `--description <text>` | `-d` | Program description embedded in Authenticode `SpcSpOpusInfo`. |
| `--description-url <uri>` | `-u` | Program URL embedded in Authenticode `SpcSpOpusInfo`. |
| `--skip-package-contents` | — | Sign only the `.nupkg` itself. By default, unsigned `.dll` and `.exe` files inside it are Authenticode signed first, so Windows (Smart App Control, Visual Studio) sees signed DLLs. Files that already carry a signature are left alone. |

---

## Supported Signing Providers

Run `safesign providers` at any time to inspect the built-in provider catalog. All 18 providers below are fully implemented (`Working`) and configured via `--provider-option` (`-o`) or environment variables:

| Provider ID | Service | Provider options |
| --- | --- | --- |
| `certum` | Certum SimplySign Cloud | `username`, `totp-secret` (or `otp`), `card-serial`, `cert-sha256`, `endpoint` |
| `file` | Local Certificate File (PKCS #12 / PEM) | `cert-file`, `password`, `key-file` |
| `store` | X.509 Certificate Store | `thumbprint`, `subject-name`, `store-name`, `store-location` |
| `aws-kms` | AWS Key Management Service (KMS) | `key-id`, `region`, `cert-file`, `access-key-id`, `secret-access-key`, `session-token`, `endpoint` |
| `azure-key-vault` | Azure Key Vault | `vault-uri`, `cert-name`, `cert-version`, `tenant-id`, `client-id`, `client-secret`, `access-token`, `chain-file` |
| `azure-artifact-signing` | Azure Artifact Signing | `endpoint`, `account-name`, `profile-name`, `tenant-id`, `client-id`, `client-secret`, `access-token` |
| `digicert-keylocker` | DigiCert ONE / KeyLocker | `api-key`, `cert-alias`, `cert-id`, `keypair-id`, `cert-file`, `client-cert-file`, `endpoint` |
| `encryption-consulting` | Encryption Consulting CodeSign Secure | `endpoint`, `cert-name`, `access-token`, `username`, `password` |
| `fortanix-dsm` | Fortanix Data Security Manager (DSM) | `key-id`, `cert-file`, `api-key` (or `access-token`), `endpoint` |
| `garasign` | Garantir GaraSign | `endpoint`, `key-name`, `session-token`, `username`, `password`, `cert-file`, `client-cert-file` |
| `google-cloud-kms` | Google Cloud KMS | `key-version-name`, `cert-file`, `credentials-file` (or `access-token`) |
| `hashicorp-vault` | HashiCorp Vault Transit | `vault-address`, `vault-token`, `key-name`, `cert-file`, `mount-path`, `vault-namespace` |
| `keyfactor-signserver` | Keyfactor SignServer | `endpoint`, `worker`, `cert-file`, `token` |
| `oracle-kms` | Oracle Cloud Infrastructure (OCI) KMS | `crypto-endpoint`, `key-id`, `cert-file`, `tenancy-ocid`, `user-ocid`, `fingerprint`, `api-key-file` |
| `signpath` | SignPath.io | `organization-id`, `project-slug`, `policy-slug`, `api-token`, `cert-file`, `endpoint` |
| `sslcom-esigner` | SSL.com eSigner (CSC v1) | `credential-id`, `cert-file`, `totp-secret` (or `otp`), `access-token` |
| `csc` | Cloud Signature Consortium | `endpoint`, `credential-id`, `access-token`, `cert-file`, `sad`, `pin`, `otp` |
| `venafi-codesign` | Venafi CodeSign Protect | `endpoint`, `key-label`, `key-id`, `access-token`, `username`, `password` |

### Usage Examples

#### 1. Sign a Windows PE executable, MSI installer, and NuGet package with Certum SimplySign Cloud

```bash
export CERTUM_USER_ID="developer@example.com"
export CERTUM_OTP_URI="otpauth://totp/Certum:developer@example.com?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=6&period=30"

safesign sign artifacts/MyApp.exe artifacts/MyAppSetup.msi artifacts/MyPackage.1.0.0.nupkg \
  --provider certum \
  --hash SHA256 \
  --timestamp-url http://time.certum.pl \
  --description "MyApp" \
  --description-url https://example.com
```

**If Certum rejects the login (HTTP 401):** Check that `CERTUM_USER_ID` is the email registered with SimplySign. If you use `CERTUM_OTP_URI`, check that it belongs to that account and that the runner's clock is in sync. If you supply a one-time code instead, use a fresh code from SimplySign. SafeSign has not reached certificate selection yet, so changing `CERTUM_CERT_FINGERPRINT` will not fix this error.

#### 2. Sign with Azure Artifact Signing (formerly Azure Trusted Signing)

```bash
safesign sign bin/Release/net11.0/win-x64/publish/MyApp.exe \
  --provider azure-artifact-signing \
  -o endpoint=https://eus.codesigning.azure.net \
  -o account-name=my-signing-account \
  -o profile-name=my-public-trust-profile \
  -o access-token="$AZURE_ARTIFACT_SIGNING_ACCESS_TOKEN" \
  --timestamp-url http://timestamp.acs.microsoft.com
```

#### 3. Sign a NuGet package, MSIX bundle, and PowerShell script with a local PFX certificate

```bash
safesign sign MyLibrary.1.0.0.nupkg MyApp.msix Deploy.ps1 \
  --provider file \
  -o cert-file=certs/codesign.pfx \
  -o password="$PFX_PASSWORD" \
  --timestamp-url http://timestamp.digicert.com
```

#### 4. Sign an RPM package with AWS KMS

```bash
safesign sign dist/myapp-1.0.0-1.x86_64.rpm \
  --provider aws-kms \
  -o region=us-east-1 \
  -o key-id=arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012 \
  -o cert-file=certs/aws-codesign.cer
```

---

#### 5. Sign a Visual Studio extension package

```bash
safesign sign MyExtension.vsix --provider file -o cert-file=certs/codesign.pfx --output MyExtension.signed.vsix
```

VSIX signing embeds an OPC XML digital signature covering the package parts and relationships. Use an RSA certificate and SHA256, SHA384 or SHA512. RFC 3161 timestamps can be embedded with `--timestamp-url`. Re-signing an already signed VSIX is not supported; supply the original unsigned package. Embedded DLL and EXE bytes are preserved. A VSIX package signature does not provide the detached `.signature.manifest` / `.signature.p7s` files required by the Visual Studio Code Marketplace.

## Supported File Formats

Run `safesign formats` to view all registered format handlers. SafeSign implements native format signing for each format below (never substituting detached signatures for embedded format signatures):

| Format | Extensions | Implementation Details | Status |
| --- | --- | --- | --- |
| **PE / UEFI** | `.exe`, `.dll`, `.efi` | Authenticode `SPC_PE_IMAGE_DATA` PKCS #7 signature in the PE Certificate Table (`IMAGE_DIRECTORY_ENTRY_SECURITY`) with 8-byte alignment and SIMD PE header checksum update | `Working` |
| **Windows Installer** | `.msi`, `.msp`, `.mst` | OLE Compound File Binary (CFB v3/v4) parser/writer embedding `\x05DigitalSignature` (`SPC_SIPINFO` GUID `000C10F1-0000-0000-C000-000000000046`) and `\x05MsiDigitalSignatureEx` | `Working` |
| **Cabinet** | `.cab` | Microsoft Cabinet (`MSCF`) header `CFHEADER_RESERVE_PRESENT` (20-byte reserve) and `WIN_CERTIFICATE` Authenticode `SPC_CAB_DATA` structure | `Working` |
| **Security Catalog** | `.cat` | ASN.1 DER `CertTrustList` (`1.3.6.1.4.1.311.10.1`) re-signing inside outer CMS `SignedData` while preserving catalog member hashes and attributes | `Working` |
| **AppX / MSIX** | `.appx`, `.msix`, `.appxbundle`, `.msixbundle` | `AppxBlockMap.xml`, `AppxMetadata/CodeIntegrity.cat`, and `[Content_Types].xml` `APPX_AXPC`/`APPX_AXCD`/`APPX_AXCI`/`APPX_AXCT` digest calculation and `AppxSignature.p7x` (`PKCX` prefix + Authenticode `SPC_SIPINFO`) | `Working` |
| **Dynamics 365 NAVX** | `.navx` | `NAVX` 40-byte package header + OPC ZIP payload digest and `NVSG` signature trailer (`SPC_SIPINFO` GUID `F5256E31-BA25-4468-ABA9-AB9B38F6F138`) | `Working` |
| **NuGet Package** | `.nupkg`, `.snupkg` | NuGet v1 `.signature.p7s` Primary Author Signature with RFC 5035 `SigningCertificateV2` (`1.2.840.113549.1.9.16.2.47`), `commitment-type-indication` (`1.2.840.113549.1.9.16.6.1`), and Central Directory hash. Unsigned `.dll`/`.exe` files inside the package get an Authenticode signature first (opt out with `--skip-package-contents`) | `Working` |
| **Scripts** | `.ps1`, `.psm1`, `.psd1`, `.ps1xml`, `.cdxml`, `.psc1`, `.vbs`, `.vbe`, `.js`, `.wsf` | UTF-16LE Authenticode `SPC_SIPINFO` digest and native `# SIG #` / `<!-- SIG # -->` / `'' SIG ''` / `// SIG //` base64 signature blocks preserving BOM and encoding | `Working` |
| **Visual Studio Extension** | `.vsix` | OPC XML digital signature with RSA SHA256/SHA384/SHA512 and optional RFC 3161 timestamp; existing signatures are rejected | `Working` |
| **RPM v4** | `.rpm` | RPM v4 Lead + Signature Header reconstruction embedding CMS/PKCS #7 DER signatures in tags `268` (`RPMSIGTAG_RSA` / header-only) and `269` (`RPMSIGTAG_PGP` / header+payload) | `Working` |
| **Debian Package** | `.deb`, `.udeb` | Uses `ar` archives (`debsigs` / `dpkg-sig`) with OpenPGP (RFC 4880) signatures rather than X.509/CMS. OpenPGP is out of scope for SafeSign. | `OutOfScope` |

---

## Programmatic Usage

```csharp
using System.Security.Cryptography;
using Refit;
using SafeSign.Formats;
using SafeSign.Providers.Certum;
using SafeSign.Signing;
using SafeSign.Signing.Cms;

var provider = new CertumSimplySignProvider(
    new RefitSettings(),
    new CertumOptions
    {
        Email = "developer@example.com",
        TotpSecret = "JBSWY3DPEHPK3PXP",
    },
    TimeProvider.System);

var certificate = await provider.GetCertificateAsync(CancellationToken.None);
var timestampApi = RestService.ForGenerated<IRfc3161TimestampApi>("http://time.certum.pl");
var session = new SigningSession(
    provider,
    certificate,
    HashAlgorithmName.SHA256,
    new TimestampSettings(new Uri("http://time.certum.pl"), HashAlgorithmName.SHA256, timestampApi),
    Description: "My Application",
    DescriptionUrl: new Uri("https://example.com"),
    TimeProvider.System);

var signer = await FormatCatalog.ResolveSignerAsync("MyApp.exe", CancellationToken.None);
await signer.SignAsync(new FileSignRequest("MyApp.exe", "MyApp.exe", session), CancellationToken.None);
```

---

## Repository Layout

| Project | Purpose |
| --- | --- |
| `src/SafeSign.Signing` | Core signing abstractions, CMS / Authenticode DER encoder, RFC 3161 client, and PE/EFI signer |
| `src/SafeSign.Formats` | Native format signers for MSI, CAB, CAT, AppX/MSIX, NAVX, NuGet, Scripts, and RPM |
| `src/SafeSign.Providers` | Local (`file`, `store`), Certum SimplySign Cloud, and 15 cloud KMS / enterprise signing providers |
| `src/SafeSign` | `safesign` CLI global tool and standalone Native AOT entry point |
| `src/tests/*` | TUnit test suites across `net10.0` and `net11.0` |
| `src/benchmarks/SafeSign.Benchmarks` | BenchmarkDotNet speed benchmarks and thread/heap allocation justification audit (`--alloc`) |

---

## Contribute

- **Bugs and feature requests:** open a [GitHub issue](https://github.com/glennawatson/SafeSign/issues/new/choose). Include the provider, file type and SafeSign version.
- **Contributor guide:** see [Contributing to SafeSign](https://github.com/glennawatson/SafeSign/blob/main/CONTRIBUTING.md) for build and test commands and how to submit a pull request.
- **Security reports:** follow the [security policy](https://github.com/glennawatson/SafeSign/blob/main/SECURITY.md) to report a vulnerability privately.

### Coding standards

Follow the repository's [.editorconfig](https://github.com/glennawatson/SafeSign/blob/main/.editorconfig). The build runs StyleSharp, PerformanceSharp and SecuritySharp. Fix findings in the code rather than suppressing them. Cover bug fixes with regression tests and document public APIs with XML comments.

### Support the project

Help by testing a signing provider, improving its usage examples or [sponsoring the maintainer](https://github.com/sponsors/glennawatson).

## License

See the [MIT license](LICENSE).

## Acknowledgements

SafeSign was implemented independently from Microsoft Authenticode, PKCS #7 / CMS (RFC 5652), RFC 3161, OPC, OLE CFB, RPM v4, and vendor REST API specifications. The following projects provided inspiration:

- [jsign](https://github.com/ebourg/jsign) (Apache-2.0) by Emmanuel Bourg
- [dotnet/sign](https://github.com/dotnet/sign) (MIT) by the .NET Foundation
- [ssign](https://github.com/Le-Syl21/ssign) (MIT) by Le-Syl21
