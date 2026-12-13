# Contributing to SafeSign

## Report a bug or request a feature

[Open an issue](https://github.com/glennawatson/SafeSign/issues/new) for a bug or feature request. For a bug, include the SafeSign version, operating system, signing provider and file format. Show the smallest command or code sample that reproduces it, the error text and what you expected. Replace account details, passwords, tokens and OTP secrets with placeholders. For a feature request, describe the file or workflow you need to sign.

For a suspected vulnerability, follow the [security policy](SECURITY.md) instead of opening a public issue.

## Build and test

Install the .NET 11 SDK and the .NET 10 runtime to run tests for both frameworks. From the repository root:

```sh
cd src
dotnet build SafeSign.slnx -c Release
dotnet test --project tests/SafeSign.Tests/SafeSign.Tests.csproj -c Release
dotnet test --project tests/SafeSign.Providers.Tests/SafeSign.Providers.Tests.csproj -c Release
dotnet test --project tests/SafeSign.Formats.Tests/SafeSign.Formats.Tests.csproj -c Release
dotnet test --project tests/SafeSign.Signing.Tests/SafeSign.Signing.Tests.csproj -c Release
```

The [repository layout](README.md#repository-layout) maps each project to its role. For a provider change, use a stub HTTP response to exercise the signing flow without a live account. For a file format change, use a small sample that you can share publicly.

Each test project has a `Fuzzing/` directory. Its CsCheck properties run with the normal test suite. Keep traditional tests and CsCheck tests independently at 100% of measurable production lines and branches on both frameworks. A combined report can hide a missing test in either suite.

To measure the provider suites separately from `src/`:

```sh
dotnet test --project tests/SafeSign.Providers.Tests -c Release -f net11.0 -- --treenode-filter '/*/SafeSign.Providers.Tests/*/*' --coverage --coverage-output-format cobertura
dotnet test --project tests/SafeSign.Providers.Tests -c Release -f net11.0 -- --treenode-filter '/*/SafeSign.Providers.Tests.Fuzzing/*/*' --coverage --coverage-output-format cobertura
```

Repeat for `net10.0` and for the other projects, changing both the project and its namespace in the filter. When a property fails, keep the CsCheck seed and the smallest failing input from the test output so another contributor can reproduce it.

For performance changes, run the allocation audit or a benchmark from `src/`:

```sh
dotnet run --project benchmarks/SafeSign.Benchmarks -c Release -f net11.0 -- --alloc
dotnet run --project benchmarks/SafeSign.Benchmarks -c Release -f net11.0 -- --filter 'SafeSign.Benchmarks.SafeSignBenchmarks.*' --job short
```

To check a standalone Linux x64 build, run `dotnet publish SafeSign/SafeSign.csproj -c Release -f net11.0 -r linux-x64 -p:PublishAot=true` from `src/`. Use `osx-arm64` or `win-x64` on the corresponding platforms.

## Submit a pull request

Branch from `main` and follow the repository's [editor settings](.editorconfig). Include a regression test for a bug fix and update the [usage examples](README.md#usage-examples) when the CLI changes. In the pull request, describe what changes for users, link the relevant issue and list the checks you ran.
