# SafeVault

Local security and authentication capstone for review. The application supports registration, sign-in, a private profile, a restricted list of account roles and sign-out. Use fictional records only.

## Run locally

Install Node.js 24. Open a terminal in the extracted SafeVault folder. No package installation, API keys or external database are required.

```sh
node --test
node server.js
```

Open **http://127.0.0.1:8080**. Use the numeric address because the app checks the Host and Origin headers. Keep the terminal running.

1. Choose **Create account**. Try a sample username such as demo_user and a fictional address such as demo@example.test. Use a unique test passphrase of 12–128 characters.
2. Sign in. The default User role can see its own profile. The server independently denies access to the administrator endpoint.
3. From a second terminal in this folder, run `node admin.js demo_user` to promote that specific registered user. Only someone with local database access should run this command.
4. Sign in again. Promotion revokes existing sessions. Choose **Show account roles** to see usernames and roles. Email addresses and credential data are excluded.
5. Sign out. Stop the server with Ctrl+C. Account data stays in safevault.db in the working directory. Keep it private.

## Review guide

| File | What to review |
| --- | --- |
| vault.js | SQLite schema, prepared statements, account validation, scrypt credentials, role assignment and session lifetime |
| server.js | Loopback-only HTTP service, request limits, origin checks, cookies and endpoint permissions |
| index.html, ui.js, style.css | Registration and sign-in forms, profile and administrator views, text rendering |
| admin.js | Local role management with session revocation |
| test/security.test.js | Automated tests using isolated databases and ephemeral local HTTP ports |
| TEST-RESULTS.txt | Captured test output |
| SECURITY-REVIEW.md | Risk analysis, design choices and remaining limitations |

The Node.js and SQLite implementation was tested locally. The ASP.NET Core implementation and NUnit tests are included below for review. ChatGPT/Codex assisted with implementation and testing. Microsoft Copilot was not used.

## C# course version

The dotnet folder contains a separate ASP.NET Core implementation that shares the web form and interface. It uses Microsoft.Data.Sqlite, ASP.NET Core Identity's PasswordHasher and NUnit. Run these commands from the extracted project root with the .NET 10 SDK and NuGet access.

```sh
dotnet test dotnet/Tests/Tests.csproj
dotnet run --project dotnet/SafeVault/SafeVault.csproj
```

Open **http://127.0.0.1:5080**. For local promotion, stop the server, run the following, then restart it using the same build configuration.

```sh
dotnet run --project dotnet/SafeVault/SafeVault.csproj -- promote demo_user
```

The C# version stores accounts.db in its build output directory. It supports one session per user. Its database and credentials are independent of the Node.js version. The .NET SDK was unavailable during preparation, so the C# build and NUnit suite are unverified. TEST-RESULTS.txt covers the Node.js implementation only.
