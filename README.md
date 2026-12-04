# Privacy Scanner

Scans files and directories for secrets and personal data that shouldn't be in your codebase — API keys, passwords, private keys, committed `.env` files, CPFs, emails, and more.

## Install

As a project dependency:

```bash
composer require --dev lvmorales1/privacy-scanner
```

For standalone development:

```bash
composer install
```

## Usage

When installed as a dependency:

```bash
./vendor/bin/privacy-scan .
./vendor/bin/privacy-scan config/services.php
./vendor/bin/privacy-scan . --format=json
```

When running standalone:

```bash
php bin/privacy-scan .
php bin/privacy-scan config/services.php
php bin/privacy-scan . --format=json
```

| Option | Description |
|---|---|
| `--format=json` | JSON output instead of console |
| `--staged` | Scan only the staged changes (for pre-commit hooks) |
| `--baseline=FILE` | Ignore findings listed in a baseline file |
| `--generate-baseline=FILE` | Write all current findings to a baseline file and exit `0` |

Inside a git repository the scanner checks every tracked file (even ones matching `.gitignore`) plus untracked files that aren't ignored, i.e. everything that could end up in a commit. Outside git it walks the directory and respects `.gitignore`. Binary files are only checked by name.

## Example output

```
[CRITICAL] AWS Access Key
File:  config/services.php
Line:  12
Value: AKIA************MPLE

[HIGH] Environment File
File:  .env
Line:  (whole file)
Value: .env

[CRITICAL] Bulk Personal Data
File:  database/seed.json
Line:  1
Value: 2852 × Email Address, e.g. ma***********om

Summary:
  CRITICAL      1  AWS Access Key (aws_key)
  CRITICAL      1  Bulk Personal Data (bulk_personal_data)
  HIGH          1  Environment File (env_file)

Scanned 42 file(s) — 3 finding(s) — Risk Score: 24/100
```

Exit code is `0` when clean, `1` when findings are found (or on errors such as a missing baseline file).

## Configuration

Create a `privacy-scan.json` file in the scanned directory or any parent directory up to the git repository root (the current directory is the last fallback):

```json
{
    "fail_on_score": 1,
    "fail_on_severity": "LOW",
    "exclude_paths": ["tests", "lib/MPDF*", "*.min.js"],
    "ignore_rules": ["phone_br"],
    "ignore_email_domains": ["mycompany.com"],
    "baseline": "privacy-scan.baseline.json"
}
```

| Option | Default | Description |
|---|---|---|
| `fail_on_score` | `1` | Minimum per-finding risk score to trigger exit `1` |
| `fail_on_severity` | `"LOW"` | Minimum severity to trigger exit `1`. Accepted values: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `exclude_paths` | `[]` | Paths to skip. A pattern without `/` matches a file or directory name at any depth (`tests`, `*.min.js`); with `/` it is anchored at the scanned directory (`lib/MPDF*`). `*` stays inside one directory, `**` crosses directories |
| `ignore_rules` | `[]` | Rule categories to turn off (see the tables below) |
| `ignore_email_domains` | `[]` | Email domains (and their subdomains) that are never reported, e.g. your company's |
| `baseline` | none | Baseline file, relative to the config file |

Both `fail_on_*` thresholds must be met for a finding to trigger exit `1`. For example, to only fail on `HIGH` or `CRITICAL` findings:

```json
{
    "fail_on_severity": "HIGH"
}
```

`vendor`, `node_modules`, lock files, images, fonts, archives and files over 5 MB are always skipped.

## Ignoring findings

On a single line:

```php
$key = 'AKIA...'; // privacy-scan:ignore

// privacy-scan:ignore-next-line
$key = 'AKIA...';
```

For an existing codebase with many findings, accept them all once with a baseline and only fail on new ones:

```bash
./vendor/bin/privacy-scan . --generate-baseline=privacy-scan.baseline.json
./vendor/bin/privacy-scan . --baseline=privacy-scan.baseline.json
```

The baseline stores hashes, never the values themselves, and doesn't depend on line numbers.

## Pre-commit hook

`.git/hooks/pre-commit`:

```sh
#!/bin/sh
./vendor/bin/privacy-scan . --staged
```

## Rules

Severity is derived from the risk score: **LOW** 1–3 · **MEDIUM** 4–5 · **HIGH** 6–7 · **CRITICAL** 8–10

### Secrets

| Rule | Category | Score | Severity |
|---|---|---|---|
| Private Key (PEM, PKCS#8, OpenSSH, PGP, PuTTY) | `private_key` | 10 | CRITICAL |
| AWS Access Key | `aws_key` | 9 | CRITICAL |
| Stripe Live Key | `stripe_key` | 9 | CRITICAL |
| Database Connection URL | `database_url` | 8 | CRITICAL |
| GitHub Token | `github_token` | 8 | CRITICAL |
| OpenAI API Key | `openai_key` | 8 | CRITICAL |
| Anthropic API Key | `anthropic_key` | 8 | CRITICAL |
| JSON Web Token | `jwt` | 7 | HIGH |
| Hardcoded Credential (`define('DB_PASS', ...)`, `$senha = ...`, `'api_key' => ...`, `SECRET=...`) | `hardcoded_credential` | 7 | HIGH |
| Google API Key | `google_api_key` | 6 | HIGH |
| Stripe Test Key | `stripe_test_key` | 4 | MEDIUM |

### Sensitive files

| Rule | Category | Score | Severity |
|---|---|---|---|
| SSH Private Key File (`id_rsa`, `id_ed25519`, ...) | `private_key_file` | 10 | CRITICAL |
| Certificate Key Store (`.p12`, `.pfx`, `.jks`, `.keystore`) | `keystore_file` | 8 | CRITICAL |
| Credentials File (`.htpasswd`, `.git-credentials`, `.netrc`, `.pgpass`) | `credentials_file` | 8 | CRITICAL |
| Environment File (`.env`, `.env.*` except `.example`, `.sample`, `.dist`, `.template`) | `env_file` | 7 | HIGH |

### Personal Data

| Rule | Category | Score | Severity |
|---|---|---|---|
| Bulk Personal Data (more than 20 matches of one kind in a file) | `bulk_personal_data` | 8 | CRITICAL |
| CPF (Brazilian Tax ID, check digits validated) | `cpf` | 6 | HIGH |
| CNPJ (Brazilian Company ID, numeric or alphanumeric, check digits validated) | `cnpj` | 5 | MEDIUM |
| Brazilian Phone Number | `phone_br` | 4 | MEDIUM |
| WhatsApp ID (`5511...@c.us`) | `whatsapp_id` | 4 | MEDIUM |
| Email Address (placeholder domains like `example.com` are skipped) | `email` | 3 | LOW |

## Adding a new rule

Create a class in `src/Rules/Secrets/` or `src/Rules/PersonalData/`, extend `AbstractRule`, and register it in the corresponding detector. Override `isValidMatch()` to discard matches that have the right shape but aren't real.

```php
final class MyTokenRule extends AbstractRule
{
    public function getName(): string          { return 'My Token'; }
    public function getCategory(): string      { return 'my_token'; }
    public function getRiskScore(): int        { return 8; }
    protected function getType(): FindingType  { return FindingType::Secret; }
    protected function getPattern(): string    { return '/mytoken_[A-Za-z0-9]{32}/'; }
}
```

## Tests

```bash
./vendor/bin/phpunit
```
