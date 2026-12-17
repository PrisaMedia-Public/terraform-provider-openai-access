# Terraform Provider for OpenAI Access

An independent provider for creating and managing API keys for existing OpenAI service accounts, with a monthly spending limit per key and one-time delivery to GitHub Actions secrets.

## Usage

The provider reads the OpenAI admin key from `OPENAI_ADMIN_KEY` and the GitHub token from `GITHUB_TOKEN` unless set explicitly in provider config.

The created API key secret is **not stored** in Terraform state, plans, outputs, diagnostics, or provider recovery records. It is returned once by OpenAI and immediately encrypted for GitHub delivery.

```hcl
terraform {
  required_providers {
    openaiaccess = {
      source  = "prisamedia-public/openai-access"
      version = "~> 0.1"
    }
  }
}

provider "openaiaccess" {
  # Must be an absolute, durable path reused for every run.
  recovery_dir = "/var/lib/openaiaccess/recovery"

  # Optional when env vars are set:
  # admin_api_key = var.openai_admin_key
  # github_token  = var.github_token
}

resource "openaiaccess_service_account_api_key" "app" {
  project_id         = "proj_..."
  service_account_id = "svcacct_..."

  spend_limit = {
    amount_cents = 2500 # USD 25 per month
    currency     = "USD"
    interval     = "month"
  }

  delivery_target = {
    repository  = "owner/repo"
    secret_name = "OPENAI_API_KEY"
  }
}
```

The full key is available only in the OpenAI creation response. The provider does not expose it after delivery. Import and subsequent reads cannot recover it; if it is lost, revoke that key and create another.

## Changes, Import, and Deletion

Changing `spend_limit` updates the same key in place. `amount_cents` must be at least `1`, `currency` must be `USD`, and `interval` must be `month`.

Changing `delivery_target` forces resource replacement. The provider validates the target before key issuance by requesting the repository Actions public key.

Read and import are metadata-only operations: they never create keys and never auto-correct limits. A manual remote change appears as drift and is only reconciled on `apply`. If a key has no supported spend limit, refresh stores `amount_cents = 0` as the drift marker while preserving interval/currency metadata.

Import a key by specifying the project, service account, and key ID:

```shell
terraform import \
  openaiaccess_service_account_api_key.app \
  proj_.../svcacct_.../key_...
```

When the resource is deleted, the provider revokes only the managed OpenAI key ID; if it no longer exists, deletion is considered complete. It does not delete the service account or other keys.

Deletion does **not** remove the GitHub Actions secret by default. The provider cannot safely determine whether the secret is shared or manually managed.

## Recovering from an Uncertain Creation

Before sending the request, the provider creates a local JSON record in `recovery_dir` that never contains the key secret. The record stores metadata only (project, service account, requested amount, and eventually key ID).

If key creation, delivery, or rollback revocation is ambiguous, the provider does not retry automatically and keeps the record so future applies remain blocked for that project/service account until manual reconciliation.

If the create response is invalid, or GitHub delivery is confirmed to have failed, the provider attempts to revoke only the newly created key.

Always use the same durable path in the environment running Terraform. An ephemeral directory or a different one per runner does not protect against a creation whose result was lost; the provider cannot verify that the path is durable. For a confirmed successful creation and confirmed delivery, the provider clears the matching local record automatically.

To resolve a block:

1. Stop new applies and inspect the corresponding JSON record in `recovery_dir`.
2. Check OpenAI for the key outcome using the recorded metadata.
3. Check GitHub repository secrets for the `delivery_target` outcome.
4. If needed, revoke the recorded key ID in OpenAI and update/remove the GitHub secret manually.
5. Manually delete the JSON record only after the outcome is fully resolved.

Do not use the same `recovery_dir` with processes that do not share persistent, coordinated storage. The file prevents concurrent retries for the same account in a shared directory, but does not replace Terraform backend locking.

## Development and Testing

Tests use synthetic keys and a local HTTP server; they require no real credentials and do not call OpenAI. They run the Terraform CLI, which must be installed and available on `PATH`.

```shell
go test ./...
```
