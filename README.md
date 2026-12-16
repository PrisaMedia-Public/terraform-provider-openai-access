# Terraform Provider for OpenAI Access

An independent provider for creating and managing API keys for existing OpenAI service accounts, with a monthly spending limit per key.

## Usage

The admin key is read from `OPENAI_ADMIN_KEY`. Terraform also stores the new key in state and saved plans, even when the attribute is sensitive. Protect both as credentials; do not print `api_key` with `terraform output -raw` or JSON output outside a secure environment.

```hcl
terraform {
  required_providers {
    openaiaccess = {
      source  = "vmvarela/openai-access"
      version = "~> 0.1"
    }
  }
}

provider "openaiaccess" {
  # Must be an absolute, durable path reused for every run.
  recovery_dir = "/var/lib/openaiaccess/recovery"
}

resource "openaiaccess_service_account_api_key" "app" {
  project_id         = "proj_..."
  service_account_id = "svcacct_..."
  spend_limit        = 2500 # USD 25 per month, in cents
}

output "service_account_api_key" {
  value     = openaiaccess_service_account_api_key.app.api_key
  sensitive = true
}
```

The full key is available only in the creation response. `sensitive` hides the value from normal Terraform output, but does not remove it from state, saved plans, or their JSON representation. Protect the backend, its history, and any plans as secrets. Import and subsequent reads cannot recover the full key; if it is lost, revoke that key and create another.

## Changes, Import, and Deletion

Changing `spend_limit` in HCL updates the same key without replacing it. The limit is an integer of at least 1, in USD cents, with the fixed `month` interval. Read only refreshes metadata; it does not modify OpenAI. A manual remote change will appear as drift against HCL, but will not be corrected until an `apply` is requested. If the key has no limit or its limit uses an unsupported currency or interval, refresh records `0` as a drift marker; the next apply restores the configured USD/month limit in place.

Import a key by specifying the project, service account, and key ID:

```shell
terraform import \
  openaiaccess_service_account_api_key.app \
  proj_.../svcacct_.../key_...
```

Import preserves metadata and leaves `api_key` empty. When the resource is deleted, the provider revokes only the managed ID; if it no longer exists, deletion is considered complete. It does not delete the service account or other keys.

## Recovering from an Uncertain Creation

Before sending the request, the provider creates a local JSON record in `recovery_dir` that does not contain the key. If the creation response or rollback revocation cannot be confirmed, it does not retry: it blocks new key creation for that project and service account until the record is reconciled. A successful response is also recorded until a subsequent read confirms the ID and full key in state; importing the ID without the key does not clear the record. Confirmed revocation or confirmed absence of the recorded key clears its matching record.

Always use the same durable path in the environment running Terraform. An ephemeral directory or a different one per runner does not protect against a creation whose result was lost; the provider cannot verify that the path is durable. Key creations for the same account must run in separate applies: a successful creation remains blocked until a later refresh confirms the ID.

To resolve a block:

1. Stop new applies and inspect the corresponding JSON record in `recovery_dir`; it contains the project, account, requested limit, and, if received, the key ID.
2. Check the outcome in OpenAI using that metadata. An empty or delayed list does not prove that the key was not created.
3. If the key exists and state was saved, run a refresh so the provider can confirm its ID. If state was not saved or the secret value was lost, revoke the identified key and confirm the revocation.
4. Manually delete its JSON record only after the attempt is resolved. If you cannot determine what happened, do not delete the record or retry.

Do not use the same `recovery_dir` with processes that do not share persistent, coordinated storage. The file prevents concurrent retries for the same account in a shared directory, but does not replace Terraform backend locking.

## Development and Testing

Tests use synthetic keys and a local HTTP server; they require no real credentials and do not call OpenAI. They run the Terraform CLI, which must be installed and available on `PATH`.

```shell
go test ./...
```
