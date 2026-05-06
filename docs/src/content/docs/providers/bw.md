---
title: Bitwarden Provider
description: Bitwarden password manager integration
---

The Bitwarden provider integrates with Bitwarden password manager for secure cloud-based secret storage.

## Prerequisites

Install the Bitwarden CLI:

```bash
# macOS
brew install bitwarden-cli

# npm (cross-platform)
npm install -g @bitwarden/cli

# NixOS
nix-env -iA nixpkgs.bitwarden-cli
```

## Configuration

### URI Format

```bash
# Basic (default root folder: SecretSpec)
bw

# With a custom root folder name
bw://my-root
```

### Self-hosted (Vaultwarden)

Works with self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden). Point the `bw` CLI at your server once; subsequent `bw login`/`bw unlock` calls use it:

```bash
bw config server https://vaultwarden.example.com
bw login your-email@example.com
export BW_SESSION=$(bw unlock --raw)
```

Reset to the Bitwarden cloud with `bw config server https://bitwarden.com`.

### Authentication

Bitwarden requires a session key passed via the `BW_SESSION` environment variable:

```bash
# Log in (first time)
bw login your-email@example.com

# Unlock the vault and export the session key
export BW_SESSION=$(bw unlock --raw)
```

If the Bitwarden **desktop app** is running, `bw unlock --raw` will automatically
prompt for Touch ID / Windows Hello instead of your master password.

For CI/CD environments use an API key:

```bash
export BW_CLIENTID="user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
export BW_CLIENTSECRET="xxxxxxxxxxxxxxxxxxxxxxxxxxxx"
bw login --apikey
export BW_SESSION=$(bw unlock --raw)
```

## Usage

```bash
# Set a secret
secretspec set DATABASE_URL --provider bw
Enter value for DATABASE_URL: postgresql://localhost/mydb

# Set with a custom root folder
secretspec set API_KEY --provider bw://production
Enter value for API_KEY: sk-123456

# Get a secret
secretspec get DATABASE_URL --provider bw

# Run with secrets
secretspec run --provider bw -- npm start

# Profile-specific secrets
secretspec set DATABASE_URL --profile dev --provider bw
secretspec set DATABASE_URL --profile prod --provider bw
```

## Storage

Secrets are stored as **Login items** organised into nested Bitwarden folders.
Each project/profile combination gets its own folder named:

```
SecretSpec/{project}/{profile}
```

Bitwarden's desktop and web UI render `/` in folder names as a nested tree, so
secrets appear under `SecretSpec › myapp › production` exactly like a directory
hierarchy. Folders are created on demand if they do not already exist.

Items are named by their secret key (e.g. `DATABASE_URL`) and the secret value
lives in the `login.password` field — so you can retrieve a value directly from
the Bitwarden app or with:

```bash
bw get password "DATABASE_URL"
```

The item also carries a `secretspec://{project}/{profile}/{key}` URI in its
login URIs to disambiguate items with the same key across folders.

## Custom root folder

The top-level folder is `SecretSpec` by default. Override it via the URI:

```bash
bw://my-team
# → folders: my-team/{project}/{profile}
```

Or via your user config:

```toml
# ~/.config/secretspec/config.toml
[providers.bw]
uri = "bw://my-team"
```
