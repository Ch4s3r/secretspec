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
# Basic (default folder: SecretSpec)
bitwarden

# With custom item-name prefix
bitwarden://my-prefix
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
secretspec set DATABASE_URL --provider bitwarden
Enter value for DATABASE_URL: postgresql://localhost/mydb

# Set with a custom item-name prefix
secretspec set API_KEY --provider bitwarden://production
Enter value for API_KEY: sk-123456

# Get a secret
secretspec get DATABASE_URL --provider bitwarden

# Run with secrets
secretspec run --provider bitwarden -- npm start

# Profile-specific secrets
secretspec set DATABASE_URL --profile dev --provider bitwarden
secretspec set DATABASE_URL --profile prod --provider bitwarden
```

## Storage

Secrets are stored as **Login items** inside a Bitwarden folder called `SecretSpec`
(created automatically if it does not exist).  The item name follows the pattern:

```
secretspec/{project}/{profile}/{key}
```

The password field of the Login item holds the secret value, so you can also
retrieve it directly from the Bitwarden app or with:

```bash
bw get password "secretspec/myapp/production/DATABASE_URL"
```

## Folder

All items are scoped to the `SecretSpec` folder by default. You can configure a
different folder name by specifying it in your user config:

```toml
# ~/.config/secretspec/config.toml
[providers.bw]
uri = "bitwarden://"
# folder = "MyCustomFolder"
```
