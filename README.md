# PGB Deploy action

Sync your GitHub secrets into a PGB container's environment and optionally redeploy, straight from your workflow.

GitHub never lets anyone read a secret's value through its API, so the sync runs **inside your workflow run**: the
action reads the secrets you list, encrypts them in the runner to your project's public key (X25519 + AES-256-GCM)
and sends them with the deploy. There is **no long-lived PGB token**: the action authenticates with a short-lived
GitHub OIDC token, and your PGB project lists which repository, branch and environment may do this.

> **Optional and advanced.** Adding keys directly in the PGB Console is the default and is safer for most projects.
> Use this action only if you must keep secrets in GitHub.

## Risk and recommended setup

Anyone who can push to the repository and branch you trust in PGB can change that container's secrets: repoint
`DATABASE_URL`, plant a key, or (if you allow it) remove variables. Reduce that risk:

- **Use a GitHub environment with required reviewers.** PGB rules require an environment by default; protect it in
  GitHub (Settings -> Environments -> Required reviewers, and limit deployment branches). A branch-only rule needs an
  explicit acknowledgement in PGB and is higher risk.
- **Keep the safe defaults.** A sync only **adds new names**: existing variables are never changed. Overwriting needs
  "allow changing existing variables" on the rule; removing needs "allow removing" on the rule **and**
  `remove-unlisted: true` here.
- **Lock** variables automation must never touch (for example `DATABASE_URL`) in the PGB environment editor.
- Rules **expire** after 180 days by default (you get a reminder email 14 days before), and can be paused or deleted
  at any time.
- PGB emails the project owner on every sync that changes variables (names only, never values) and on attempts from
  repositories that are not trusted.

## 1. Trust your repository in PGB

Project Settings -> **Advanced (optional): sync from GitHub Actions** -> add `owner/repository` plus your GitHub
environment (e.g. `production`) and optionally a branch (e.g. `main`). The section also gives you a workflow snippet.

## 2. Add the step

```yaml
name: Deploy
on:
  push:
    branches: [main]

jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production          # optional: syncs this environment's secrets
    permissions:
      id-token: write                # required: lets the action request the OIDC token
      contents: read
    steps:
      - uses: pgbhub/deploy@v1
        with:
          project: my-project
          container: web
          redeploy: true
          env: |
            DATABASE_URL
            STRIPE_KEY
            LOG_LEVEL=info
        env:
          DATABASE_URL: ${{ secrets.DATABASE_URL }}
          STRIPE_KEY: ${{ secrets.STRIPE_KEY }}
```

`permissions: id-token: write` is required, otherwise GitHub gives the job no OIDC token.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `project` | required | PGB project slug or id |
| `container` | required | container name or id |
| `env` | required | one per line: `NAME` (value read from the step's `env:`) or `NAME=value`. Only these names are sent |
| `redeploy` | `false` | start a redeploy after syncing |
| `dry-run` | `false` | print which variable names would be added/changed/removed; change nothing |
| `remove-unlisted` | `false` | also delete container variables that are not in `env`. Needs "allow removing" on the PGB rule too, otherwise PGB refuses. Locked variables are never removed. Try `dry-run` first |
| `api-url` | `https://console.pgbhub.com` | PGB Console URL |

Output: `build-id` when a redeploy was started.

## Behaviour

- Existing variables are left unchanged unless the PGB rule allows overwriting; locked variables are never changed.
- Synced variables are **write-only** (sensitive) in PGB by default; their values are never shown again.
- Every value is registered with `::add-mask::` before anything is printed, and the log lists **names only**.
- Changes are audited in PGB as `github:<repo>@<ref>`, names only.
- Each OIDC token works once; the encrypted payload is bound to the token and the project, so it cannot be replayed.
- No dependencies: `dist/index.js` is the source (Node 20 runtime, built-in crypto/fetch). Run tests with `npm test`.
