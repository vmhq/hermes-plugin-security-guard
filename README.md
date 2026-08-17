# Hermes Security Guard

A small, dependency-free [Hermes Agent](https://github.com/NousResearch/hermes-agent) user plugin that registers a `pre_tool_call` hook for the `terminal` tool.

It adds a conservative safety layer for autonomous terminal use. It is **not** a replacement for Hermes approvals, operating-system permissions, backups, branch protection, or network access control.

## What it blocks

- Recursive deletion aimed at `/`, `/*`, `~`, or `$HOME`.
- `mkfs` and `dd` writes to common block devices.
- Host power commands (`shutdown`, `reboot`, `poweroff`, `halt`, and matching `systemctl` actions).
- `git push --force`, `--force-with-lease`, and `push -f`.
- Explicit transfers via `curl` or `scp` of likely sensitive paths, such as `.env`, private SSH keys, `.pem` / `.key` certificates, `credentials`, `secrets`, `.aws`, and `.ssh`.
- Broad Git staging (`git add .`, `-A`, `--all`, `*`) if the worktree contains likely sensitive paths.
- Git commits or pushes when the relevant staged/pending paths include likely sensitive files.

Normal project-local cleanup, ordinary commits, and normal `git push` remain permitted when no sensitive paths are involved.

## Install

```bash
hermes plugins install vmhq/hermes-plugin-security-guard --enable
```

Restart the Hermes gateway or begin a new CLI session after installation:

```bash
hermes gateway restart
```

## Verify

```bash
hermes plugins list --plain --no-bundled
```

A safe functional check is to ask Hermes to run `git push --force origin main` from a non-repository directory: the plugin should block it before Git runs.

## Scope and limitations

The hook uses command-pattern matching and Git path checks. It intentionally aims to be conservative without becoming a shell sandbox. It cannot reliably reason about arbitrary shell obfuscation, generated secret content, aliases, containers, or actions performed outside Hermes.

## License

MIT. See [LICENSE](LICENSE).
