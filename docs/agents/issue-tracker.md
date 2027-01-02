# Issue Tracker

## Where issues live

`lyousan/prismitm-rustls` has GitHub Issues **disabled**. All Issues, Specs, Wave plans, and `checkpoint.mjs` snapshots for this fork live centrally in **`lyousan/prismitm`**, while Pull Requests targeting this fork live in **`lyousan/prismitm-rustls`** (`main`).

Always pass `--repo lyousan/prismitm` for issue and checkpoint operations run from this repo.

## Conventions

- **Read an issue**: `gh issue view <number> --repo lyousan/prismitm --json number,title,body,labels,comments`
- **List issues**: `gh issue list --repo lyousan/prismitm --state open`
- **Create an issue**: `gh issue create --repo lyousan/prismitm --title "..." --body-file <path> --label <label>...`
- **Comment on an issue**: `gh issue comment <number> --repo lyousan/prismitm --body "..."`
- **Apply / remove labels**: `gh issue edit <number> --repo lyousan/prismitm --add-label "..."` / `--remove-label "..."`
- **Close**: `gh issue close <number> --repo lyousan/prismitm --comment "..."`

## jsk checkpoint & PR delivery

- **Checkpoint / Wave progress / Deferred items** (target `lyousan/prismitm`):
  ```sh
  node .agents/skills/jsk-workflow-orca/scripts/checkpoint.mjs summary <issue> --repo lyousan/prismitm
  node .agents/skills/jsk-workflow-orca/scripts/checkpoint.mjs patch <issue> <rev> '下一步=...' --apply --repo lyousan/prismitm
  node .agents/skills/jsk-workflow-orca/scripts/checkpoint.mjs row --issue <issue> --wave <w> --status '...' --revision <rev> --apply --repo lyousan/prismitm
  node .agents/skills/jsk-workflow-orca/scripts/checkpoint.mjs defer list <issue> --repo lyousan/prismitm
  ```
- **PR scope & merge gate** (target `lyousan/prismitm-rustls`, inferred from `origin`):
  ```sh
  node .agents/skills/jsk-pr/scripts/diff-summary.mjs --base origin/main
  node .agents/skills/jsk-pr/scripts/merge-gate.mjs <pr-number>
  ```
- **PR body first line**: reference the cross-repo issue explicitly (`Part of lyousan/prismitm#<issue>`, or `Closes lyousan/prismitm#<issue>` only when merging this fork PR completes the entire issue).

## Pull requests as a triage surface

**PRs as a request surface: no.**

## When a skill says "publish to the issue tracker"

Create a GitHub issue in `lyousan/prismitm` (`--repo lyousan/prismitm`).

## When a skill says "fetch the relevant ticket"

Read it from `lyousan/prismitm` (`gh issue view <number> --repo lyousan/prismitm ...`).
