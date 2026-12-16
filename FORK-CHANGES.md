# Fork changes — yjjnls/tetragon

Base: `cilium/tetragon` tag `v1.8.0`
Branch: `v18-policyfilter-fix`

## Cherry-picked

- `f8c7d9fed` — "policyfilter: Use tracker cgroup id for containers"
  (Tam Mach <tam.mach@cilium.io>, 2026-09-22, Fixes #5693 upstream PR #5702, draft)
  -> fork commit `09f375b7b`

## Purpose

Internal gray validation of the #5693 policyfilter fix for the sandbox
connect audit issue (`SandboxTetragonConnectNodeZero`). This branch and any
image built from it are internal-only and are not an official
Cilium/Tetragon release.

## Constraints

- Apache 2.0 `LICENSE` and source copyright heads retained unchanged.
- Internal image tag: `v1.8.0-policyfilter-fix.1`; internal registry only.
- No public image push; no claim of upstream endorsement.
