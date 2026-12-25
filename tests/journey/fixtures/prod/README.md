# Prod journey fixture (recorded, sanitized)

`fixture.json` is the first sanitized recording for the user-journey
import step (#36, decision 0046), from the `branch-run` on 2026-12-25
(run 51814853151). Its provenance says `recorded: true` and
`source: tailscale-throwaway-api`: the throwaway API-only tailnet's
policy, devices, users and settings were read through the engine's API
client and sanitized into deterministic synthetic IDs, names, domains,
IPs, tags, groups and users. No raw API response or log is committed.

- The nightly and `branch-run` Tailscale jobs create a throwaway API-only
  tailnet, read the policy/devices/users/settings, sanitize them, and
  compare the sanitized candidate with this fixture.
- A diff fails with the sanitized `fixture-candidate.json` and
  `fixture-diff.txt` uploaded as workflow artifacts. Never commit raw
  API responses or logs, and never auto-commit: a maintainer commits a
  new sanitized candidate in a PR.
- `internal/journey`'s tests reject tokens, secrets, auth keys and any
  surviving real-org values.
