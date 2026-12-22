# Prod journey fixture (synthetic seed)

`fixture.json` is a synthetic, sanitized seed for the user-journey import
step (#36, decision 0046). Its provenance says `recorded: false`: it is
**unrecorded** and is never used to claim real proof.

- The nightly and `branch-run` Tailscale jobs create a throwaway API-only
  tailnet, read the policy/devices/users/settings through the engine's API
  client, sanitize them into deterministic synthetic IDs, names, domains,
  IPs, tags, groups and users, and compare the sanitized candidate with
  this fixture.
- The first credentialed recording fails with "first recording needed —
  commit artifact in a PR"; the sanitized `fixture-candidate.json` and
  `fixture-diff.txt` are uploaded as workflow artifacts. Never commit raw
  API responses or logs, and never auto-commit: a maintainer commits the
  sanitized candidate in a PR.
- `internal/journey`'s tests reject tokens, secrets, auth keys and any
  surviving real-org values.
