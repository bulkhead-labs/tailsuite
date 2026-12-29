# Decisions

One record per choice with trade-offs: the context, the decision, the
evidence, and what is given up.

**The files in this folder are the list.** The
[status page](https://bulkhead-labs.github.io/tailsuite/#decisions) shows it
with titles, statuses and the later records each one points to. In a checkout:

```sh
grep -hm1 '^# ' docs/decisions/0*.md
```

This file keeps no list of its own: every pull request with a record would edit
it, and they'd conflict ([0057](0057-docs-two-prs-can-change.md)).

## Adding a record

1. **Take the next number** that neither `main` nor an open pull request has,
   and push the file early so that others see it:

   ```sh
   gh pr list --state open --json files --jq '.[].files[].path' | grep -oE 'decisions/[0-9]{4}' | sort -u
   ```

2. **Start with these lines.** The status page and a test read them:

   ```markdown
   # NNNN: Title

   Status: **accepted** (YYYY-MM-DD). Then what it settles and amends.
   ```

## Amending an earlier record

A decision is changed only by a new record. The new one says what it amends,
and the earlier one gets a note, on lines of its own, right after the passage
that changed:

```markdown
**Amended by [NNNN](NNNN-short-name.md):** what's different.
```

- **Leave the passage as it is**, and leave the record's Status paragraph
  alone. Every record that amends the same one would edit it. Records up to
  0056 have their amendments there, and keep them.
- **A table is amended in its cells**, marked `**amended by NNNN**` in the row,
  since a note can't go between two rows
  ([0059](0059-what-m3-covers.md)).
- **Later evidence** goes the same way: a note with its date, after the
  passage it's about.
- **A record that is replaced** says `Status: **superseded** (YYYY-MM-DD) by`
  and a link to the new one.
