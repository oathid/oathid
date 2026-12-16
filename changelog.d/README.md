# Changelog fragments

Each `feat`, `fix` or `perf` commit, and each breaking change, must have a fragment in
this directory, in the same push or pull request. A fragment is a file with one or more
entries for `CHANGELOG.md`. The release workflow moves all fragments into the section of
the new version, and deletes them in the same commit. This file stays.

## Name

The name of a fragment is `<section>-<slug>.md`:

- `<section>` is the section of [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/)
  in lowercase: `added`, `changed`, `deprecated`, `removed`, `fixed` or `security`.
- `<slug>` has lowercase letters, digits and hyphens, for example `totp-second-factor`.

Example: `changelog.d/added-totp-second-factor.md`.

For entries in two sections, add two fragments.

## Text

The text is one or more Markdown list items:

- Start each item with `- `.
- Start each next line of an item with two spaces.
- Do not put an empty line between two lines.

Example:

```markdown
- The sign-in flow accepts a TOTP code as a second factor. The settings flow adds and
  removes the TOTP authenticator.
```

Write the entries for the people who use OathID, not as a copy of the commit messages.

## Check

The `pre-push` hook and CI run `scripts/release/changelog.sh check`. The check stops the
push or the build if one of these conditions occurs:

- A `feat`, `fix` or `perf` commit, or a breaking change, has no fragment.
- A fragment has an incorrect name or text.
- The change edits a released section of `CHANGELOG.md`.
- The section `## [Unreleased]` of `CHANGELOG.md` has an entry. Use a fragment in place
  of the entry.

The check examines the result of the merge of the branch into `main`. Thus it also finds
a line that a merge puts in a released section, for example after a release.
