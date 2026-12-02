# Contributing

Contributions are welcome. Please discuss the change you wish to make by creating an issue (or getting in touch) before you start.

## Branching model

| Branch | Purpose |
|---|---|
| `master` | Released code only. Every commit on `master` corresponds to a release. |
| `develop` | Integration branch. All changes are merged here first. |
| `feature/<name>`, `fix/<issue>-<name>`, `docs/<name>` | Short-lived branches for a single change. |

### Rules
1. **Create a small branch from `develop`** for each change, i.e. `fix/43-schema-property-format` or `feature/hot-path-optimization`. Keep each branch focused on one feature or fix.
2. **Open a pull request against `develop`** (not `master`). Reference the issue it fixes, i.e. `Fixes #43`.
3. **Merge to `develop` continuously** as soon as a change is reviewed and builds. Delete the branch after merging.
4. **Never commit directly to `master`**. `master` is only updated when a release is made (see below).
5. **Hotfixes** for a released version may branch from `master` (`hotfix/<name>`). They are merged to `master` as a new release and then merged back to `develop`.

### Releases
1. On `develop`: bump `AssemblyFileVersion` in `Properties/AssemblyInfo.cs` (i.e. `6.1.1112.2026`) and add an entry to `history.txt`.
2. Open a pull request from `develop` to `master` named after the version, i.e. `Release 6.2.0115.2027`, and merge it.
3. Tag the merge commit on `master` with the version number (i.e. `6.2.0115.2027`).
4. Create a GitHub release from the tag and attach the release zip (`Granfeldt.PowerShell.ManagementAgent.dll`, `Granfeldt.PowerShell.ManagementAgent.xml` and `Install-PowerShellManagementAgent.ps1`). Release zips are not committed to the repository.
5. Update the [Release notes](https://github.com/sorengranfeldt/psma/wiki/Release-notes) page in the wiki.

## Commits
* Write commit messages that describe what changed and why.
* Do not add tool-generated attribution lines (i.e. `Co-Authored-By` trailers for AI tools or "Generated with ..." footers) to commit messages or pull request descriptions.

## Documentation
User documentation lives in the [wiki](https://github.com/sorengranfeldt/psma/wiki). If a change affects how the MA is configured or how scripts behave, update the wiki as part of the change.
