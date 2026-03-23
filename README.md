# LevelOffset Leak Detector

## Background

When AsciiDoc modules end with definition lists (`` `term`:: description ``) inside list continuation contexts (`+`), AsciiDoctor's `:leveloffset!:` reset directive (auto-appended after `include::file[leveloffset=+N]`) gets absorbed by the list parser. This causes heading levels to leak into subsequent modules, producing incorrect ToC nesting or build failures.

The fix is adding a `// end of module` comment at the end of affected files. This script detects which modules are vulnerable.

## Prerequisites

- **git** — required for all modes
- **gh** (GitHub CLI) — required for `--pr` mode
- **asciidoctor** — required for dynamic analysis (`--assembly` and `--pr` modes)

## Usage

Run from the repository root:

```bash
# Check a specific module (static analysis only)
./scripts/check-leveloffset-leaks.sh --module modules/oadp-self-signed-certificate.adoc

# Check a specific assembly (static + dynamic analysis)
./scripts/check-leveloffset-leaks.sh --assembly backup_and_restore/application_backup_and_restore/installing/installing-oadp-kubevirt.adoc

# Check all modules/assemblies affected by a PR
./scripts/check-leveloffset-leaks.sh --pr 107112

# Scan all modules referenced by assemblies in backup_and_restore/application_backup_and_restore/
./scripts/check-leveloffset-leaks.sh --scan-all
```

## Modes

| Mode | Static Analysis | Dynamic Analysis | Requires |
|------|----------------|-----------------|----------|
| `--module <path>` | Single module | No | git |
| `--assembly <path>` | All modules in assembly | Yes | git, asciidoctor |
| `--pr <number>` | Changed modules | Yes (affected assemblies) | git, gh, asciidoctor |
| `--scan-all` | All modules in `backup_and_restore/application_backup_and_restore/` | No | git |

## Interpreting Results

### Static Analysis Labels

| Label | Meaning | Action Required |
|-------|---------|-----------------|
| `[VULNERABLE]` (red) | Module ends with a definition list in a `+`/`where:`/`+` continuation context and has no `// end of module` comment. | Add `// end of module` comment at the end of the file. |
| `[PROTECTED]` (green) | Module has the vulnerable pattern but is protected by a `// end of module` comment. | None. Already fixed. |
| `[SAFE]` (green) | Module does not end with a leaky pattern. | None. |
| `[CAUTION]` (yellow) | Module ends with a definition list but not clearly inside a continuation context. | Verify manually. |
| `[SKIP]` (yellow) | File not found locally (common in `--pr` mode when files exist only on the PR branch). | None. |

### Dynamic Analysis Labels

| Label | Meaning | Action Required |
|-------|---------|-----------------|
| `[PASS]` (green) | All module headings in the built HTML match expected levels. | None. |
| `[FAIL]` (red) | One or more module headings have wrong levels in the HTML output. Lists each mismatch with expected vs actual. | Fix the upstream module causing the leak. |
| `[SKIP]` (yellow) | Assembly is not in a topic map or has no module includes with leveloffset. | None. |
| `[ERROR]` (red) | Asciidoctor build failed for the assembly. | Fix the build error first. |

### Example Output

```
=== Static Analysis ===

[VULNERABLE] modules/oadp-self-signed-certificate.adoc
  Ends with definition list in list continuation context. No "// end of module" comment found.
[PROTECTED]  modules/oadp-configuring-client-burst-qps.adoc
  Has "// end of module" comment.
[SAFE]       modules/oadp-installing-dpa-1-3.adoc
  Does not end with a leaky pattern.

=== Dynamic Analysis ===

Validating installing-oadp-kubevirt.adoc ...
[PASS] All 8 module headings at expected levels.

=== Summary ===
  Static:  Vulnerable=1  Protected=1  Safe=1
  Dynamic: Pass=1  Fail=0
```

## How to Fix a Vulnerable Module

Add the following comment as the **last line** of the module file, after all content:

```asciidoc
// end of module
```

The full recommended comment (for documentation purposes) is:

```asciidoc
// end of module. Need to add this comment because the level offset attribute does not get unset at the end of this module due to the continuation plus symbol. Causing the level offset from this module to stack on to the next module. This causes build failures or deeply nested modules.
```

## The Vulnerable Pattern

The leak occurs when a module ends like this:

```asciidoc
. Do something:
+
[source,yaml]
----
apiVersion: v1
kind: Example
spec:
  field: value
----
+
where:
+
`field`:: Description of the field.
```

The `+` before `where:` creates a list continuation. The definition list (`` `field`:: ``) becomes part of the list item. When AsciiDoctor injects `:leveloffset!:` after the `include::` directive, the list parser absorbs it, preventing the leveloffset reset.

Adding `// end of module` after the last definition list item breaks the list continuation context and allows `:leveloffset!:` to take effect.
