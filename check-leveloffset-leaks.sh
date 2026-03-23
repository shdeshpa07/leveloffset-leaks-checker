#!/bin/bash
#
# check-leveloffset-leaks.sh — Detect AsciiDoc modules vulnerable to leveloffset leaks.
#
# When modules end with definition lists (`` `term`:: description ``) inside list
# continuation contexts (+), AsciiDoctor's :leveloffset!: reset (auto-appended after
# include::file[leveloffset=+N]) gets absorbed by the list parser. This causes heading
# levels to leak into subsequent modules.
#
# The fix is adding a "// end of module" comment at the end of affected files. This
# script detects which modules are vulnerable.
#
# Usage:
#   ./scripts/check-leveloffset-leaks.sh --pr <number>
#   ./scripts/check-leveloffset-leaks.sh --assembly <path>
#   ./scripts/check-leveloffset-leaks.sh --module <path>
#   ./scripts/check-leveloffset-leaks.sh --scan-all
#

set -euo pipefail

# --- Colors ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BOLD='\033[1m'
NC='\033[0m'

REPO_PATH=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
cd "$REPO_PATH"

STATIC_VULNERABLE=0
STATIC_PROTECTED=0
STATIC_SAFE=0
DYNAMIC_PASS=0
DYNAMIC_FAIL=0

# ============================================================================
# Static Analysis — check if a module file ends with a leaky pattern
# ============================================================================

static_analyze_module() {
    local module="$1"

    if [[ ! -f "$module" ]]; then
        echo -e "${YELLOW}[SKIP]${NC}     $module — file not found (may exist only in PR branch)"
        return 0
    fi

    # Check if file has "// end of module" comment
    local has_end_comment=false
    if grep -q '// end of module' "$module" 2>/dev/null; then
        has_end_comment=true
    fi

    # Get file content stripped of trailing blank lines and the end-of-module comment
    local stripped_content
    stripped_content=$(sed '/^[[:space:]]*$/d' "$module" | grep -v '^// end of module')

    # Get the last non-blank content line
    local last_content_line
    last_content_line=$(echo "$stripped_content" | tail -1)

    # Check if last content line is a definition list item: `term`:: description
    local is_deflist=false
    if echo "$last_content_line" | grep -qP '^\`[^`]+\`::' 2>/dev/null; then
        is_deflist=true
    fi

    # Check for list continuation context in the trailing definition list block.
    # The vulnerable pattern is:
    #   +
    #   where:
    #   +
    #   `term`:: description
    # We scan backwards from the end to find if the definition list block is
    # preceded by a list continuation (+) line, indicating it's inside a list item.
    local in_continuation=false
    if $is_deflist; then
        # Get the last 30 lines (enough to cover the definition list block and its context)
        local tail_block
        tail_block=$(echo "$stripped_content" | tail -30)

        # Walk backwards: skip definition list lines, then look for + and where: pattern
        local found_non_deflist=false
        while IFS= read -r line; do
            # Skip definition list lines
            if echo "$line" | grep -qP '^\`[^`]+\`::' 2>/dev/null; then
                continue
            fi
            # First non-definition-list line — check if it's a continuation marker
            # or part of the where:/+ pattern
            if [[ "$line" =~ ^[[:space:]]*\+[[:space:]]*$ ]] || [[ "$line" == "where:" ]]; then
                in_continuation=true
            fi
            found_non_deflist=true
            break
        done < <(echo "$tail_block" | tac)
    fi

    # Determine status
    if $is_deflist && $in_continuation; then
        if $has_end_comment; then
            echo -e "${GREEN}[PROTECTED]${NC}  $module"
            echo "  Has \"// end of module\" comment."
            ((STATIC_PROTECTED++)) || true
        else
            echo -e "${RED}[VULNERABLE]${NC} $module"
            echo "  Ends with definition list in list continuation context. No \"// end of module\" comment found."
            ((STATIC_VULNERABLE++)) || true
        fi
    elif $is_deflist; then
        # Definition list at end but not clearly in a continuation context
        echo -e "${YELLOW}[CAUTION]${NC}  $module"
        echo "  Ends with definition list. Verify manually whether it is in a list continuation context."
        ((STATIC_SAFE++)) || true
    else
        echo -e "${GREEN}[SAFE]${NC}       $module"
        echo "  Does not end with a leaky pattern."
        ((STATIC_SAFE++)) || true
    fi
}

# ============================================================================
# Dynamic Analysis — build assembly and check heading levels
# ============================================================================

dynamic_analyze_assembly() {
    local assembly="$1"

    if [[ ! -f "$assembly" ]]; then
        echo -e "${RED}[ERROR]${NC} $assembly — file not found"
        return 1
    fi

    # Check that assembly is in a topic_map
    local page
    page="File: $(basename "$assembly" .adoc)"
    if ! grep -rq "$page" --include "*.yml" _topic_maps 2>/dev/null; then
        echo -e "${YELLOW}[SKIP]${NC}  $assembly — not in a topic_map"
        return 0
    fi

    echo -e "Validating ${BOLD}$assembly${NC} ..."

    # Build with asciidoctor
    local tmphtml
    tmphtml=$(mktemp /tmp/leveloffset-check-XXXXXX.html)

    local build_output
    build_output=$(asciidoctor "$assembly" -a icons! -o "$tmphtml" 2>&1) || true

    if [[ ! -s "$tmphtml" ]]; then
        echo -e "${RED}[ERROR]${NC} Build failed for $assembly"
        if [[ -n "$build_output" ]]; then
            echo "  $build_output"
        fi
        rm -f "$tmphtml"
        return 1
    fi

    # Parse include directives from assembly to build expected heading map
    # Format: include::modules/name.adoc[leveloffset=+N]
    # The base heading level for a module with = Title is h1.
    # With leveloffset=+1, the = Title becomes h2. With +2, it becomes h3, etc.
    local -a expected_modules=()
    local -a expected_levels=()

    while IFS= read -r line; do
        # Track explicit section headings that change the base context
        # Lines like "== Section" mean we're at level 2, so includes after
        # this with leveloffset=+N are relative to the document root, not the section
        if [[ "$line" =~ ^include::modules/([^[]+)\[leveloffset=\+([0-9]+)\] ]]; then
            local mod_name="${BASH_REMATCH[1]}"
            local offset="${BASH_REMATCH[2]}"
            # Module's = Title (h1) + leveloffset = expected heading level
            local expected_h=$((1 + offset))
            expected_modules+=("$mod_name")
            expected_levels+=("h${expected_h}")
        fi
    done < "$assembly"

    if [[ ${#expected_modules[@]} -eq 0 ]]; then
        echo -e "${YELLOW}[SKIP]${NC}  No module includes with leveloffset found."
        rm -f "$tmphtml"
        return 0
    fi

    # Extract heading tags from HTML, matching them to module IDs
    # The HTML will have headings like <h2 id="module-id_context">Title</h2>
    local has_mismatch=false
    local mismatches=""
    local checked=0

    for i in "${!expected_modules[@]}"; do
        local mod="${expected_modules[$i]}"
        local expected="${expected_levels[$i]}"

        # Get the module's ID from its source file
        local mod_path="modules/$mod"
        if [[ ! -f "$mod_path" ]]; then
            continue
        fi

        # Extract the [id="..."] from the module
        local mod_id
        mod_id=$(grep -oP '\[id="([^"]+)"' "$mod_path" | head -1 | grep -oP '"[^"]+"' | tr -d '"') || true
        if [[ -z "$mod_id" ]]; then
            continue
        fi

        # The context variable replaces {context} in the id
        # Strip the _{context} suffix to get the base id for matching
        local base_id="${mod_id%_\{context\}}"

        # Find the heading in the HTML that contains this id (partial match)
        local actual_tag
        actual_tag=$(grep -oP "<h[0-9][^>]*id=\"${base_id}[^\"]*\"[^>]*>" "$tmphtml" | head -1 | grep -oP '<h[0-9]' | sed 's/<//') || true

        if [[ -z "$actual_tag" ]]; then
            # Try matching on the module filename without extension
            local mod_base
            mod_base=$(basename "$mod" .adoc)
            actual_tag=$(grep -oP "<h[0-9][^>]*id=\"${mod_base}[^\"]*\"[^>]*>" "$tmphtml" | head -1 | grep -oP '<h[0-9]' | sed 's/<//') || true
        fi

        if [[ -n "$actual_tag" ]]; then
            ((checked++)) || true
            if [[ "$actual_tag" != "$expected" ]]; then
                has_mismatch=true
                mismatches+="  $mod: expected $expected, got $actual_tag\n"
            fi
        fi
    done

    if $has_mismatch; then
        echo -e "${RED}[FAIL]${NC} Heading level mismatch:"
        echo -e "${mismatches:-}"
        ((DYNAMIC_FAIL++)) || true
    else
        echo -e "${GREEN}[PASS]${NC} All $checked module headings at expected levels."
        ((DYNAMIC_PASS++)) || true
    fi

    rm -f "$tmphtml"
}

# ============================================================================
# Find parent assemblies for a module
# ============================================================================

find_parent_assemblies() {
    local module="$1"
    local mod_basename
    mod_basename=$(basename "$module")

    # Search for assemblies that include this module (exclude non-assembly dirs)
    grep -rnwl "$REPO_PATH" --include='*.adoc' \
        --exclude-dir=snippets --exclude-dir=modules \
        --exclude-dir=_unused_topics --exclude-dir=_preview \
        --exclude-dir=drupal-build --exclude-dir=.git \
        -e "$mod_basename" 2>/dev/null | \
        sed "s|$REPO_PATH/||" || true
}

# ============================================================================
# PR Mode
# ============================================================================

run_pr_mode() {
    local pr_number="$1"

    if ! command -v gh &>/dev/null; then
        echo -e "${RED}Error:${NC} 'gh' (GitHub CLI) is not installed."
        exit 127
    fi

    echo -e "${BOLD}Analyzing PR #${pr_number}...${NC}"
    echo ""

    # Get changed files
    local changed_files
    changed_files=$(gh pr diff "$pr_number" --name-only 2>/dev/null) || {
        echo -e "${RED}Error:${NC} Failed to get PR diff. Check PR number and gh auth status."
        exit 1
    }

    # Separate modules and assemblies
    local changed_modules
    changed_modules=$(echo "$changed_files" | grep '^modules/.*\.adoc$' || true)
    local changed_assemblies
    changed_assemblies=$(echo "$changed_files" | grep '\.adoc$' | grep -v '^modules/' | grep -v '^snippets/' | grep -v '^_' || true)

    # Static analysis on changed modules
    if [[ -n "$changed_modules" ]]; then
        echo -e "${BOLD}=== Static Analysis ===${NC}"
        echo ""
        while IFS= read -r mod; do
            [[ -n "$mod" ]] && static_analyze_module "$mod"
        done <<< "$changed_modules"
        echo ""
    fi

    # Collect all affected assemblies
    local all_assemblies="$changed_assemblies"

    if [[ -n "$changed_modules" ]]; then
        while IFS= read -r mod; do
            [[ -z "$mod" ]] && continue
            local parents
            parents=$(find_parent_assemblies "$mod")
            if [[ -n "$parents" ]]; then
                all_assemblies=$(printf '%s\n%s' "$all_assemblies" "$parents")
            fi
        done <<< "$changed_modules"
    fi

    # Deduplicate
    all_assemblies=$(echo "$all_assemblies" | sort -u | sed '/^$/d')

    # Dynamic analysis on affected assemblies
    if [[ -n "$all_assemblies" ]]; then
        echo -e "${BOLD}=== Dynamic Analysis ===${NC}"
        echo ""
        while IFS= read -r asm; do
            [[ -n "$asm" ]] && dynamic_analyze_assembly "$asm"
            echo ""
        done <<< "$all_assemblies"
    fi
}

# ============================================================================
# Assembly Mode
# ============================================================================

run_assembly_mode() {
    local assembly="$1"

    # Also run static analysis on all modules included by this assembly
    echo -e "${BOLD}=== Static Analysis (modules in assembly) ===${NC}"
    echo ""

    while IFS= read -r line; do
        if [[ "$line" =~ ^include::modules/([^[]+)\[ ]]; then
            local mod="modules/${BASH_REMATCH[1]}"
            if [[ -f "$mod" ]]; then
                static_analyze_module "$mod"
            fi
        fi
    done < "$assembly"
    echo ""

    echo -e "${BOLD}=== Dynamic Analysis ===${NC}"
    echo ""
    dynamic_analyze_assembly "$assembly"
    echo ""
}

# ============================================================================
# Module Mode
# ============================================================================

run_module_mode() {
    local module="$1"

    echo -e "${BOLD}=== Static Analysis ===${NC}"
    echo ""
    static_analyze_module "$module"
    echo ""

    # Also find and report parent assemblies
    echo -e "${BOLD}=== Parent Assemblies ===${NC}"
    local parents
    parents=$(find_parent_assemblies "$module")
    if [[ -n "$parents" ]]; then
        echo "$parents" | while IFS= read -r asm; do
            echo "  $asm"
        done
        echo ""
        echo "Run with --assembly <path> to perform dynamic analysis on a parent assembly."
    else
        echo "  No parent assemblies found."
    fi
    echo ""
}

# ============================================================================
# Scan-All Mode — scan modules in backup_and_restore/application_backup_and_restore/
# ============================================================================

run_scan_all() {
    local scan_dir="backup_and_restore/application_backup_and_restore"

    echo -e "${BOLD}=== Scanning modules referenced by assemblies in ${scan_dir}/ ===${NC}"
    echo ""

    # Find all assemblies in the target directory
    local assemblies
    assemblies=$(find "$scan_dir" -name '*.adoc' -not -path '*/modules/*' -type f 2>/dev/null | sort)

    if [[ -z "$assemblies" ]]; then
        echo "No assemblies found in $scan_dir/"
        return 0
    fi

    # Collect all unique modules referenced by these assemblies
    local -A seen_modules=()

    while IFS= read -r asm; do
        while IFS= read -r line; do
            if [[ "$line" =~ ^include::modules/([^[]+)\[ ]]; then
                local mod="modules/${BASH_REMATCH[1]}"
                if [[ -z "${seen_modules[$mod]+x}" ]] && [[ -f "$mod" ]]; then
                    seen_modules["$mod"]=1
                fi
            fi
        done < "$asm"
    done <<< "$assemblies"

    echo -e "${BOLD}=== Static Analysis ===${NC}"
    echo ""

    # Sort and analyze each module
    local sorted_modules
    sorted_modules=$(printf '%s\n' "${!seen_modules[@]}" | sort)

    while IFS= read -r mod; do
        [[ -n "$mod" ]] && static_analyze_module "$mod"
    done <<< "$sorted_modules"

    echo ""
    echo -e "${BOLD}=== Summary ===${NC}"
    echo -e "  Vulnerable: ${RED}${STATIC_VULNERABLE}${NC}"
    echo -e "  Protected:  ${GREEN}${STATIC_PROTECTED}${NC}"
    echo -e "  Safe:       ${GREEN}${STATIC_SAFE}${NC}"
    echo ""
}

# ============================================================================
# Usage
# ============================================================================

usage() {
    echo "Usage: $0 <mode>"
    echo ""
    echo "Modes:"
    echo "  --pr <number>        Check all modules/assemblies affected by a PR"
    echo "  --assembly <path>    Check a specific assembly file (static + dynamic)"
    echo "  --module <path>      Check a specific module file (static analysis only)"
    echo "  --scan-all           Scan all modules in backup_and_restore/application_backup_and_restore/"
    echo ""
    echo "Examples:"
    echo "  $0 --pr 106556"
    echo "  $0 --assembly backup_and_restore/application_backup_and_restore/installing/installing-oadp-kubevirt.adoc"
    echo "  $0 --module modules/oadp-backup-single-vm.adoc"
    echo "  $0 --scan-all"
    exit 1
}

# ============================================================================
# Main
# ============================================================================

if [[ $# -eq 0 ]]; then
    usage
fi

# Check for asciidoctor (only required for dynamic analysis)
check_asciidoctor() {
    if ! command -v asciidoctor &>/dev/null; then
        echo -e "${YELLOW}Warning:${NC} asciidoctor is not installed. Dynamic analysis will be skipped."
        return 1
    fi
    return 0
}

case "$1" in
    --pr)
        [[ $# -lt 2 ]] && usage
        run_pr_mode "$2"
        ;;
    --assembly)
        [[ $# -lt 2 ]] && usage
        check_asciidoctor
        run_assembly_mode "$2"
        ;;
    --module)
        [[ $# -lt 2 ]] && usage
        run_module_mode "$2"
        ;;
    --scan-all)
        run_scan_all
        ;;
    *)
        usage
        ;;
esac

# Print final summary for modes with both analyses
if [[ "$1" == "--pr" || "$1" == "--assembly" ]]; then
    echo -e "${BOLD}=== Summary ===${NC}"
    if [[ $((STATIC_VULNERABLE + STATIC_PROTECTED + STATIC_SAFE)) -gt 0 ]]; then
        echo -e "  Static:  Vulnerable=${RED}${STATIC_VULNERABLE}${NC}  Protected=${GREEN}${STATIC_PROTECTED}${NC}  Safe=${GREEN}${STATIC_SAFE}${NC}"
    fi
    if [[ $((DYNAMIC_PASS + DYNAMIC_FAIL)) -gt 0 ]]; then
        echo -e "  Dynamic: Pass=${GREEN}${DYNAMIC_PASS}${NC}  Fail=${RED}${DYNAMIC_FAIL}${NC}"
    fi
    echo ""
fi
