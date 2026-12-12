/// Unified-diff helpers.
///
/// A hunk only applies if the context lines are byte-identical to the file
/// content and the hunk header counts are consistent. `git apply` is strict:
/// it also expects trailing context after an insertion, so every hunk produced
/// here carries up to three context lines before and after the change, exactly
/// like `git diff` does.
///
/// Context window size (like `git diff` default).
const CTX: usize = 3;

fn lines_of(source: &str) -> Vec<&str> {
    source.lines().collect()
}

/// Lines `[start ..=end]` (1-based, inclusive) as owned strings.
fn slice(lines: &[&str], start: usize, end: usize) -> Vec<String> {
    let mut out = Vec::new();
    let end = end.min(lines.len());
    let mut i = start.max(1);
    while i <= end {
        out.push(lines[i - 1].to_string());
        i += 1;
    }
    out
}

/// Leading whitespace of a source line.
fn indent_of(line: &str) -> String {
    line.chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect()
}

/// Re-indent generated lines relative to the anchor line.
///
/// Generated snippets carry a four-space base indent; the anchor line holds
/// the real nesting level. Without this the suggested fix lands at the wrong
/// indentation and no longer compiles.
fn reindent(added: &[String], anchor: &str, depth: usize) -> Vec<String> {
    if added.is_empty() {
        return Vec::new();
    }
    let base = indent_of(anchor).len();
    let extra = depth * 4;
    // Minimum indentation inside the generated block defines its own baseline;
    // deeper lines keep their relative offset.
    let min_own = added.iter().map(|a| indent_of(a).len()).min().unwrap_or(0);
    let mut out = Vec::with_capacity(added.len());
    for a in added {
        let own = indent_of(a).len();
        let body = &a[own..];
        let rel = own.saturating_sub(min_own);
        out.push(format!("{}{}{}", " ".repeat(base + extra + rel), body, ""));
    }
    out
}

fn render_hunk(
    file: &str,
    old_start: usize,
    before: &[String],
    removed: &[String],
    added: &[String],
    after: &[String],
) -> String {
    let old_count = before.len() + removed.len() + after.len();
    let new_count = before.len() + added.len() + after.len();
    let mut s = format!(
        "--- a/{file}\n+++ b/{file}\n@@ -{old_start},{old_count} +{old_start},{new_count} @@\n"
    );
    for l in before {
        s.push(' ');
        s.push_str(l);
        s.push('\n');
    }
    for l in removed {
        s.push('-');
        s.push_str(l);
        s.push('\n');
    }
    for l in added {
        s.push('+');
        s.push_str(l);
        s.push('\n');
    }
    for l in after {
        s.push(' ');
        s.push_str(l);
        s.push('\n');
    }
    s
}

/// Insert `added` lines *after* `line` (1-based), `depth` indentation levels
/// deeper than the anchor line.
pub fn diff_insert_after(
    file: &str,
    source: &str,
    line: usize,
    added: &[String],
    depth: usize,
) -> String {
    let lines = lines_of(source);
    if line == 0 || line > lines.len() {
        return diff_append(file, source, added);
    }
    let start = line.saturating_sub(CTX).max(1);
    let before = slice(&lines, start, line); // context up to and including anchor
    let after = slice(&lines, line + 1, line + CTX);
    let anchor = lines[line - 1].to_string();
    let added = reindent(added, &anchor, depth);
    render_hunk(file, start, &before, &[], &added, &after)
}

/// Insert `added` lines *before* `line` (1-based), `depth` indentation levels
/// deeper than the anchor line.
pub fn diff_insert_before(
    file: &str,
    source: &str,
    line: usize,
    added: &[String],
    depth: usize,
) -> String {
    let lines = lines_of(source);
    if line == 0 || line > lines.len() {
        return diff_append(file, source, added);
    }
    let start = line.saturating_sub(CTX).max(1);
    let before = slice(&lines, start, line - 1);
    let after = slice(&lines, line, line + CTX - 1);
    let anchor = lines[line - 1].to_string();
    let added = reindent(added, &anchor, depth);
    render_hunk(file, start, &before, &[], &added, &after)
}

/// Replace the line at `line` (1-based) with `new_lines`.
pub fn diff_replace(file: &str, source: &str, line: usize, new_lines: &[String]) -> String {
    let lines = lines_of(source);
    if line == 0 || line > lines.len() {
        return diff_append(file, source, new_lines);
    }
    let start = line.saturating_sub(CTX).max(1);
    let before = slice(&lines, start, line - 1);
    let removed = slice(&lines, line, line);
    let after = slice(&lines, line + 1, line + CTX);
    render_hunk(file, start, &before, &removed, new_lines, &after)
}

/// Append `added` lines at the end of a file (e.g. a Cargo.toml profile table).
pub fn diff_append(file: &str, source: &str, added: &[String]) -> String {
    let lines = lines_of(source);
    let total = lines.len().max(1);
    let start = total.saturating_sub(CTX).max(1);
    let mut s = format!(
        "--- a/{file}\n+++ b/{file}\n@@ -{start},{} +{start},{} @@\n",
        total - start + 1,
        total - start + 1 + added.len()
    );
    for i in start..=total {
        if i >= 1 && i <= lines.len() {
            s.push(' ');
            s.push_str(lines[i - 1]);
            s.push('\n');
        }
    }
    for a in added {
        s.push('+');
        s.push_str(a);
        s.push('\n');
    }
    s
}

/// Move the line at `from_line` to just before `to_line` (1-based).
///
/// Used by SOR-006 (Checks-Effects-Interactions): the storage write must
/// happen before the external call, not after it. Emitted as ONE hunk that
/// rewrites the whole region, so the diff stays applicable.
pub fn diff_move(file: &str, source: &str, from_line: usize, to_line: usize) -> String {
    let lines = lines_of(source);
    if from_line == 0
        || from_line > lines.len()
        || to_line == 0
        || to_line > lines.len()
        || from_line == to_line
    {
        return diff_replace(file, source, from_line, &[]);
    }
    let (lo, hi) = if to_line < from_line {
        (to_line, from_line)
    } else {
        (from_line, to_line)
    };
    let moved = lines[from_line - 1].to_string();

    // New content of the region: the moved line first, then everything that
    // was in the region except its original position.
    let mut new_block: Vec<String> = Vec::new();
    new_block.push(moved.clone());
    for i in lo..=hi {
        if i != from_line {
            new_block.push(lines[i - 1].to_string());
        }
    }

    let start = lo.saturating_sub(CTX).max(1);
    let before = slice(&lines, start, lo - 1);
    let removed = slice(&lines, lo, hi);
    let after = slice(&lines, hi + 1, hi + CTX);
    render_hunk(file, start, &before, &removed, &new_block, &after)
}
