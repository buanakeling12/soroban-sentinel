/// Build a simplified unified-diff suggestion: insert `added` lines after `context` at `line`.
pub fn diff_insert(file: &str, context: &str, line: usize, added: &[String]) -> String {
    let mut s = format!(
        "--- a/{file}\n+++ b/{file}\n@@ -{line},1 +{line},{} @@\n {context}",
        added.len() + 1
    );
    for a in added {
        s.push('\n');
        s.push('+');
        s.push_str(a);
    }
    s
}

/// Build a simplified unified-diff suggestion replacing one line with another.
pub fn diff_replace(file: &str, old_line: &str, line: usize, new_lines: &[String]) -> String {
    let mut s = format!(
        "--- a/{file}\n+++ b/{file}\n@@ -{line},1 +{line},{} @@\n-{old_line}",
        new_lines.len()
    );
    for n in new_lines {
        s.push('\n');
        s.push('+');
        s.push_str(n);
    }
    s
}
