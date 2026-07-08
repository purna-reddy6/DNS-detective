/// One logical (comment-stripped, parenthesis-continuation-joined) line
/// from a zone file, plus whether its *first physical line* began with
/// whitespace -- which in RFC 1035 master-file syntax means "reuse the
/// previous record's owner name" rather than "no owner name at all".
#[derive(Debug, Clone)]
pub struct LogicalLine {
    pub text: String,
    pub name_omitted: bool,
}

/// Strips `;`-comments (outside quoted strings), joins parenthesized
/// multi-line records into a single logical line, and records whether
/// each logical line's owner name was omitted (leading whitespace).
pub fn preprocess(input: &str) -> Vec<LogicalLine> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut paren_depth: i32 = 0;
    let mut in_quotes = false;
    let mut current_name_omitted = false;
    let mut at_start_of_logical_line = true;

    for raw_line in input.lines() {
        if at_start_of_logical_line {
            current_name_omitted = raw_line.starts_with(' ') || raw_line.starts_with('\t');
        }

        let mut line_buf = String::new();
        let mut chars = raw_line.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    in_quotes = !in_quotes;
                    line_buf.push(c);
                }
                ';' if !in_quotes => break,
                '(' if !in_quotes => {
                    paren_depth += 1;
                    line_buf.push(' ');
                }
                ')' if !in_quotes => {
                    paren_depth = (paren_depth - 1).max(0);
                    line_buf.push(' ');
                }
                _ => line_buf.push(c),
            }
        }

        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(line_buf.trim_end());

        if paren_depth <= 0 {
            if !current.trim().is_empty() {
                lines.push(LogicalLine {
                    text: std::mem::take(&mut current),
                    name_omitted: current_name_omitted,
                });
            } else {
                current.clear();
            }
            at_start_of_logical_line = true;
        } else {
            at_start_of_logical_line = false;
        }
    }

    lines
}

/// Splits a logical line into whitespace-delimited tokens, treating a
/// `"..."` quoted run as a single token (its outer quotes retained, so the
/// parser can distinguish a quoted string from a bareword).
pub fn tokenize(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if c == '"' {
            chars.next();
            let mut s = String::from("\"");
            for ch in chars.by_ref() {
                if ch == '"' {
                    break;
                }
                s.push(ch);
            }
            s.push('"');
            tokens.push(s);
        } else {
            let mut s = String::new();
            while let Some(&ch) = chars.peek() {
                if ch.is_whitespace() {
                    break;
                }
                s.push(ch);
                chars.next();
            }
            tokens.push(s);
        }
    }
    tokens
}

pub fn unquote(tok: &str) -> &str {
    tok.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(tok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_parenthesized_continuation() {
        let input = "example.com. IN SOA ns1.example.com. admin.example.com. (\n  2024010100\n  3600\n  900\n  604800\n  3600 )";
        let lines = preprocess(input);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].text.contains("2024010100"));
        assert!(lines[0].text.contains("604800"));
    }

    #[test]
    fn strips_comments_outside_quotes() {
        let input = "www IN A 10.0.0.1 ; this is a comment\ntxt IN TXT \"has ; inside quotes\"";
        let lines = preprocess(input);
        assert_eq!(lines.len(), 2);
        assert!(!lines[0].text.contains("comment"));
        assert!(lines[1].text.contains("has ; inside quotes"));
    }

    #[test]
    fn detects_omitted_owner_name_from_leading_whitespace() {
        let input = "www IN A 10.0.0.1\n  IN A 10.0.0.2";
        let lines = preprocess(input);
        assert!(!lines[0].name_omitted);
        assert!(lines[1].name_omitted);
    }
}
