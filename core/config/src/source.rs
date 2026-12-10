//! The YAML text of each project, as written in the configuration file.
//!
//! The admin panel shows YAML-configured projects read-only. To show them as the
//! operator wrote them (layout and comments included), each project's block is cut
//! out of the file text by indentation. The cut is checked by parsing it back: if it
//! does not describe the same value as the parsed document (unusual layouts, flow
//! style, anchors), the project is re-serialised from the parsed value instead.
//!
//! The configuration only names environment variables for secrets (`*_env`), so a
//! project's YAML holds no secret values.

use std::collections::BTreeMap;

use serde_yaml_ng::{Mapping, Value};

/// Returns `project name -> YAML text` for every project under the top-level
/// `projects:` key. Each text is a one-key document `name: ...` without indentation.
/// Returns an empty map if `text` is not valid YAML or has no `projects` mapping.
pub fn project_sources(text: &str) -> BTreeMap<String, String> {
    let Ok(doc) = serde_yaml_ng::from_str::<Value>(text) else {
        return BTreeMap::new();
    };
    let Some(projects) = doc.get("projects").and_then(Value::as_mapping) else {
        return BTreeMap::new();
    };
    let raw = raw_blocks(text);

    let mut out = BTreeMap::new();
    for (key, value) in projects {
        let Some(name) = key.as_str() else { continue };
        let mut expected = Mapping::new();
        expected.insert(key.clone(), value.clone());
        let expected = Value::Mapping(expected);

        let from_file = raw.get(name).filter(|block| {
            serde_yaml_ng::from_str::<Value>(block).is_ok_and(|parsed| parsed == expected)
        });
        let yaml = match from_file {
            Some(block) => block.clone(),
            None => match serde_yaml_ng::to_string(&expected) {
                Ok(s) => s,
                Err(_) => continue,
            },
        };
        out.insert(name.to_owned(), yaml);
    }
    out
}

/// Cuts the children of the top-level `projects:` key out of `text` by indentation.
/// Comment lines right above a project's key belong to that project.
fn raw_blocks(text: &str) -> BTreeMap<String, String> {
    let lines: Vec<&str> = text.lines().collect();
    let Some(start) = lines
        .iter()
        .position(|l| l.trim_end() == "projects:" || l.starts_with("projects: #"))
    else {
        return BTreeMap::new();
    };

    let indent_of = |l: &str| l.len() - l.trim_start().len();
    let is_blank_or_comment = |l: &str| {
        let t = l.trim_start();
        t.is_empty() || t.starts_with('#')
    };

    // The end of the `projects` mapping: the next non-comment line at column 0.
    let end = lines[start + 1..]
        .iter()
        .position(|l| !is_blank_or_comment(l) && indent_of(l) == 0)
        .map_or(lines.len(), |i| start + 1 + i);
    let body = &lines[start + 1..end];

    let Some(child_indent) = body
        .iter()
        .find(|l| !is_blank_or_comment(l))
        .map(|l| indent_of(l))
    else {
        return BTreeMap::new();
    };
    if child_indent == 0 {
        return BTreeMap::new();
    }

    // Indices (in `body`) of the lines that open a project: `<indent>name:`.
    let key_of = |l: &str| -> Option<String> {
        if indent_of(l) != child_indent || is_blank_or_comment(l) {
            return None;
        }
        let t = l.trim_start();
        let (key, _) = t.split_once(':')?;
        Some(
            key.trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .to_owned(),
        )
    };
    let starts: Vec<(usize, String)> = body
        .iter()
        .enumerate()
        .filter_map(|(i, l)| key_of(l).map(|k| (i, k)))
        .collect();

    let mut out = BTreeMap::new();
    for (n, (first, name)) in starts.iter().enumerate() {
        // Pull in the comment lines directly above the key.
        let mut from = *first;
        while from > 0 && body[from - 1].trim_start().starts_with('#') {
            from -= 1;
        }
        // Stop before the next project's leading comments.
        let mut to = starts.get(n + 1).map_or(body.len(), |(i, _)| *i);
        while to > *first + 1 && is_blank_or_comment(body[to - 1]) {
            to -= 1;
        }
        let block: Vec<&str> = body[from..to]
            .iter()
            .map(|l| l.get(child_indent..).unwrap_or_else(|| l.trim_start()))
            .collect();
        out.insert(name.clone(), format!("{}\n", block.join("\n")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = "\
server:
  listen: 127.0.0.1:8787
projects:
  # The public site.
  web:
    artifact:
      image: ghcr.io/acme/web   # signed in CI
      version_pattern: '^v\\d+$'

  api:
    artifact: { image: ghcr.io/acme/api, version_pattern: '^v\\d+$' }
issuers:
  github:
    url: https://token.actions.githubusercontent.com
";

    #[test]
    fn keeps_layout_and_comments_of_each_project() {
        let src = project_sources(DOC);
        assert_eq!(
            src["web"],
            "# The public site.\nweb:\n  artifact:\n    image: ghcr.io/acme/web   # signed in CI\n    version_pattern: '^v\\d+$'\n"
        );
        assert_eq!(
            src["api"],
            "api:\n  artifact: { image: ghcr.io/acme/api, version_pattern: '^v\\d+$' }\n"
        );
        assert_eq!(src.len(), 2);
    }

    #[test]
    fn falls_back_to_serialising_when_the_cut_does_not_match() {
        // Flow style: there is no indented block to cut, so the parsed value is
        // serialised instead.
        let doc = "projects: {web: {artifact: {image: ghcr.io/acme/web}}}\n";
        let src = project_sources(doc);
        let parsed: Value = serde_yaml_ng::from_str(&src["web"]).expect("valid yaml");
        assert_eq!(
            parsed["web"]["artifact"]["image"].as_str(),
            Some("ghcr.io/acme/web")
        );
    }

    #[test]
    fn invalid_or_missing_projects_give_nothing() {
        assert!(project_sources("projects: [").is_empty());
        assert!(project_sources("server: {}\n").is_empty());
    }
}
