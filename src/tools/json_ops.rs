use crate::errors::{ErrorCode, SurgicalError, SurgicalResult};
use crate::pathguard::PathGuard;
use serde_json::json;
use serde_json_path::JsonPath;
use std::fs;

/// Query a JSON file using JSONPath (RFC 9535).
pub fn json_query(
    path_guard: &PathGuard,
    path: &str,
    query: &str,
) -> SurgicalResult<serde_json::Value> {
    let canonical = path_guard.validate(path)?;
    path_guard.check_size(&canonical)?;

    let content =
        fs::read_to_string(&canonical).map_err(|e| SurgicalError::io_error(&e, "Read failed"))?;

    let json_value: serde_json::Value = serde_json::from_str(&content).map_err(|e| {
        SurgicalError::new(
            ErrorCode::InternalError,
            format!("Invalid JSON: {}", e),
            "Ensure the file contains valid JSON.",
        )
    })?;

    let json_path = JsonPath::parse(query).map_err(|e| {
        SurgicalError::new(
            ErrorCode::JsonPathInvalid,
            format!("Invalid JSONPath '{}': {}", query, e),
            "Check JSONPath syntax (RFC 9535). Example: $.store.book[0].title",
        )
    })?;

    let node_list = json_path.query(&json_value);
    let results: Vec<serde_json::Value> = node_list
        .all()
        .iter()
        .map(|node| {
            json!({
                "value": *node,
            })
        })
        .collect();

    let count = results.len();

    if count == 0 {
        return Err(SurgicalError::new(
            ErrorCode::JsonPathNoMatch,
            format!("JSONPath '{}' matched no nodes.", query),
            "Verify the path exists in the JSON structure. Use $.* to explore top-level keys.",
        ));
    }

    Ok(json!({
        "results": results,
        "count": count,
    }))
}

/// Mutate a JSON file at specific JSONPath locations.
pub fn json_mutate(
    path_guard: &PathGuard,
    path: &str,
    operations: Vec<serde_json::Value>,
) -> SurgicalResult<serde_json::Value> {
    let canonical = path_guard.validate(path)?;
    path_guard.check_size(&canonical)?;

    let content =
        fs::read_to_string(&canonical).map_err(|e| SurgicalError::io_error(&e, "Read failed"))?;

    let mut json_value: serde_json::Value = serde_json::from_str(&content).map_err(|e| {
        SurgicalError::new(
            ErrorCode::InternalError,
            format!("Invalid JSON: {}", e),
            "Ensure the file contains valid JSON.",
        )
    })?;

    let mut mutations: Vec<serde_json::Value> = Vec::new();
    let mut ops_applied = 0u32;

    for op_def in &operations {
        let op = op_def["op"].as_str().unwrap_or("unknown");
        // A `query` that is left out, is no text or is blank names no place. It
        // is never read as `$`: a `set` would replace the whole document.
        let sent = op_def["query"].as_str();
        let query = sent.unwrap_or("");

        // `set`, `insert` and `append` need a `value`. A `value` that is left out is
        // a mistake (the tool list names it only in the parameter's description, so
        // a client that sends only the fields it can see leaves it out), and writing
        // `null` for it would report success for something nobody asked for. A
        // `value` that is given as `null` is a value and is written.
        let value = op_def.get("value").cloned();
        let result = match (op, value) {
            ("set" | "delete" | "insert" | "append", _) if query.trim().is_empty() => {
                Err("query is required (use \"$\" to mean the whole document).".to_string())
            }
            ("set", Some(value)) => apply_set(&mut json_value, query, value),
            ("delete", _) => apply_delete(&mut json_value, query),
            ("insert", Some(value)) => {
                let index = op_def["index"].as_u64().map(|i| i as usize);
                apply_array_insert(&mut json_value, query, value, index)
            }
            ("append", Some(value)) => apply_array_append(&mut json_value, query, value),
            ("set" | "insert" | "append", None) => Err(format!(
                "value is required for {op} (to write null, send \"value\": null)."
            )),
            _ => Err(format!("Unknown operation: {}", op)),
        };

        match result {
            Ok(()) => {
                ops_applied += 1;
                mutations.push(json!({
                    "op": op,
                    "query": query,
                    "success": true,
                }));
            }
            Err(e) => {
                mutations.push(json!({
                    "op": op,
                    "query": query,
                    "success": false,
                    "error": e,
                }));
            }
        }
    }

    // Write back with pretty printing (2-space indent)
    let output = serde_json::to_string_pretty(&json_value).map_err(|e| {
        SurgicalError::new(
            ErrorCode::InternalError,
            format!("JSON serialization failed: {}", e),
            "Internal error.",
        )
    })?;

    super::atomic_write(&canonical, output.as_bytes())?;

    Ok(json!({
        "operations_applied": ops_applied,
        "mutations": mutations,
    }))
}

/// Navigate a JSON value using path segments and set a value.
fn apply_set(
    root: &mut serde_json::Value,
    query: &str,
    value: serde_json::Value,
) -> Result<(), String> {
    let segments = parse_json_path_segments(query)?;
    if segments.is_empty() {
        *root = value;
        return Ok(());
    }

    let target = navigate_mut(root, &segments[..segments.len() - 1])?;
    let last = &segments[segments.len() - 1];

    match last {
        PathSegment::Key(key) => {
            if let serde_json::Value::Object(map) = target {
                map.insert(key.clone(), value);
                Ok(())
            } else {
                Err(format!("Cannot set key '{}' on non-object.", key))
            }
        }
        PathSegment::Index(idx) => {
            if let serde_json::Value::Array(arr) = target {
                if *idx < arr.len() {
                    arr[*idx] = value;
                    Ok(())
                } else {
                    Err(format!(
                        "Index {} out of bounds (array has {} elements).",
                        idx,
                        arr.len()
                    ))
                }
            } else {
                Err("Cannot index into non-array.".into())
            }
        }
    }
}

fn apply_delete(root: &mut serde_json::Value, query: &str) -> Result<(), String> {
    let segments = parse_json_path_segments(query)?;
    if segments.is_empty() {
        return Err("Cannot delete root.".into());
    }

    let target = navigate_mut(root, &segments[..segments.len() - 1])?;
    let last = &segments[segments.len() - 1];

    match last {
        PathSegment::Key(key) => {
            if let serde_json::Value::Object(map) = target {
                map.remove(key)
                    .ok_or_else(|| format!("Key '{}' not found.", key))?;
                Ok(())
            } else {
                Err("Cannot delete key from non-object.".into())
            }
        }
        PathSegment::Index(idx) => {
            if let serde_json::Value::Array(arr) = target {
                if *idx < arr.len() {
                    arr.remove(*idx);
                    Ok(())
                } else {
                    Err(format!("Index {} out of bounds.", idx))
                }
            } else {
                Err("Cannot delete index from non-array.".into())
            }
        }
    }
}

fn apply_array_insert(
    root: &mut serde_json::Value,
    query: &str,
    value: serde_json::Value,
    index: Option<usize>,
) -> Result<(), String> {
    let segments = parse_json_path_segments(query)?;
    let target = navigate_mut(root, &segments)?;

    if let serde_json::Value::Array(arr) = target {
        let idx = index.unwrap_or(0).min(arr.len());
        arr.insert(idx, value);
        Ok(())
    } else {
        Err("Target is not an array.".into())
    }
}

fn apply_array_append(
    root: &mut serde_json::Value,
    query: &str,
    value: serde_json::Value,
) -> Result<(), String> {
    let segments = parse_json_path_segments(query)?;
    let target = navigate_mut(root, &segments)?;

    if let serde_json::Value::Array(arr) = target {
        arr.push(value);
        Ok(())
    } else {
        Err("Target is not an array.".into())
    }
}

#[derive(Debug)]
enum PathSegment {
    Key(String),
    Index(usize),
}

/// Parse a JSONPath-like string into segments.
/// Supports: $.key1.key2[0].key3
fn parse_json_path_segments(query: &str) -> Result<Vec<PathSegment>, String> {
    let query = query.trim();
    if query == "$" {
        return Ok(vec![]);
    }
    if has_two_dots_outside_brackets(query) {
        return Err(
            "This path is not supported: \"..\" (every level) is not read by this tool. \
                    Name each step, such as $.items[0].name."
                .into(),
        );
    }

    let stripped = query.strip_prefix('$').unwrap_or(query);
    let stripped = stripped.strip_prefix('.').unwrap_or(stripped);

    let mut segments = Vec::new();
    let mut current = String::new();

    let chars: Vec<char> = stripped.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        match chars[i] {
            '.' => {
                if !current.is_empty() {
                    segments.push(PathSegment::Key(current.clone()));
                    current.clear();
                }
            }
            '[' => {
                if !current.is_empty() {
                    segments.push(PathSegment::Key(current.clone()));
                    current.clear();
                }
                // Parse index
                i += 1;
                let mut idx_str = String::new();
                while i < chars.len() && chars[i] != ']' {
                    idx_str.push(chars[i]);
                    i += 1;
                }
                // Remove quotes if present (for ['key'] notation)
                let idx_str = idx_str.trim_matches(|c: char| c == '\'' || c == '"');
                if let Ok(idx) = idx_str.parse::<usize>() {
                    segments.push(PathSegment::Index(idx));
                } else {
                    segments.push(PathSegment::Key(idx_str.to_string()));
                }
            }
            _ => {
                current.push(chars[i]);
            }
        }
        i += 1;
    }

    if !current.is_empty() {
        segments.push(PathSegment::Key(current));
    }

    // Only `$` alone means the whole document, not `.` or `$.`.
    if segments.is_empty() {
        return Err("This path is not supported: it names no step. \
                    Name each step, such as $.items[0].name."
            .into());
    }

    Ok(segments)
}

/// Whether two dots follow each other outside brackets. A bracket ends at the
/// first `]`, as `parse_json_path_segments` reads it.
fn has_two_dots_outside_brackets(query: &str) -> bool {
    let mut in_brackets = false;
    let mut after_dot = false;
    for c in query.chars() {
        if in_brackets {
            in_brackets = c != ']';
            continue;
        }
        if c == '.' && after_dot {
            return true;
        }
        after_dot = c == '.';
        in_brackets = c == '[';
    }
    false
}

fn navigate_mut<'a>(
    root: &'a mut serde_json::Value,
    segments: &[PathSegment],
) -> Result<&'a mut serde_json::Value, String> {
    let mut current = root;
    for segment in segments {
        match segment {
            PathSegment::Key(key) => {
                current = current
                    .get_mut(key)
                    .ok_or_else(|| format!("Key '{}' not found.", key))?;
            }
            PathSegment::Index(idx) => {
                current = current
                    .get_mut(*idx)
                    .ok_or_else(|| format!("Index {} out of bounds.", idx))?;
            }
        }
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_guard() -> PathGuard {
        PathGuard::new(
            &[std::env::temp_dir().to_string_lossy().to_string()],
            false,
            5_242_880,
        )
        .unwrap()
    }

    #[test]
    fn test_json_query() {
        let guard = test_guard();
        let path = std::env::temp_dir().join("surgicalfs_json_query.json");
        let data = json!({"name": "test", "items": [1, 2, 3]});
        fs::write(&path, serde_json::to_string_pretty(&data).unwrap()).unwrap();

        let result = json_query(&guard, &path.to_string_lossy(), "$.name").unwrap();
        assert_eq!(result["count"], 1);
        assert_eq!(result["results"][0]["value"], "test");

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_json_mutate_set() {
        let guard = test_guard();
        let path = std::env::temp_dir().join("surgicalfs_json_mutate.json");
        let data = json!({"name": "old", "count": 1});
        fs::write(&path, serde_json::to_string_pretty(&data).unwrap()).unwrap();

        let ops = vec![json!({"op": "set", "query": "$.name", "value": "new"})];
        let result = json_mutate(&guard, &path.to_string_lossy(), ops).unwrap();
        assert_eq!(result["operations_applied"], 1);

        let content = fs::read_to_string(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!(parsed["name"], "new");

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_json_mutate_delete() {
        let guard = test_guard();
        let path = std::env::temp_dir().join("surgicalfs_json_delete.json");
        let data = json!({"keep": true, "remove": false});
        fs::write(&path, serde_json::to_string_pretty(&data).unwrap()).unwrap();

        let ops = vec![json!({"op": "delete", "query": "$.remove"})];
        let result = json_mutate(&guard, &path.to_string_lossy(), ops).unwrap();
        assert_eq!(result["operations_applied"], 1);

        let content = fs::read_to_string(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert!(parsed.get("remove").is_none());

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_json_mutate_array_append() {
        let guard = test_guard();
        let path = std::env::temp_dir().join("surgicalfs_json_append.json");
        let data = json!({"items": [1, 2]});
        fs::write(&path, serde_json::to_string_pretty(&data).unwrap()).unwrap();

        let ops = vec![json!({"op": "append", "query": "$.items", "value": 3})];
        let result = json_mutate(&guard, &path.to_string_lossy(), ops).unwrap();
        assert_eq!(result["operations_applied"], 1);

        let content = fs::read_to_string(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!(parsed["items"].as_array().unwrap().len(), 3);

        fs::remove_file(&path).ok();
    }

    /// `set`, `insert` and `append` need a `value`. Without the key the operation is
    /// refused and nothing is changed; a `value` that is given as `null` still
    /// writes `null`.
    #[test]
    fn a_missing_value_is_refused_and_null_is_still_a_value() {
        let guard = test_guard();
        let path = std::env::temp_dir().join(format!(
            "surgicalfs_json_value_required_{}.json",
            std::process::id()
        ));
        // Already in the form the tool writes, so that "unchanged" is byte for byte.
        let original =
            serde_json::to_string_pretty(&json!({"a": 1, "list": [1, 2], "o": {"k": "v"}}))
                .unwrap();
        for (op, query) in [
            ("set", "$.a"),
            ("set", "$.o.k"),
            ("insert", "$.list"),
            ("append", "$.list"),
        ] {
            fs::write(&path, &original).unwrap();
            // The first operation is refused; the second, a good one, still applies.
            let ops = vec![
                json!({"op": op, "query": query}),
                json!({"op": "set", "query": "$.o.k", "value": "w"}),
            ];
            let result = json_mutate(&guard, &path.to_string_lossy(), ops).unwrap();
            assert_eq!(result["operations_applied"], 1, "{op} {query}");
            assert_eq!(result["mutations"][0]["success"], false, "{op} {query}");
            let words = result["mutations"][0]["error"].as_str().unwrap();
            assert!(words.contains("value is required"), "{op} {query}: {words}");
            assert!(words.contains(op), "{op} {query}: {words}");
            assert_eq!(result["mutations"][1]["success"], true);
            let after: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
            assert_eq!(
                after,
                json!({"a": 1, "list": [1, 2], "o": {"k": "w"}}),
                "{op} {query}"
            );

            // Alone: nothing applied, and the file is as it was, byte for byte.
            fs::write(&path, &original).unwrap();
            let result = json_mutate(
                &guard,
                &path.to_string_lossy(),
                vec![json!({"op": op, "query": query})],
            )
            .unwrap();
            assert_eq!(result["operations_applied"], 0, "{op} {query}");
            assert_eq!(result["mutations"][0]["success"], false);
            assert_eq!(fs::read_to_string(&path).unwrap(), original, "{op} {query}");
        }

        // Without a query, a `set` would replace the whole document: refused too.
        fs::write(&path, &original).unwrap();
        let result =
            json_mutate(&guard, &path.to_string_lossy(), vec![json!({"op": "set"})]).unwrap();
        assert_eq!(result["operations_applied"], 0);
        assert_eq!(fs::read_to_string(&path).unwrap(), original);

        // `null` given as the value is a value.
        let cases = [
            (
                json!({"op": "set", "query": "$.a", "value": null}),
                json!({"a": null, "list": [1, 2], "o": {"k": "v"}}),
            ),
            (
                json!({"op": "insert", "query": "$.list", "value": null, "index": 1}),
                json!({"a": 1, "list": [1, null, 2], "o": {"k": "v"}}),
            ),
            (
                json!({"op": "append", "query": "$.list", "value": null}),
                json!({"a": 1, "list": [1, 2, null], "o": {"k": "v"}}),
            ),
            // The other values are written as given, a falsy one included.
            (
                json!({"op": "set", "query": "$.a", "value": false}),
                json!({"a": false, "list": [1, 2], "o": {"k": "v"}}),
            ),
            (
                json!({"op": "set", "query": "$.a", "value": 0}),
                json!({"a": 0, "list": [1, 2], "o": {"k": "v"}}),
            ),
            (
                json!({"op": "set", "query": "$.a", "value": ""}),
                json!({"a": "", "list": [1, 2], "o": {"k": "v"}}),
            ),
        ];
        for (op, expected) in cases {
            fs::write(&path, &original).unwrap();
            let result = json_mutate(&guard, &path.to_string_lossy(), vec![op.clone()]).unwrap();
            assert_eq!(result["operations_applied"], 1, "{op}");
            assert_eq!(result["mutations"][0]["success"], true, "{op}");
            let after: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
            assert_eq!(after, expected, "{op}");
        }
        // `delete` has no value and still works.
        fs::write(&path, &original).unwrap();
        let result = json_mutate(
            &guard,
            &path.to_string_lossy(),
            vec![json!({"op": "delete", "query": "$.a"})],
        )
        .unwrap();
        assert_eq!(result["operations_applied"], 1);
        fs::remove_file(&path).ok();
    }

    const NEEDS_QUERY: &str = "query is required (use \"$\" to mean the whole document).";
    const NO_EVERY_LEVEL: &str = "This path is not supported: \"..\" (every level) is not read by this tool. Name each step, such as $.items[0].name.";
    const NO_STEP: &str =
        "This path is not supported: it names no step. Name each step, such as $.items[0].name.";

    /// Writes `doc` to a file named after `name` (in the form the tool writes, so
    /// that "unchanged" can be checked byte for byte), runs the operations, and
    /// returns the reply, the text the file held before and the text it holds now.
    fn run_on(
        name: &str,
        doc: &serde_json::Value,
        ops: Vec<serde_json::Value>,
    ) -> (serde_json::Value, String, String) {
        let path = std::env::temp_dir().join(format!(
            "surgicalfs_json_{}_{}.json",
            name,
            std::process::id()
        ));
        let before = serde_json::to_string_pretty(doc).unwrap();
        fs::write(&path, &before).unwrap();
        let result = json_mutate(&test_guard(), &path.to_string_lossy(), ops).unwrap();
        let after = fs::read_to_string(&path).unwrap();
        fs::remove_file(&path).ok();
        (result, before, after)
    }

    fn operation(op: &str, query: serde_json::Value) -> serde_json::Value {
        let mut def = json!({"op": op, "query": query});
        if op != "delete" {
            def["value"] = json!(7);
        }
        def
    }

    fn assert_refused(name: &str, doc: &serde_json::Value, def: serde_json::Value, words: &str) {
        let sent = def["query"].as_str().unwrap_or("").to_string();
        let (result, before, after) = run_on(name, doc, vec![def.clone()]);
        assert_eq!(result["operations_applied"], 0, "{def}");
        assert_eq!(result["mutations"][0]["success"], false, "{def}");
        assert_eq!(result["mutations"][0]["error"], words, "{def}");
        assert_eq!(result["mutations"][0]["query"], sent.as_str(), "{def}");
        assert_eq!(after, before, "{def}");
    }

    /// An operation that names no path does not mean the whole document.
    #[test]
    fn an_operation_with_no_query_is_refused() {
        let doc = json!({"a": 1, "list": [1, 2]});
        for op in ["set", "delete", "insert", "append"] {
            let mut left_out = operation(op, json!(null));
            left_out.as_object_mut().unwrap().remove("query");
            assert_refused("noquery", &doc, left_out, NEEDS_QUERY);
            for query in [json!(null), json!(""), json!("  "), json!(5)] {
                assert_refused("noquery", &doc, operation(op, query), NEEDS_QUERY);
            }
        }
        // The same for a list at the top, which `insert` and `append` with no
        // query used to change.
        let list = json!([1, 2]);
        for op in ["insert", "append"] {
            assert_refused("noquery_list", &list, operation(op, json!("")), NEEDS_QUERY);
        }
    }

    /// `..` is not read as `.`: `$..price` is not the top-level `price`.
    #[test]
    fn a_path_with_two_dots_is_refused() {
        let doc = json!({
            "price": [1], "a": {"b": [[2]]}, "store": {"price": 5}, "items": [{"price": 5}]
        });
        for op in ["set", "delete", "insert", "append"] {
            for query in [
                "$..price",
                "a..b",
                "$.a..b[0]",
                "..price",
                "$...price",
                "$..['price']",
                "$['a']..b",
                "  $..price  ",
                "$.a..",
                "..",
            ] {
                assert_refused("dotdot", &doc, operation(op, json!(query)), NO_EVERY_LEVEL);
            }
        }
    }

    /// Two dots inside brackets are part of a key.
    #[test]
    fn two_dots_inside_brackets_are_a_key() {
        let doc = json!({"a..b": 1, "o": {"..": [1]}});
        let (result, _, after) = run_on(
            "dotkey",
            &doc,
            vec![
                json!({"op": "set", "query": "$['a..b']", "value": 2}),
                json!({"op": "append", "query": "$.o[\"..\"]", "value": 2}),
            ],
        );
        assert_eq!(result["operations_applied"], 2, "{result}");
        let after: serde_json::Value = serde_json::from_str(&after).unwrap();
        assert_eq!(after, json!({"a..b": 2, "o": {"..": [1, 2]}}));
    }

    /// `.` and `$.` name no step: they used to mean the whole document.
    #[test]
    fn a_path_that_names_no_step_is_refused() {
        let doc = json!({"a": 1});
        let list = json!([1, 2]);
        for query in [".", "$.", " $. "] {
            for op in ["set", "delete", "insert", "append"] {
                assert_refused("nostep", &doc, operation(op, json!(query)), NO_STEP);
                assert_refused("nostep_list", &list, operation(op, json!(query)), NO_STEP);
            }
        }
    }

    /// What was read before is still read: `$` alone is the whole document, and
    /// the other forms name what they named.
    #[test]
    fn the_other_paths_are_read_as_before() {
        let doc = json!({"a": {"b": 1}, "k": 2, "list": [1, 2]});
        for query in ["$", " $ "] {
            let (result, _, after) = run_on(
                "root",
                &doc,
                vec![json!({"op": "set", "query": query, "value": 1})],
            );
            assert_eq!(result["operations_applied"], 1, "{query}");
            assert_eq!(after, "1", "{query}");
        }
        // `insert` puts the value at position 0 when no position is given.
        for (op, list) in [("insert", json!([2, 1])), ("append", json!([1, 2]))] {
            let (result, _, after) = run_on(
                "root_list",
                &json!([1]),
                vec![json!({"op": op, "query": "$", "value": 2})],
            );
            assert_eq!(result["operations_applied"], 1, "{op}");
            let after: serde_json::Value = serde_json::from_str(&after).unwrap();
            assert_eq!(after, list, "{op}");
        }
        // `delete` of the whole document stays refused, with its own words.
        assert_refused(
            "root_delete",
            &doc,
            json!({"op": "delete", "query": "$"}),
            "Cannot delete root.",
        );

        for (query, expected) in [
            ("a.b", json!({"a": {"b": 9}, "k": 2, "list": [1, 2]})),
            ("$.a.", json!({"a": 9, "k": 2, "list": [1, 2]})),
            ("$['k']", json!({"a": {"b": 1}, "k": 9, "list": [1, 2]})),
            ("$.list[1]", json!({"a": {"b": 1}, "k": 2, "list": [1, 9]})),
            ("$.list.[0]", json!({"a": {"b": 1}, "k": 2, "list": [9, 2]})),
        ] {
            let (result, _, after) = run_on(
                "as_before",
                &doc,
                vec![json!({"op": "set", "query": query, "value": 9})],
            );
            assert_eq!(result["operations_applied"], 1, "{query}: {result}");
            assert_eq!(result["mutations"][0]["query"], query);
            let after: serde_json::Value = serde_json::from_str(&after).unwrap();
            assert_eq!(after, expected, "{query}");
        }
    }

    /// An operation that is unknown or missing is told so, whatever its `query`.
    #[test]
    fn an_unknown_operation_is_named_whatever_its_query() {
        let doc = json!({"a": 1});
        for (op, named) in [(Some("replace"), "replace"), (None, "unknown")] {
            for query in [None, Some(""), Some("$.a"), Some("$..a"), Some(".")] {
                let mut def = json!({"value": 2});
                if let Some(op) = op {
                    def["op"] = json!(op);
                }
                if let Some(query) = query {
                    def["query"] = json!(query);
                }
                assert_refused(
                    "unknown_op",
                    &doc,
                    def,
                    &format!("Unknown operation: {named}"),
                );
            }
        }
    }

    /// A refused operation does not stop the others of the same call.
    #[test]
    fn a_refused_operation_leaves_the_others_applied() {
        let (result, _, after) = run_on(
            "mixed",
            &json!({"price": 3, "n": 1}),
            vec![
                json!({"op": "set", "query": "$..price", "value": 0}),
                json!({"op": "set", "query": "$.n", "value": 2}),
                json!({"op": "set", "value": 0}),
            ],
        );
        assert_eq!(result["operations_applied"], 1);
        assert_eq!(result["mutations"][0]["success"], false);
        assert_eq!(result["mutations"][1]["success"], true);
        assert_eq!(result["mutations"][2]["success"], false);
        let after: serde_json::Value = serde_json::from_str(&after).unwrap();
        assert_eq!(after, json!({"price": 3, "n": 2}));
    }

    #[test]
    fn test_parse_json_path_segments() {
        let segments = parse_json_path_segments("$.store.book[0].title").unwrap();
        assert_eq!(segments.len(), 4);
        if let PathSegment::Key(k) = &segments[0] {
            assert_eq!(k, "store");
        }
        if let PathSegment::Key(k) = &segments[1] {
            assert_eq!(k, "book");
        }
        if let PathSegment::Index(i) = &segments[2] {
            assert_eq!(*i, 0);
        }
        if let PathSegment::Key(k) = &segments[3] {
            assert_eq!(k, "title");
        }
    }
}
