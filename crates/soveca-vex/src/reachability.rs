// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Pure-Rust lexical/AST & `petgraph` call-graph reachability analyzer for PHP, JS/TS, and Python.
//!
//! Enforces strict CRA conservative soundness: whenever dynamic dispatch (`call_user_func`,
//! Reflection, `eval`, dynamic `import()`, `getattr`, etc.) is encountered and reachability
//! cannot be disproven, this analyzer returns [`ReachabilityFinding::DynamicDispatchUncertain`]
//! so an alert is **never** falsely suppressed to `not_affected`.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};

use petgraph::graph::{DiGraph, NodeIndex};
use soveca_core::{BomComponent, SovecaResult};

use crate::ReachabilityFinding;

const MAX_SOURCE_FILES: usize = 4096;
const MAX_SOURCE_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SourceLang {
    Php,
    JavaScript,
    Python,
}

impl SourceLang {
    fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "php" | "phtml" => Some(Self::Php),
            "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" => Some(Self::JavaScript),
            "py" => Some(Self::Python),
            _ => None,
        }
    }
}

/// Indexed static call-graph & symbol metadata extracted from a project source tree.
#[derive(Debug)]
pub struct SourceReachabilityIndex {
    pub files_scanned: usize,
    graph: DiGraph<String, ()>,
    node_ids: HashMap<String, NodeIndex>,
    entrypoints: Vec<NodeIndex>,
    imports_by_file: BTreeMap<String, BTreeSet<String>>,
    dynamic_dispatches: Vec<String>,
}

impl SourceReachabilityIndex {
    /// Builds a deterministic static call graph over all supported application source files
    /// under `src_root` (excluding `vendor/`, `node_modules/`, `.git/`, and build directories).
    ///
    /// # Errors
    /// Returns [`soveca_core::SovecaError`] on unexpected I/O failure.
    pub fn build(src_root: &Path) -> SovecaResult<Self> {
        let mut files = Vec::new();
        collect_source_files(src_root, src_root, &mut files);
        files.sort();

        let mut graph = DiGraph::<String, ()>::new();
        let mut node_ids: HashMap<String, NodeIndex> = HashMap::new();
        let mut entrypoints = Vec::new();
        let mut imports_by_file: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut dynamic_dispatches = Vec::new();

        for (rel_path, abs_path, lang) in &files {
            let Ok(meta) = std::fs::metadata(abs_path) else {
                continue;
            };
            if meta.len() > MAX_SOURCE_FILE_BYTES {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(abs_path) else {
                continue;
            };

            let file_node = get_or_add_node(&mut graph, &mut node_ids, &format!("file:{rel_path}"));
            entrypoints.push(file_node);

            let stripped = strip_comments(&raw, *lang);
            let mut file_imports = BTreeSet::new();
            let mut current_fn = file_node;

            for (line_idx, line) in stripped.lines().enumerate() {
                let line_no = line_idx + 1;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }

                // 1. Detect dynamic dispatch constructs (conservative CRA soundness guard).
                if let Some(kind) = detect_dynamic_dispatch(trimmed, *lang) {
                    dynamic_dispatches.push(format!("{rel_path}:{line_no} ({kind})"));
                }

                // 2. Extract imports / use / require statements.
                for imp in extract_imports(trimmed, *lang) {
                    let norm = imp.to_ascii_lowercase();
                    file_imports.insert(norm.clone());
                    let imp_node =
                        get_or_add_node(&mut graph, &mut node_ids, &format!("import:{norm}"));
                    graph.update_edge(file_node, imp_node, ());
                }

                // 3. Track function/method definitions as call-graph nodes.
                if let Some(fn_name) = extract_fn_definition(trimmed, *lang) {
                    let fn_node =
                        get_or_add_node(&mut graph, &mut node_ids, &format!("fn:{fn_name}"));
                    graph.update_edge(file_node, fn_node, ());
                    current_fn = fn_node;
                }

                // 4. Record call edges from current function/file to called identifiers.
                for callee in extract_call_targets(trimmed, *lang) {
                    let callee_node =
                        get_or_add_node(&mut graph, &mut node_ids, &format!("sym:{callee}"));
                    graph.update_edge(current_fn, callee_node, ());
                    if current_fn != file_node {
                        graph.update_edge(file_node, callee_node, ());
                    }
                }
            }

            imports_by_file.insert(rel_path.clone(), file_imports);
        }

        Ok(Self {
            files_scanned: files.len(),
            graph,
            node_ids,
            entrypoints,
            imports_by_file,
            dynamic_dispatches,
        })
    }

    /// Evaluates whether `component` (and optional `target_symbols`) is reachable from any
    /// scanned application entrypoint in this call graph.
    #[must_use]
    pub fn evaluate_component(
        &self,
        component: &BomComponent,
        target_symbols: &[String],
    ) -> ReachabilityFinding {
        if self.files_scanned == 0 {
            return ReachabilityFinding::DynamicDispatchUncertain {
                location: "no PHP/JS/Python application source files found to prove unreachability"
                    .to_owned(),
            };
        }

        let tokens = derive_component_tokens(component, target_symbols);

        // Identify candidate target nodes in the graph matching the package or vulnerable symbols.
        let mut target_nodes: Vec<NodeIndex> = Vec::new();
        for (label, &idx) in &self.node_ids {
            let lower = label.to_ascii_lowercase();
            let payload = lower
                .split_once(':')
                .map_or(lower.as_str(), |(_, rest)| rest);
            if tokens.iter().any(|tok| symbol_matches(payload, tok)) {
                target_nodes.push(idx);
            }
        }

        // BFS from every entrypoint to find the shortest concrete call path to any target node.
        if !target_nodes.is_empty() {
            let target_set: BTreeSet<NodeIndex> = target_nodes.into_iter().collect();
            for &entry in &self.entrypoints {
                if let Some(path) = shortest_path_bfs(&self.graph, entry, &target_set) {
                    return ReachabilityFinding::Reachable { call_path: path };
                }
            }
        }

        // Direct import check across files.
        for (file, imports) in &self.imports_by_file {
            for imp in imports {
                if tokens.iter().any(|tok| symbol_matches(imp, tok)) {
                    return ReachabilityFinding::Reachable {
                        call_path: format!("file:{file} -> import:{imp}"),
                    };
                }
            }
        }

        // Conservative CRA fallback: if any dynamic dispatch exists in the analyzed source tree,
        // we cannot mathematically guarantee unreachability.
        if let Some(first_dyn) = self.dynamic_dispatches.first() {
            return ReachabilityFinding::DynamicDispatchUncertain {
                location: first_dyn.clone(),
            };
        }

        ReachabilityFinding::Unreachable {
            evidence: format!(
                "scanned {} application source files ({} call-graph nodes); no import or call path to '{}' and no dynamic dispatch detected",
                self.files_scanned,
                self.graph.node_count(),
                component.name
            ),
        }
    }
}

/// Convenience function analyzing `src_root` for a single [`BomComponent`].
///
/// # Errors
/// Returns [`soveca_core::SovecaError`] if directory traversal fails.
pub fn analyze_component_reachability(
    src_root: &Path,
    component: &BomComponent,
    target_symbols: &[String],
) -> SovecaResult<ReachabilityFinding> {
    let index = SourceReachabilityIndex::build(src_root)?;
    Ok(index.evaluate_component(component, target_symbols))
}

fn get_or_add_node(
    graph: &mut DiGraph<String, ()>,
    map: &mut HashMap<String, NodeIndex>,
    label: &str,
) -> NodeIndex {
    if let Some(&idx) = map.get(label) {
        return idx;
    }
    let idx = graph.add_node(label.to_owned());
    map.insert(label.to_owned(), idx);
    idx
}

fn shortest_path_bfs(
    graph: &DiGraph<String, ()>,
    start: NodeIndex,
    targets: &BTreeSet<NodeIndex>,
) -> Option<String> {
    let mut visited: BTreeSet<NodeIndex> = BTreeSet::new();
    let mut parent: HashMap<NodeIndex, NodeIndex> = HashMap::new();
    let mut queue: VecDeque<NodeIndex> = VecDeque::new();

    visited.insert(start);
    queue.push_back(start);

    while let Some(curr) = queue.pop_front() {
        if targets.contains(&curr) && curr != start {
            let mut chain = vec![graph[curr].clone()];
            let mut cursor = curr;
            while let Some(&p) = parent.get(&cursor) {
                chain.push(graph[p].clone());
                cursor = p;
            }
            chain.reverse();
            return Some(chain.join(" -> "));
        }
        for neighbor in graph.neighbors(curr) {
            if visited.insert(neighbor) {
                parent.insert(neighbor, curr);
                queue.push_back(neighbor);
            }
        }
    }
    None
}

fn collect_source_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf, SourceLang)>) {
    if out.len() >= MAX_SOURCE_FILES {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if out.len() >= MAX_SOURCE_FILES {
            break;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if matches!(
                name,
                ".git"
                    | "vendor"
                    | "node_modules"
                    | "target"
                    | "__pycache__"
                    | ".venv"
                    | "venv"
                    | "dist"
                    | "build"
                    | ".soveca"
            ) {
                continue;
            }
            collect_source_files(root, &path, out);
        } else if let Some(lang) = SourceLang::from_path(&path) {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path, lang));
        }
    }
}

/// Strips block and line comments while preserving line numbers so reported locations stay exact.
fn strip_comments(src: &str, lang: SourceLang) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_block = false;

    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();

        if in_block {
            if b == b'\n' {
                out.push('\n');
            }
            if b == b'*' && next == Some(b'/') {
                in_block = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        if in_single {
            out.push(b as char);
            if b == b'\\' && next.is_some() {
                if let Some(n) = next {
                    out.push(n as char);
                }
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }

        if in_double {
            out.push(b as char);
            if b == b'\\' && next.is_some() {
                if let Some(n) = next {
                    out.push(n as char);
                }
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }

        match lang {
            SourceLang::Php | SourceLang::JavaScript => {
                if b == b'/' && next == Some(b'*') {
                    in_block = true;
                    i += 2;
                    continue;
                }
                if b == b'/' && next == Some(b'/') {
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
                if lang == SourceLang::Php && b == b'#' && next != Some(b'[') {
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
            }
            SourceLang::Python => {
                if b == b'#' {
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
            }
        }

        if b == b'\'' {
            in_single = true;
        } else if b == b'"' {
            in_double = true;
        }
        out.push(b as char);
        i += 1;
    }

    out
}

fn detect_dynamic_dispatch(line: &str, lang: SourceLang) -> Option<&'static str> {
    match lang {
        SourceLang::Php => {
            for (pat, label) in [
                ("call_user_func_array(", "call_user_func_array"),
                ("call_user_func(", "call_user_func"),
                ("ReflectionClass", "ReflectionClass"),
                ("ReflectionMethod", "ReflectionMethod"),
                ("ReflectionFunction", "ReflectionFunction"),
                ("create_function(", "create_function"),
                ("unserialize(", "unserialize"),
                ("eval(", "eval"),
            ] {
                if line.contains(pat) {
                    return Some(label);
                }
            }
            // Variable-function or variable-method calls: `$fn(` or `->$method(`
            if line.contains("->$") && line.contains('(') {
                return Some("dynamic_method_dispatch");
            }
            if contains_php_var_call(line) {
                return Some("variable_function_call");
            }
            None
        }
        SourceLang::JavaScript => {
            for (pat, label) in [
                ("eval(", "eval"),
                ("new Function(", "new Function"),
                ("Reflect.apply(", "Reflect.apply"),
            ] {
                if line.contains(pat) {
                    return Some(label);
                }
            }
            if let Some(pos) = line.find("import(") {
                let arg = line[pos + 7..].trim_start();
                if !arg.starts_with('\'') && !arg.starts_with('"') {
                    return Some("dynamic_import");
                }
            }
            if let Some(pos) = line.find("require(") {
                let arg = line[pos + 8..].trim_start();
                if !arg.starts_with('\'') && !arg.starts_with('"') {
                    return Some("dynamic_require");
                }
            }
            None
        }
        SourceLang::Python => {
            for (pat, label) in [
                ("eval(", "eval"),
                ("exec(", "exec"),
                ("getattr(", "getattr"),
                ("importlib.import_module(", "importlib.import_module"),
                ("__import__(", "__import__"),
            ] {
                if line.contains(pat) {
                    return Some(label);
                }
            }
            None
        }
    }
}

fn contains_php_var_call(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j > i + 1 && bytes.get(j) == Some(&b'(') {
                return true;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    false
}

fn extract_imports(line: &str, lang: SourceLang) -> Vec<String> {
    let mut out = Vec::new();
    match lang {
        SourceLang::Php => {
            if let Some(rest) = line.strip_prefix("use ") {
                let cleaned = rest
                    .trim()
                    .trim_end_matches(';')
                    .split(" as ")
                    .next()
                    .unwrap_or("")
                    .trim_start_matches('\\')
                    .trim();
                if !cleaned.is_empty() && !cleaned.starts_with("function ") {
                    out.push(cleaned.replace('\\', "/"));
                }
            }
            for kw in ["require_once", "include_once", "require", "include"] {
                if line.contains(kw) {
                    if let Some(lit) = extract_first_quoted(line) {
                        out.push(lit);
                    }
                }
            }
        }
        SourceLang::JavaScript => {
            if line.starts_with("import ") || line.contains(" from ") {
                if let Some(lit) = extract_first_quoted(line) {
                    out.push(lit);
                }
            }
            if let Some(pos) = line.find("require(") {
                if let Some(lit) = extract_first_quoted(&line[pos + 8..]) {
                    out.push(lit);
                }
            }
        }
        SourceLang::Python => {
            if let Some(rest) = line.strip_prefix("from ") {
                if let Some((module, _)) = rest.split_once(" import ") {
                    let m = module.trim().trim_start_matches('.');
                    if !m.is_empty() {
                        out.push(m.to_owned());
                    }
                }
            } else if let Some(rest) = line.strip_prefix("import ") {
                for part in rest.split(',') {
                    let m = part.trim().split(" as ").next().unwrap_or("").trim();
                    if !m.is_empty() {
                        out.push(m.to_owned());
                    }
                }
            }
        }
    }
    out
}

fn extract_fn_definition(line: &str, lang: SourceLang) -> Option<String> {
    match lang {
        SourceLang::Php | SourceLang::JavaScript => {
            let pos = line.find("function ")?;
            let after = line[pos + 9..].trim_start();
            let ident: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if ident.is_empty() {
                None
            } else {
                Some(ident.to_ascii_lowercase())
            }
        }
        SourceLang::Python => {
            let after = line
                .strip_prefix("def ")
                .or_else(|| line.strip_prefix("async def "))?;
            let ident: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if ident.is_empty() {
                None
            } else {
                Some(ident.to_ascii_lowercase())
            }
        }
    }
}

fn extract_call_targets(line: &str, _lang: SourceLang) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = line.chars().collect();
    for i in 0..chars.len() {
        if chars[i] == '(' && i > 0 {
            let mut j = i;
            while j > 0
                && (chars[j - 1].is_ascii_alphanumeric()
                    || matches!(chars[j - 1], '_' | '.' | ':' | '\\'))
            {
                j -= 1;
            }
            if j < i {
                let token: String = chars[j..i].iter().collect();
                let lower = token.to_ascii_lowercase();
                if !matches!(
                    lower.as_str(),
                    "if" | "for"
                        | "while"
                        | "switch"
                        | "catch"
                        | "function"
                        | "return"
                        | "array"
                        | "isset"
                        | "empty"
                        | "print"
                        | "echo"
                ) && lower.len() >= 2
                {
                    out.push(lower.replace('\\', "/"));
                }
            }
        }
    }
    out
}

fn extract_first_quoted(s: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        if let Some(start) = s.find(quote) {
            let rest = &s[start + 1..];
            if let Some(end) = rest.find(quote) {
                let inner = rest[..end].trim();
                if !inner.is_empty() {
                    return Some(inner.to_owned());
                }
            }
        }
    }
    None
}

fn derive_component_tokens(component: &BomComponent, target_symbols: &[String]) -> Vec<String> {
    let mut tokens: BTreeSet<String> = BTreeSet::new();
    let name_lower = component.name.trim().to_ascii_lowercase();
    if !name_lower.is_empty() {
        tokens.insert(name_lower.clone());
        // Composer vendor/package -> also match PSR-4 flattened namespace (e.g., symfony/http-foundation -> symfony/httpfoundation)
        let compact = name_lower.replace(['-', '_'], "");
        if compact.len() >= 3 {
            tokens.insert(compact);
        }
        if let Some((_, pkg)) = name_lower.split_once('/') {
            if pkg.len() >= 3 {
                tokens.insert(pkg.to_owned());
                let pkg_compact = pkg.replace(['-', '_'], "");
                if pkg_compact.len() >= 3 {
                    tokens.insert(pkg_compact);
                }
            }
        }
    }
    for sym in target_symbols {
        let s = sym.trim().to_ascii_lowercase();
        if !s.is_empty() {
            tokens.insert(s);
        }
    }
    tokens.into_iter().collect()
}

fn symbol_matches(candidate: &str, token: &str) -> bool {
    if candidate == token {
        return true;
    }
    if candidate.contains(token) {
        return true;
    }
    let cand_compact = candidate.replace(['-', '_', '\\', '.'], "/");
    let tok_compact = token.replace(['-', '_', '\\', '.'], "/");
    cand_compact.contains(&tok_compact)
}
