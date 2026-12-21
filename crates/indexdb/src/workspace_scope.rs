use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sqlguard::{cwd_variants, sql_in_list, Scope};
use crate::v3_unified::derive_workspace_key;
use crate::{deserialize_null_default, fi_imported_posix};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceFilter {
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub include: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub exclude: Vec<String>,
}

impl Scope {
    pub(crate) fn history(&self) -> bool {
        self.all || self.workspaces.is_some()
    }

    pub(crate) fn workspace_predicate(&self, column: &str) -> String {
        if let Some(ref ws) = self.workspaces {
            return ws.predicate(column, "");
        }
        if self.all {
            return "1".to_string();
        }
        let roots = cwd_variants(&self.cwd);
        if !roots.is_empty() {
            return format!("{column} IN ({})", sql_in_list(&roots));
        }
        "0".to_string()
    }

    pub(crate) fn doc_predicate(&self, alias: &str) -> String {
        let key = format!("{alias}workspace_key");
        if let Some(ref ws) = self.workspaces {
            return ws.predicate(&key, &format!("{alias}path"));
        }
        if !self.all && !self.cwd.is_empty() {
            let roots = cwd_variants(&self.cwd);
            let mut paths = Vec::new();
            let col = format!("{alias}path");
            for root in &roots {
                paths.push(under_root(&col, root));
            }
            if paths.is_empty() {
                return "0".to_string();
            }
            let derived = [String::new(), derive_workspace_key(&self.cwd)];
            return format!(
                "({key} IN ({}) OR ({key} IN ({}) AND ({})))",
                sql_in_list(&roots),
                sql_in_list(&derived),
                paths.join(" OR ")
            );
        }
        "1".to_string()
    }
}

fn under_root(column: &str, root: &str) -> String {
    let sep = if fi_imported_posix(root) {
        '/'
    } else {
        std::path::MAIN_SEPARATOR
    };
    let mut prefix = root.trim_end_matches(sep).to_string();
    prefix.push(sep);
    format!("instr({column},{})=1", sql_in_list(&[prefix]))
}

impl WorkspaceFilter {
    pub(crate) fn key(&self) -> String {
        let roots = |raw: &[String]| -> String {
            let mut v = raw.to_vec();
            v.sort();
            v.dedup();
            v.join("\0")
        };
        let payload = format!("{}\0\0{}", roots(&self.include), roots(&self.exclude));
        let sum = Sha256::digest(payload.as_bytes());
        format!("workspaces:{}", hex::encode(sum))
    }

    pub(crate) fn predicate(&self, cwd: &str, doc_path: &str) -> String {
        let match_fn = |roots: &[String]| -> String {
            let mut parts: Vec<String> = Vec::new();
            let mut keys: Vec<String> = Vec::new();
            for root in roots {
                if !Path::new(root).is_absolute() && !fi_imported_posix(root) {
                    continue;
                }
                for path in cwd_variants(root) {
                    parts.push(under_root(cwd, &path));
                    if !doc_path.is_empty() {
                        parts.push(under_root(doc_path, &path));
                    }
                    keys.push(path);
                }
            }
            if keys.is_empty() {
                return "0".to_string();
            }
            parts.push(format!("{cwd} IN ({})", sql_in_list(&keys)));
            format!("({})", parts.join(" OR "))
        };

        if self.include.is_empty() && self.exclude.is_empty() {
            return "0".to_string();
        }
        let mut condition = if !self.include.is_empty() {
            match_fn(&self.include)
        } else {
            "1".to_string()
        };
        if !self.exclude.is_empty() {
            condition.push_str(" AND NOT ");
            condition.push_str(&match_fn(&self.exclude));
        }
        condition
    }
}
