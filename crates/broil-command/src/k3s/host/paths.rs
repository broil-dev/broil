// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::tools::Tool;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    prefix: String,
}

impl Paths {
    pub fn production() -> Paths {
        Paths {
            prefix: String::new(),
        }
    }

    pub fn under(prefix: &str) -> Paths {
        assert!(
            prefix.starts_with('/')
                && prefix.len() > 1
                && !prefix.ends_with('/')
                && !prefix.contains(['\0', '\n', '\''])
                && !prefix.split('/').any(|c| c == "." || c == ".."),
            "a root prefix is an absolute path without a trailing slash"
        );
        Paths {
            prefix: prefix.to_owned(),
        }
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn at(&self, absolute: &str) -> String {
        format!("{}{absolute}", self.prefix)
    }

    pub fn tool(&self, tool: Tool) -> String {
        self.at(tool.path())
    }

    pub fn production_path<'p>(&self, path: &'p str) -> Option<&'p str> {
        if self.prefix.is_empty() {
            return path.starts_with('/').then_some(path);
        }
        match path.strip_prefix(self.prefix.as_str()) {
            Some("") => Some("/"),
            Some(rest) if rest.starts_with('/') => Some(rest),
            _ => None,
        }
    }

    pub fn components(&self, absolute: &str) -> Vec<String> {
        let root = if self.prefix.is_empty() {
            "/".to_owned()
        } else {
            self.prefix.clone()
        };
        let mut out = vec![root];
        let mut current = String::new();
        for part in absolute.split('/').filter(|p| !p.is_empty()) {
            current.push('/');
            current.push_str(part);
            out.push(self.at(&current));
        }
        out
    }
}
