//! Capability matching with `mata-cap` semantics, over borrowed strings.
//!
//! A capability is `component:action` or `component:action@scope`. A held
//! grant satisfies a need when component and action match and the grant is
//! either unscoped (covers every scope) or scoped to exactly the needed scope.

/// A parsed capability string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cap<'a> {
    /// The component, e.g. `camera`.
    pub component: &'a str,
    /// The action, e.g. `snapshot`.
    pub action: &'a str,
    /// Optional scope, e.g. `front-door`.
    pub scope: Option<&'a str>,
}

impl<'a> Cap<'a> {
    /// Parse `component:action[@scope]`. Every present part must be non-empty
    /// and must not contain another separator.
    #[must_use]
    pub fn parse(s: &'a str) -> Option<Self> {
        // One walk: exactly one ':', then at most one '@' somewhere after it.
        let (mut colon, mut at) = (None, None);
        for (i, b) in s.bytes().enumerate() {
            match b {
                b':' if colon.is_none() => colon = Some(i),
                b'@' if colon.is_some() && at.is_none() => at = Some(i),
                b':' | b'@' => return None,
                _ => {}
            }
        }
        let colon = colon?;
        let component = s.get(..colon)?;
        let action = s.get(colon + 1..at.unwrap_or(s.len()))?;
        let scope = match at {
            Some(at) => Some(s.get(at + 1..)?),
            None => None,
        };
        if component.is_empty() || action.is_empty() || scope.is_some_and(str::is_empty) {
            return None;
        }
        Some(Cap {
            component,
            action,
            scope,
        })
    }

    /// Does this held grant satisfy `needed`?
    #[must_use]
    pub fn satisfies(&self, needed: &Cap<'_>) -> bool {
        self.component == needed.component
            && self.action == needed.action
            && (self.scope.is_none() || self.scope == needed.scope)
    }
}

/// Does the grant string satisfy the needed string? Unparsable strings never
/// satisfy anything.
#[must_use]
pub fn grant_satisfies(grant: &str, needed: &str) -> bool {
    match (Cap::parse(grant), Cap::parse(needed)) {
        (Some(g), Some(n)) => g.satisfies(&n),
        _ => false,
    }
}

/// Does any grant in `grants` satisfy `needed`?
#[must_use]
pub fn any_satisfies<'a>(grants: impl IntoIterator<Item = &'a str>, needed: &str) -> bool {
    let Some(n) = Cap::parse(needed) else {
        return false;
    };
    grants
        .into_iter()
        .filter_map(Cap::parse)
        .any(|g| g.satisfies(&n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_rules_match_mata_cap() {
        assert!(grant_satisfies("ledger:read", "ledger:read"));
        assert!(grant_satisfies("ledger:read", "ledger:read@eu"));
        assert!(grant_satisfies("ledger:read@us", "ledger:read@us"));
        assert!(!grant_satisfies("ledger:read@us", "ledger:read@eu"));
        assert!(!grant_satisfies("ledger:read@us", "ledger:read"));
        assert!(!grant_satisfies("ledger:read", "ledger:admin"));
    }

    #[test]
    fn malformed_never_satisfies() {
        assert!(!grant_satisfies("ledger", "ledger:read"));
        assert!(!grant_satisfies("ledger:read", "ledger"));
        assert!(!grant_satisfies(":read", ":read"));
        assert!(!grant_satisfies("a:b@", "a:b@"));
        assert!(Cap::parse("a:b:c").is_none());
        assert!(Cap::parse("a:b@c@d").is_none());
    }

    /// The parser this one replaced: split, then search every part.
    fn by_splitting(s: &str) -> Option<Cap<'_>> {
        let (component, rest) = s.split_once(':')?;
        let (action, scope) = match rest.split_once('@') {
            Some((a, sc)) => (a, Some(sc)),
            None => (rest, None),
        };
        let clean = |p: &str| !p.is_empty() && !p.contains(':') && !p.contains('@');
        if !clean(component) || !clean(action) || !scope.is_none_or(clean) {
            return None;
        }
        Some(Cap {
            component,
            action,
            scope,
        })
    }

    #[test]
    fn one_walk_parses_as_splitting_did() {
        // every string of up to seven characters over the separators, two
        // letters and a two-byte character
        const CHARS: [char; 5] = [':', '@', 'a', 'b', '\u{e9}'];
        let (mut parsed, mut all) = (0, 0);
        for len in 0..=7u32 {
            for mut code in 0..CHARS.len().pow(len) {
                let mut s = alloc::string::String::new();
                for _ in 0..len {
                    s.push(CHARS[code % CHARS.len()]);
                    code /= CHARS.len();
                }
                let got = Cap::parse(&s);
                assert_eq!(got, by_splitting(&s), "{s:?}");
                parsed += usize::from(got.is_some());
                all += 1;
            }
        }
        assert!(parsed > 1_000 && all > 90_000, "{parsed} of {all}");
    }

    #[test]
    fn any_over_a_grant_list() {
        let grants = ["camera:snapshot@front", "telemetry:read"];
        assert!(any_satisfies(grants, "telemetry:read@anything"));
        assert!(any_satisfies(grants, "camera:snapshot@front"));
        assert!(!any_satisfies(grants, "camera:snapshot@back"));
        assert!(!any_satisfies(grants, "gpio:set"));
    }
}
