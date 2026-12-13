use serde::Serialize;

use crate::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleStatus {
    /// Catalogued with a stable ID but no detection logic exists yet.
    Planned,
    /// Detection logic exists and is covered by positive and negative tests.
    Implemented,
}

/// Static metadata for a rule. IDs are stable and never reused.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct RuleInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub default_severity: Severity,
    pub status: RuleStatus,
    /// Milestone in which the rule is scheduled (meaningful while `Planned`).
    pub milestone: &'static str,
}

/// The rule catalogue. Statuses must only change to `Implemented` in the same
/// change that adds the detection logic and its tests.
pub const RULES: &[RuleInfo] = &[
    RuleInfo {
        id: "BT-SQL-001",
        title: "Untrusted-looking string interpolation in SQL execution",
        default_severity: Severity::High,
        status: RuleStatus::Planned,
        milestone: "M4",
    },
    RuleInfo {
        id: "BT-SQL-002",
        title: "SQL string concatenation at execution",
        default_severity: Severity::High,
        status: RuleStatus::Planned,
        milestone: "M4",
    },
    RuleInfo {
        id: "BT-SQL-003",
        title: "Dynamic SQL in stored procedures",
        default_severity: Severity::Medium,
        status: RuleStatus::Implemented,
        milestone: "M3",
    },
    RuleInfo {
        id: "BT-SQL-004",
        title: "Tautological SQL predicate",
        default_severity: Severity::Medium,
        status: RuleStatus::Implemented,
        milestone: "M3",
    },
    RuleInfo {
        id: "BT-SQL-005",
        title: "Multiple SQL statements in one execution context",
        default_severity: Severity::Medium,
        status: RuleStatus::Implemented,
        milestone: "M3",
    },
    RuleInfo {
        id: "BT-SQL-006",
        title: "Unsafe SQL identifier interpolation",
        default_severity: Severity::High,
        status: RuleStatus::Planned,
        milestone: "M4",
    },
    RuleInfo {
        id: "BT-SQL-007",
        title: "SQL placeholder mismatch",
        default_severity: Severity::Low,
        status: RuleStatus::Planned,
        milestone: "M4",
    },
    RuleInfo {
        id: "BT-SQL-008",
        title: "Potentially unparameterised user-controlled value",
        default_severity: Severity::Medium,
        status: RuleStatus::Planned,
        milestone: "M4",
    },
    RuleInfo {
        id: "BT-SQL-009",
        title: "Suspicious dynamic SQL construction",
        default_severity: Severity::Medium,
        status: RuleStatus::Planned,
        milestone: "M4",
    },
    RuleInfo {
        id: "BT-SQL-010",
        title: "Unsupported or unrecognised SQL syntax",
        default_severity: Severity::Info,
        status: RuleStatus::Implemented,
        milestone: "M3",
    },
];

pub fn find(id: &str) -> Option<&'static RuleInfo> {
    RULES.iter().find(|r| r.id.eq_ignore_ascii_case(id))
}

pub fn implemented_count() -> usize {
    RULES
        .iter()
        .filter(|r| r.status == RuleStatus::Implemented)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalogue_has_ten_unique_sequential_ids() {
        assert_eq!(RULES.len(), 10);
        let ids: HashSet<_> = RULES.iter().map(|r| r.id).collect();
        assert_eq!(ids.len(), 10);
        for (i, r) in RULES.iter().enumerate() {
            assert_eq!(r.id, format!("BT-SQL-{:03}", i + 1));
        }
    }

    #[test]
    fn exactly_the_milestone_3_rules_are_implemented() {
        let implemented: Vec<_> = RULES
            .iter()
            .filter(|r| r.status == RuleStatus::Implemented)
            .map(|r| r.id)
            .collect();
        assert_eq!(
            implemented,
            vec!["BT-SQL-003", "BT-SQL-004", "BT-SQL-005", "BT-SQL-010"]
        );
        assert_eq!(implemented_count(), 4);
    }

    #[test]
    fn lookup_is_case_insensitive() {
        assert_eq!(find("bt-sql-004").unwrap().id, "BT-SQL-004");
        assert!(find("BT-SQL-999").is_none());
    }
}
