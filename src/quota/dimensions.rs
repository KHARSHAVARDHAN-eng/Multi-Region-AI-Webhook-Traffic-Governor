use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::quota::model::{MAX_LIMIT_VALUE, ValidationError};

pub const MAX_DIMENSION_VALUE_LEN: usize = 128;

/// Canonical quota dimensions in deterministic key-combination order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DimensionKey {
    Tenant,
    ApiKey,
    Ip,
    Route,
    WebhookEventType,
}

impl DimensionKey {
    pub const ALL_CANONICAL: [Self; 5] = [
        Self::Tenant,
        Self::ApiKey,
        Self::Ip,
        Self::Route,
        Self::WebhookEventType,
    ];

    /// Specificity precedence order used for `CostCombination::HighestPrecedence`:
    /// most specific operation dimension first, broadest network dimension last.
    pub const COST_PRECEDENCE: [Self; 5] = [
        Self::WebhookEventType,
        Self::Route,
        Self::ApiKey,
        Self::Tenant,
        Self::Ip,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::ApiKey => "api_key",
            Self::Ip => "ip",
            Self::Route => "route",
            Self::WebhookEventType => "webhook_event_type",
        }
    }
}

/// Strategy for deriving a quota bucket key from `RuleSpec::dimensions`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStrategy {
    /// Combine all configured dimensions in canonical order (`tenant|api_key|ip|route|webhook_event_type`).
    /// Every configured dimension must be present on the request.
    #[default]
    Composite,
    /// Select the first present dimension following the rule's explicit `dimensions` precedence order.
    FirstPresent,
}

/// Strategy for combining multiple matching dimension cost weights.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostCombination {
    /// Use the highest-precedence matching dimension weight
    /// (`webhook_event_type > route > api_key > tenant > ip`), multiplied by `base_cost`.
    #[default]
    HighestPrecedence,
    /// Use the maximum matching dimension weight, multiplied by `base_cost`.
    Max,
    /// Sum all matching dimension weights, multiplied by `base_cost`.
    Sum,
    /// Multiply `base_cost` by every matching dimension weight.
    Multiply,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestDimensions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_event_type: Option<String>,
}

impl RequestDimensions {
    pub fn normalized_and_validated(self) -> Result<Self, ValidationError> {
        Ok(Self {
            tenant: normalize_dim(self.tenant, "dimensions.tenant")?,
            api_key: normalize_dim(self.api_key, "dimensions.api_key")?,
            ip: normalize_dim(self.ip, "dimensions.ip")?,
            route: normalize_dim(self.route, "dimensions.route")?,
            webhook_event_type: normalize_dim(
                self.webhook_event_type,
                "dimensions.webhook_event_type",
            )?,
        })
    }

    pub fn get(&self, key: DimensionKey) -> Option<&str> {
        match key {
            DimensionKey::Tenant => self.tenant.as_deref(),
            DimensionKey::ApiKey => self.api_key.as_deref(),
            DimensionKey::Ip => self.ip.as_deref(),
            DimensionKey::Route => self.route.as_deref(),
            DimensionKey::WebhookEventType => self.webhook_event_type.as_deref(),
        }
    }

    pub fn is_empty(&self) -> bool {
        DimensionKey::ALL_CANONICAL
            .iter()
            .all(|k| self.get(*k).is_none())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostWeights {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tenant: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub api_key: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ip: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub route: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub webhook_event_type: BTreeMap<String, u64>,
    #[serde(default)]
    pub combination: CostCombination,
}

impl CostWeights {
    pub fn normalized_and_validated(self) -> Result<Self, ValidationError> {
        Ok(Self {
            tenant: validate_weight_map(self.tenant, "cost_weights.tenant")?,
            api_key: validate_weight_map(self.api_key, "cost_weights.api_key")?,
            ip: validate_weight_map(self.ip, "cost_weights.ip")?,
            route: validate_weight_map(self.route, "cost_weights.route")?,
            webhook_event_type: validate_weight_map(
                self.webhook_event_type,
                "cost_weights.webhook_event_type",
            )?,
            combination: self.combination,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.tenant.is_empty()
            && self.api_key.is_empty()
            && self.ip.is_empty()
            && self.route.is_empty()
            && self.webhook_event_type.is_empty()
    }

    fn lookup(&self, key: DimensionKey, value: &str) -> Option<u64> {
        match key {
            DimensionKey::Tenant => self.tenant.get(value).copied(),
            DimensionKey::ApiKey => self.api_key.get(value).copied(),
            DimensionKey::Ip => self.ip.get(value).copied(),
            DimensionKey::Route => self.route.get(value).copied(),
            DimensionKey::WebhookEventType => self.webhook_event_type.get(value).copied(),
        }
    }

    pub fn compute_effective_cost(
        &self,
        base_cost: u64,
        dimensions: Option<&RequestDimensions>,
    ) -> Result<(u64, Vec<MatchedWeight>), ValidationError> {
        let Some(dims) = dimensions else {
            return Ok((base_cost, Vec::new()));
        };

        let mut matched = Vec::new();
        for key in DimensionKey::COST_PRECEDENCE {
            if let Some(val) = dims.get(key)
                && let Some(weight) = self.lookup(key, val)
            {
                matched.push(MatchedWeight {
                    dimension: key,
                    value: val.to_owned(),
                    weight,
                });
            }
        }

        if matched.is_empty() {
            return Ok((base_cost, matched));
        }

        let multiplier: u128 = match self.combination {
            CostCombination::HighestPrecedence => u128::from(matched[0].weight),
            CostCombination::Max => matched
                .iter()
                .map(|m| u128::from(m.weight))
                .max()
                .unwrap_or(1),
            CostCombination::Sum => matched
                .iter()
                .fold(0_u128, |acc, m| acc.saturating_add(u128::from(m.weight))),
            CostCombination::Multiply => matched
                .iter()
                .fold(1_u128, |acc, m| acc.saturating_mul(u128::from(m.weight))),
        };

        let total = u128::from(base_cost).saturating_mul(multiplier);
        let capped = total.min(u128::from(MAX_LIMIT_VALUE));
        let effective = u64::try_from(capped).unwrap_or(MAX_LIMIT_VALUE);
        Ok((effective, matched))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedWeight {
    pub dimension: DimensionKey,
    pub value: String,
    pub weight: u64,
}

/// Canonicalizes rule dimensions:
/// - For `KeyStrategy::Composite`, sorts and deduplicates into canonical order.
/// - For `KeyStrategy::FirstPresent`, deduplicates while preserving caller's precedence order.
pub fn normalize_rule_dimensions(
    dimensions: Vec<DimensionKey>,
    strategy: KeyStrategy,
) -> Vec<DimensionKey> {
    let mut out = Vec::with_capacity(dimensions.len());
    for dim in dimensions {
        if !out.contains(&dim) {
            out.push(dim);
        }
    }
    if strategy == KeyStrategy::Composite {
        out.sort();
    }
    out
}

/// Resolves the deterministic bucket subject key from rule dimension config, request dimensions,
/// and optional legacy `subject`.
pub fn resolve_subject_key(
    rule_dimensions: &[DimensionKey],
    strategy: KeyStrategy,
    request_subject: Option<&str>,
    request_dimensions: Option<&RequestDimensions>,
) -> Result<String, ValidationError> {
    if rule_dimensions.is_empty() {
        if let Some(subj) = request_subject {
            return Ok(subj.to_owned());
        }
        if let Some(dims) = request_dimensions {
            let parts: Vec<String> = DimensionKey::ALL_CANONICAL
                .iter()
                .filter_map(|&k| dims.get(k).map(|v| format!("{}={v}", k.as_str())))
                .collect();
            if !parts.is_empty() {
                return Ok(parts.join("|"));
            }
        }
        return Err(ValidationError::InvalidField {
            field: "subject",
            reason: "either subject or at least one dimension must be provided".to_owned(),
        });
    }

    let dims = request_dimensions.ok_or_else(|| ValidationError::InvalidField {
        field: "dimensions",
        reason: "rule requires dimensions to be provided".to_owned(),
    })?;

    match strategy {
        KeyStrategy::Composite => {
            let mut parts = Vec::with_capacity(rule_dimensions.len());
            for &key in rule_dimensions {
                let value = dims.get(key).ok_or_else(|| ValidationError::InvalidField {
                    field: "dimensions",
                    reason: format!("missing required dimension '{}'", key.as_str()),
                })?;
                parts.push(format!("{}={value}", key.as_str()));
            }
            Ok(parts.join("|"))
        }
        KeyStrategy::FirstPresent => {
            for &key in rule_dimensions {
                if let Some(value) = dims.get(key) {
                    return Ok(format!("{}={value}", key.as_str()));
                }
            }
            let expected: Vec<&str> = rule_dimensions.iter().map(|k| k.as_str()).collect();
            Err(ValidationError::InvalidField {
                field: "dimensions",
                reason: format!(
                    "none of the rule's precedence dimensions ({}) were provided",
                    expected.join(", ")
                ),
            })
        }
    }
}

fn normalize_dim(
    raw: Option<String>,
    field: &'static str,
) -> Result<Option<String>, ValidationError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim().to_owned();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_DIMENSION_VALUE_LEN {
        return Err(ValidationError::InvalidField {
            field,
            reason: format!("must be at most {MAX_DIMENSION_VALUE_LEN} characters"),
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ValidationError::InvalidField {
            field,
            reason: "must not contain control characters".to_owned(),
        });
    }
    Ok(Some(trimmed))
}

fn validate_weight_map(
    map: BTreeMap<String, u64>,
    field: &'static str,
) -> Result<BTreeMap<String, u64>, ValidationError> {
    let mut cleaned = BTreeMap::new();
    for (k, weight) in map {
        let key = k.trim().to_owned();
        if key.is_empty() || key.len() > MAX_DIMENSION_VALUE_LEN {
            return Err(ValidationError::InvalidField {
                field,
                reason: format!("weight keys must be 1..={MAX_DIMENSION_VALUE_LEN} characters"),
            });
        }
        if weight == 0 || weight > MAX_LIMIT_VALUE {
            return Err(ValidationError::InvalidField {
                field,
                reason: format!("weight for '{key}' must be between 1 and {MAX_LIMIT_VALUE}"),
            });
        }
        cleaned.insert(key, weight);
    }
    Ok(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composite_key_is_canonical_regardless_of_rule_order() {
        let dims_a = normalize_rule_dimensions(
            vec![
                DimensionKey::WebhookEventType,
                DimensionKey::Tenant,
                DimensionKey::Route,
                DimensionKey::Tenant,
            ],
            KeyStrategy::Composite,
        );
        let dims_b = normalize_rule_dimensions(
            vec![
                DimensionKey::Route,
                DimensionKey::WebhookEventType,
                DimensionKey::Tenant,
            ],
            KeyStrategy::Composite,
        );
        assert_eq!(dims_a, dims_b);

        let req_dims = RequestDimensions {
            tenant: Some("acme".to_owned()),
            route: Some("/v1/chat".to_owned()),
            webhook_event_type: Some("ai.completed".to_owned()),
            ..RequestDimensions::default()
        };

        let key = resolve_subject_key(&dims_a, KeyStrategy::Composite, None, Some(&req_dims))
            .expect("composite key should resolve");
        assert_eq!(
            key,
            "tenant=acme|route=/v1/chat|webhook_event_type=ai.completed"
        );
    }

    #[test]
    fn first_present_key_respects_explicit_precedence_order() {
        let rule_dims = normalize_rule_dimensions(
            vec![DimensionKey::ApiKey, DimensionKey::Tenant, DimensionKey::Ip],
            KeyStrategy::FirstPresent,
        );

        let all_three = RequestDimensions {
            api_key: Some("sk_live_1".to_owned()),
            tenant: Some("acme".to_owned()),
            ip: Some("203.0.113.10".to_owned()),
            ..RequestDimensions::default()
        };
        assert_eq!(
            resolve_subject_key(
                &rule_dims,
                KeyStrategy::FirstPresent,
                None,
                Some(&all_three)
            )
            .expect("api_key should win"),
            "api_key=sk_live_1"
        );

        let fallback_ip = RequestDimensions {
            ip: Some("203.0.113.10".to_owned()),
            ..RequestDimensions::default()
        };
        assert_eq!(
            resolve_subject_key(
                &rule_dims,
                KeyStrategy::FirstPresent,
                None,
                Some(&fallback_ip)
            )
            .expect("ip fallback should win"),
            "ip=203.0.113.10"
        );
    }

    #[test]
    fn cost_weights_support_precedence_max_sum_and_multiply() {
        let dims = RequestDimensions {
            tenant: Some("free".to_owned()),
            api_key: Some("k1".to_owned()),
            ip: Some("10.0.0.1".to_owned()),
            route: Some("/v1/generate".to_owned()),
            webhook_event_type: Some("ai.batch".to_owned()),
        };

        let mut weights = CostWeights {
            tenant: BTreeMap::from([("free".to_owned(), 2)]),
            route: BTreeMap::from([("/v1/generate".to_owned(), 5)]),
            webhook_event_type: BTreeMap::from([("ai.batch".to_owned(), 4)]),
            combination: CostCombination::HighestPrecedence,
            ..CostWeights::default()
        };

        // HighestPrecedence: webhook_event_type (4) beats route (5) and tenant (2)
        let (eff, matched) = weights
            .compute_effective_cost(2, Some(&dims))
            .expect("precedence cost");
        assert_eq!(eff, 8);
        assert_eq!(matched.len(), 3);
        assert_eq!(matched[0].dimension, DimensionKey::WebhookEventType);

        // Max: route (5) wins -> 2 * 5 = 10
        weights.combination = CostCombination::Max;
        let (eff, _) = weights.compute_effective_cost(2, Some(&dims)).expect("max");
        assert_eq!(eff, 10);

        // Sum: 4 + 5 + 2 = 11 -> 2 * 11 = 22
        weights.combination = CostCombination::Sum;
        let (eff, _) = weights.compute_effective_cost(2, Some(&dims)).expect("sum");
        assert_eq!(eff, 22);

        // Multiply: 2 * 4 * 5 * 2 = 80
        weights.combination = CostCombination::Multiply;
        let (eff, _) = weights
            .compute_effective_cost(2, Some(&dims))
            .expect("multiply");
        assert_eq!(eff, 80);
    }
}
