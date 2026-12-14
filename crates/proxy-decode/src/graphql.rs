#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphQlView {
    pub operation_type: String,
    pub operation_name: Option<String>,
    pub query: String,
    pub variables: Option<Value>,
    pub errors: Option<Value>,
}

/// Detect whether an HTTP request is a GraphQL call and parse its operation name, query, and variables.
pub fn parse_graphql(
    path: &str,
    req_body: Option<&str>,
    res_body: Option<&str>,
) -> Option<GraphQlView> {
    let raw = req_body?;
    let val: Value = serde_json::from_str(raw).ok()?;
    let query = val.get("query").and_then(Value::as_str)?;
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return None;
    }

    let looks_gql = path.to_ascii_lowercase().contains("graphql")
        || trimmed.starts_with("query")
        || trimmed.starts_with("mutation")
        || trimmed.starts_with("subscription")
        || trimmed.starts_with('{');
    if !looks_gql {
        return None;
    }

    let op_type = if trimmed.starts_with("mutation") {
        "mutation"
    } else if trimmed.starts_with("subscription") {
        "subscription"
    } else {
        "query"
    }
    .to_string();

    let mut op_name = val
        .get("operationName")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);

    if op_name.is_none() {
        op_name = extract_inline_op_name(trimmed);
    }

    let errors = res_body
        .and_then(|b| serde_json::from_str::<Value>(b).ok())
        .and_then(|v| v.get("errors").cloned());

    Some(GraphQlView {
        operation_type: op_type,
        operation_name: op_name,
        query: query.to_string(),
        variables: val.get("variables").cloned(),
        errors,
    })
}

pub fn extract_graphql_op_label(path: &str, req_body: Option<&str>) -> Option<String> {
    let g = parse_graphql(path, req_body, None)?;
    match g.operation_name {
        Some(name) => Some(format!("{} {name}", g.operation_type)),
        None => Some(g.operation_type),
    }
}

fn extract_inline_op_name(query: &str) -> Option<String> {
    let rest = query
        .strip_prefix("query")
        .or_else(|| query.strip_prefix("mutation"))
        .or_else(|| query.strip_prefix("subscription"))?
        .trim_start();
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_graphql_operation_and_variables() {
        let req = r#"{"operationName":"GetUserOrders","query":"query GetUserOrders($id: ID!) { user(id: $id) { id } }","variables":{"id":"42"}}"#;
        let g = parse_graphql("/graphql", Some(req), None).unwrap();
        assert_eq!(g.operation_type, "query");
        assert_eq!(g.operation_name.as_deref(), Some("GetUserOrders"));
        assert_eq!(
            extract_graphql_op_label("/graphql", Some(req)).as_deref(),
            Some("query GetUserOrders")
        );
    }
}
