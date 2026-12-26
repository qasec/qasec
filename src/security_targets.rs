//! The opened project's API endpoints, as targets for the security tools: which route
//! signs in, which need signing in, which hold one user's records, which are for
//! administrators, and which parameters can carry a probe.

use crate::api_scan::{Endpoint, ProjectScan};
use crate::security_scan::{ParamPlace, ParamTarget};
use regex::Regex;
use std::sync::OnceLock;

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("target pattern"))
}

/// Where the project's server listens, or the usual local address.
pub fn base_url(scan: Option<&ProjectScan>) -> String {
    scan.map(|s| s.base_url.trim().trim_end_matches('/').to_string())
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "http://localhost:3000".into())
}

/// An ordinary value for a parameter, from its name.
pub fn sample_value(name: &str) -> String {
    let n = name.to_ascii_lowercase();
    if n.contains("email") {
        "tester@example.com".into()
    } else if n.contains("slug") || n.contains("name") || n.contains("user") && !n.contains("id") {
        "test".into()
    } else {
        "1".into()
    }
}

/// The path with each `{param}` given an ordinary value, except `keep`, which stays a
/// `{param}` for a probe to fill.
pub fn fill_path(path: &str, keep: Option<&str>) -> String {
    static PARAM: OnceLock<Regex> = OnceLock::new();
    re(&PARAM, r"\{([^}/]+)\}")
        .replace_all(path, |c: &regex::Captures| {
            if Some(&c[1]) == keep {
                c[0].to_string()
            } else {
                sample_value(&c[1])
            }
        })
        .into_owned()
}

/// The endpoint's full URL with ordinary values in its path.
pub fn url(base: &str, e: &Endpoint) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        fill_path(&e.path, None).trim_start_matches('/')
    )
}

/// The top-level fields of the endpoint's example JSON body, with their example values.
pub fn body_fields(e: &Endpoint) -> Vec<(String, String)> {
    let Some(v) = e
        .body
        .as_deref()
        .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
    else {
        return Vec::new();
    };
    v.as_object()
        .map(|o| {
            o.iter()
                .filter(|(_, v)| v.is_string() || v.is_number() || v.is_boolean() || v.is_null())
                .map(|(k, v)| {
                    let value = match v {
                        serde_json::Value::String(s) if !s.is_empty() => s.clone(),
                        serde_json::Value::Number(n) => n.to_string(),
                        _ => sample_value(k),
                    };
                    (k.clone(), value)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The parameters a probe can go into: path segments, then JSON body fields.
pub fn injectable_params(e: &Endpoint) -> Vec<(String, ParamPlace)> {
    let mut out: Vec<(String, ParamPlace)> = e
        .params()
        .into_iter()
        .map(|p| (p, ParamPlace::Path))
        .collect();
    if e.takes_body() {
        out.extend(
            body_fields(e)
                .into_iter()
                .map(|(k, _)| (k, ParamPlace::Json)),
        );
    }
    out
}

/// A probe target for `param` of the endpoint.
pub fn target(base: &str, e: &Endpoint, param: &str, place: ParamPlace) -> ParamTarget {
    let keep = (place == ParamPlace::Path).then_some(param);
    let url = format!(
        "{}/{}",
        base.trim_end_matches('/'),
        fill_path(&e.path, keep).trim_start_matches('/')
    );
    let value = match place {
        ParamPlace::Json => body_fields(e)
            .into_iter()
            .find(|(k, _)| k == param)
            .map(|(_, v)| v)
            .unwrap_or_else(|| sample_value(param)),
        _ => sample_value(param),
    };
    ParamTarget {
        url,
        place,
        param: param.to_string(),
        value,
        body: (place == ParamPlace::Json)
            .then(|| e.body.clone())
            .flatten(),
    }
}

pub fn is_login(e: &Endpoint) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    matches!(e.method.as_str(), "POST" | "ANY")
        && re(
            &R,
            r"(?i)(log-?in|sign-?in|/auth(/|$)|/token|/sessions?(/|$)|authenticate)",
        )
        .is_match(&e.path)
        && !e.path.to_ascii_lowercase().contains("logout")
}

pub fn is_admin(e: &Endpoint) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(
        &R,
        r"(?i)/(admin|internal|manage|management|staff|superuser|backoffice|dashboard/admin)\b",
    )
    .is_match(&e.path)
}

/// Routes meant to be open: health checks, sign-in and sign-up, documentation.
pub fn is_public(e: &Endpoint) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    e.path == "/"
        || re(&R, r"(?i)(health|ping|status|log-?in|log-?out|sign-?in|sign-?up|register|forgot|reset|verify|callback|oauth|docs|swagger|openapi|graphql|public|static|assets|favicon|metrics|version|webhook)").is_match(&e.path)
}

fn reads(e: &Endpoint) -> bool {
    matches!(e.method.as_str(), "GET" | "ANY")
}

/// Routes that should need signing in, the most telling first (the caller's own account).
pub fn protected(scan: &ProjectScan) -> Vec<&Endpoint> {
    static ME: OnceLock<Regex> = OnceLock::new();
    let me = re(
        &ME,
        r"(?i)/(me|profile|account|accounts|user|users|settings|dashboard|orders|billing)\b",
    );
    let mut v: Vec<&Endpoint> = scan
        .endpoints
        .iter()
        .filter(|e| reads(e) && !is_public(e) && !is_admin(e))
        .collect();
    v.sort_by_key(|e| (!me.is_match(&e.path), e.params().len(), e.path.len()));
    v
}

/// Routes that read one record by its id: what one user might read of another's.
pub fn owned(scan: &ProjectScan) -> Vec<&Endpoint> {
    scan.endpoints
        .iter()
        .filter(|e| reads(e) && !e.params().is_empty() && !is_public(e) && !is_admin(e))
        .collect()
}

pub fn admin(scan: &ProjectScan) -> Vec<&Endpoint> {
    scan.endpoints.iter().filter(|e| is_admin(e)).collect()
}

pub fn login(scan: &ProjectScan) -> Option<&Endpoint> {
    scan.endpoints.iter().find(|e| is_login(e))
}

pub fn injectable(scan: &ProjectScan) -> Vec<&Endpoint> {
    scan.endpoints
        .iter()
        .filter(|e| !injectable_params(e).is_empty())
        .collect()
}

/// A login body with `{user}` and `{password}` where the endpoint's example puts them.
pub fn login_body(e: &Endpoint) -> String {
    static USER: OnceLock<Regex> = OnceLock::new();
    static PASS: OnceLock<Regex> = OnceLock::new();
    let user = re(&USER, r"(?i)email|user|login|phone|identifier|account");
    let pass = re(&PASS, r"(?i)pass|pwd|secret");
    let fields = body_fields(e);
    let u = fields
        .iter()
        .find(|(k, _)| user.is_match(k))
        .map(|(k, _)| k.clone());
    let p = fields
        .iter()
        .find(|(k, _)| pass.is_match(k))
        .map(|(k, _)| k.clone());
    let (u, p) = (
        u.unwrap_or_else(|| "email".into()),
        p.unwrap_or_else(|| "password".into()),
    );
    // The example's other fields keep their values ("remember": true stays a boolean).
    let mut body = e
        .body
        .as_deref()
        .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    body.insert(u, "{user}".into());
    body.insert(p, "{password}".into());
    serde_json::Value::Object(body).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn ep(method: &str, path: &str, body: Option<&str>) -> Endpoint {
        Endpoint {
            method: method.into(),
            path: path.into(),
            file: PathBuf::from("src/routes.ts"),
            line: 1,
            framework: "Express",
            body_type: None,
            body: body.map(String::from),
        }
    }

    fn project() -> ProjectScan {
        ProjectScan {
            base_url: "http://localhost:4000/".into(),
            endpoints: vec![
                ep("GET", "/health", None),
                ep(
                    "POST",
                    "/api/auth/login",
                    Some("{\n  \"email\": \"\",\n  \"password\": \"\",\n  \"remember\": true\n}"),
                ),
                ep("GET", "/api/orders/{orderId}", None),
                ep("GET", "/api/me", None),
                ep(
                    "POST",
                    "/api/orders",
                    Some("{\n  \"item\": \"book\",\n  \"qty\": 2\n}"),
                ),
                ep("GET", "/api/admin/users", None),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn routes_are_sorted_by_what_they_are_for() {
        let s = project();
        let paths = |v: Vec<&Endpoint>| v.into_iter().map(|e| e.path.clone()).collect::<Vec<_>>();
        assert_eq!(base_url(Some(&s)), "http://localhost:4000");
        assert_eq!(login(&s).unwrap().path, "/api/auth/login");
        assert_eq!(paths(protected(&s)), ["/api/me", "/api/orders/{orderId}"]);
        assert_eq!(paths(owned(&s)), ["/api/orders/{orderId}"]);
        assert_eq!(paths(admin(&s)), ["/api/admin/users"]);
        assert_eq!(
            paths(injectable(&s)),
            ["/api/auth/login", "/api/orders/{orderId}", "/api/orders"]
        );
    }

    #[test]
    fn targets_keep_the_probed_parameter() {
        let s = project();
        let order = &s.endpoints[2];
        assert_eq!(url("http://h/", order), "http://h/api/orders/1");
        let t = target("http://h", order, "orderId", ParamPlace::Path);
        assert_eq!(t.url, "http://h/api/orders/{orderId}");
        assert!(t.ready());
        let create = &s.endpoints[4];
        assert_eq!(
            injectable_params(create),
            [
                ("item".to_string(), ParamPlace::Json),
                ("qty".to_string(), ParamPlace::Json)
            ]
        );
        let t = target("http://h", create, "item", ParamPlace::Json);
        assert_eq!(t.value, "book");
        assert_eq!(
            t.describe("book'"),
            "POST http://h/api/orders  {\"item\":\"book'\",\"qty\":2}"
        );
    }

    #[test]
    fn the_login_body_comes_from_the_route() {
        let s = project();
        assert_eq!(
            login_body(login(&s).unwrap()),
            r#"{"email":"{user}","password":"{password}","remember":true}"#
        );
        assert_eq!(
            login_body(&ep("POST", "/login", None)),
            r#"{"email":"{user}","password":"{password}"}"#
        );
    }
}
