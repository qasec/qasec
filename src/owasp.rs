//! The OWASP API Security Top 10 (2023), each risk mapped to the qasec check that tests for
//! it. Shared by `qasec owasp` and the IDE's Security Lab.

/// One OWASP API risk.
pub struct Risk {
    /// "API1:2023".
    pub id: &'static str,
    pub name: &'static str,
    /// What the risk is.
    pub meaning: &'static str,
    /// The qasec command that tests for it (`authz`, `rate`, ...); `None` needs a manual review.
    pub check: Option<&'static str>,
    /// A short attack scenario.
    pub scenario: &'static str,
    /// How to prevent it.
    pub prevent: &'static [&'static str],
}

/// The ten risks, in OWASP's order.
pub const RISKS: &[Risk] = &[
    Risk {
        id: "API1:2023",
        name: "Broken Object Level Authorization",
        meaning: "Endpoints take an object id from the user. Without a per-object access check, one user can read or change another's records (IDOR). Verify authorization on every id-based access.",
        check: Some("authz"),
        scenario: "An attacker swaps the shop name in /shops/{name}/revenue.json and reads thousands of other stores' sales data.",
        prevent: &[
            "Check the logged-in user's permission on the specific record in every id-based handler.",
            "Don't just compare the session user id to the id in the request — authorize against the object.",
            "Prefer random, unguessable ids (GUIDs) over sequential integers.",
            "Add tests for the authorization checks and block deploys that fail them.",
        ],
    },
    Risk {
        id: "API2:2023",
        name: "Broken Authentication",
        meaning: "Flaws in sign-in, tokens or sessions let an attacker take over accounts: weak or missing checks, forged or guessable tokens, no lockout, account enumeration.",
        check: Some("authn"),
        scenario: "An attacker credential-stuffs a login with no rate limit or lockout, then reuses a guessable token to take over accounts.",
        prevent: &[
            "Rate-limit and lock out repeated failed sign-ins.",
            "Use strong, standard token/session handling; validate signatures and expiry.",
            "Don't leak whether an account exists through error text or timing.",
            "Require re-authentication for sensitive changes (email, password).",
        ],
    },
    Risk {
        id: "API3:2023",
        name: "Broken Object Property Level Authorization",
        meaning: "Responses expose fields the caller shouldn't see, or requests let them set fields they shouldn't (mass assignment). Authorize at the property level, not just the object.",
        check: Some("authz"),
        scenario: "A user PATCHes their profile with \"role\":\"admin\"; the API blindly binds the field and grants admin.",
        prevent: &[
            "Return only the fields each caller is allowed to see.",
            "Accept only an explicit allowlist of writable fields — no blind mass-assignment.",
            "Authorize at the property level, not just the object.",
            "Keep response schemas tight; avoid returning whole database records.",
        ],
    },
    Risk {
        id: "API4:2023",
        name: "Unrestricted Resource Consumption",
        meaning: "No limits on request rate, size or cost let an attacker exhaust CPU, memory, bandwidth or paid third-party calls, causing denial of service or runaway bills.",
        check: Some("rate"),
        scenario: "An attacker requests huge page sizes and floods an endpoint, exhausting CPU and running up third-party API bills.",
        prevent: &[
            "Set request rate, size and timeout limits.",
            "Cap page sizes and the number of records returned.",
            "Limit spend on paid upstream calls (SMS, email, cloud).",
            "Return 429 and apply back-pressure when limits are hit.",
        ],
    },
    Risk {
        id: "API5:2023",
        name: "Broken Function Level Authorization",
        meaning: "A regular or signed-out user calls a function meant for someone else: an admin endpoint, or a create, change or delete reached by just switching the method (GET to DELETE). Admin functions often sit beside the regular ones (/api/users/export_all), not only under /admin.",
        check: Some("authz"),
        scenario: "An attacker copies GET /api/invites/{guid}, switches it to POST /api/invites/new (meant for the admin console only) and invites themselves with \"role\":\"admin\". Or they guess GET /api/admin/v1/users/all and read every user's details.",
        prevent: &[
            "Route every function through one consistent, easy-to-review authorization module.",
            "Deny all access by default; grant each function to specific roles explicitly.",
            "Review endpoints for function-level flaws with the business logic and the group hierarchy in mind.",
            "Make admin controllers inherit from a base controller that checks the caller's role or group.",
            "Make admin functions inside regular controllers check the role or group too.",
        ],
    },
    Risk {
        id: "API6:2023",
        name: "Unrestricted Access to Sensitive Business Flows",
        meaning: "A business flow (checkout, sign-up, commenting) is exposed without guarding against automated abuse at scale. Review which flows need bot protection — no automated check here.",
        check: None,
        scenario: "Bots script the checkout flow to buy up all limited stock the moment it drops, denying real customers.",
        prevent: &[
            "Identify flows that are harmful when automated (buy, sign-up, comment).",
            "Add bot detection and device/behaviour fingerprinting.",
            "Throttle, or add proof-of-work/CAPTCHA, on abuse-prone flows.",
            "Block known-bad and headless clients where appropriate.",
        ],
    },
    Risk {
        id: "API7:2023",
        name: "Server Side Request Forgery",
        meaning: "The API fetches a user-supplied URL without validating it, so an attacker can make the server request internal or unexpected destinations. Scanned for in the code.",
        check: Some("code"),
        scenario: "The API fetches a user-supplied URL; an attacker points it at http://169.254.169.254 and reads cloud metadata and credentials.",
        prevent: &[
            "Validate and allowlist the schemes, hosts and ports it may fetch.",
            "Resolve the target and reject private/internal IP ranges.",
            "Disable redirects to unexpected hosts.",
            "Don't send raw upstream responses back to the client.",
        ],
    },
    Risk {
        id: "API8:2023",
        name: "Security Misconfiguration",
        meaning: "Missing security headers, permissive CORS, unsafe cookies, leaked errors, or exposed files and debug endpoints. Check the endpoints' responses (and the Exposed Files check).",
        check: Some("endpoints"),
        scenario: "Debug mode and verbose errors are left on in production, leaking stack traces behind a permissive CORS policy.",
        prevent: &[
            "Harden and automate configuration across every environment.",
            "Send the security headers; lock CORS to known origins.",
            "Turn off debug endpoints and verbose errors in production.",
            "Review for exposed files, directories and default credentials.",
        ],
    },
    Risk {
        id: "API9:2023",
        name: "Improper Inventory Management",
        meaning: "Undocumented, deprecated or debug endpoints and old API versions widen the attack surface. Discover what the server actually exposes and compare it to what you expect.",
        check: Some("routes"),
        scenario: "An old /v1 endpoint, long replaced, stays online unpatched and hands an attacker a way in.",
        prevent: &[
            "Keep an up-to-date inventory of hosts, versions and endpoints.",
            "Retire deprecated versions and debug/staging endpoints.",
            "Document every endpoint and its auth requirements.",
            "Diff what the server exposes against what you expect.",
        ],
    },
    Risk {
        id: "API10:2023",
        name: "Unsafe Consumption of APIs",
        meaning: "Data from third-party APIs is trusted too much. A compromised or malicious upstream can feed harmful data; vulnerable dependencies carry the same risk. Check your dependencies.",
        check: Some("deps"),
        scenario: "A trusted third-party API is compromised and returns a malicious redirect that the API forwards without checks.",
        prevent: &[
            "Validate and sanitize data received from third-party APIs.",
            "Keep third-party calls over TLS and verify certificates.",
            "Don't blindly follow redirects from upstream services.",
            "Keep dependencies patched; scan for known vulnerabilities.",
        ],
    },
];

#[cfg(test)]
mod tests {
    use super::RISKS;

    #[test]
    fn there_are_ten_risks_in_order() {
        assert_eq!(RISKS.len(), 10);
        for (i, r) in RISKS.iter().enumerate() {
            assert_eq!(r.id, format!("API{}:2023", i + 1));
            assert!(!r.prevent.is_empty());
        }
    }
}
