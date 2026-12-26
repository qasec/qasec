//! qasec: the security tests behind the IDE's Security Lab, as a library and a command line
//! program. Each module is one family of checks; the long-running ones run on a thread and
//! report through [`security_scan::Progress`], which the `qasec` program prints as it goes.

pub mod api_scan;
pub mod owasp;
pub mod project_run;
pub mod security_cves;
pub mod security_deps;
pub mod security_probes;
pub mod security_routes;
pub mod security_scan;
pub mod security_targets;
