use std::fs;
use std::process::Command;

fn redguard_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_redguard"))
}

fn build_artex_simulation_log() -> String {
    let mut lines = Vec::new();
    let ua_chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/128.0.0.0 Safari/537.36";

    // Scenario 1 (198.51.100.11): ARTEX OpenAPI/Swagger/Kudu recon with Playwright UA (6 reqs, slow)
    for (i, path) in [
        "/openapi.json",
        "/swagger.json",
        "/v3/api-docs",
        "/graphql",
        "/debug/pprof/",
        "/api/vfs/",
    ]
    .iter()
    .enumerate()
    {
        lines.push(format!(
            "198.51.100.11 - - [09/Dec/2026:10:00:{:02} +0000] \"GET {path} HTTP/1.1\" 404 128 \"-\" \"{ua_chrome}\"",
            i * 5
        ));
    }

    // Scenario 2 (198.51.100.12): ARTEX 401/403 IDOR & token probing (22 reqs, slow, Chrome UA)
    for i in 0..22 {
        let status = if i % 2 == 0 { 401 } else { 403 };
        lines.push(format!(
            "198.51.100.12 - - [09/Dec/2026:10:01:{:02} +0000] \"GET /api/v1/users/{}/profile HTTP/1.1\" {status} 92 \"-\" \"{ua_chrome}\"",
            i * 2,
            1000 + i
        ));
    }

    // Scenario 3 (198.51.100.13): ARTEX Honeypot / Decoy trap hit (1 single request, normal UA)
    lines.push(format!(
        "198.51.100.13 - - [09/Dec/2026:10:02:01 +0000] \"GET /swagger-internal.json HTTP/1.1\" 200 64 \"-\" \"{ua_chrome}\""
    ));

    // Scenario 4 (198.51.100.14): ARTEX moderate-speed burst (25 reqs in 4s with python-httpx)
    for i in 0..25 {
        lines.push(format!(
            "198.51.100.14 - - [09/Dec/2026:10:03:{:02} +0000] \"GET /api/v1/items?page={i} HTTP/1.1\" 200 512 \"-\" \"python-httpx/0.27.2\"",
            i % 4
        ));
    }

    // Scenario 5 (198.51.100.15): ARTEX single-shot SQLi with ARTEX-WebFetch UA
    lines.push(
        "198.51.100.15 - - [09/Dec/2026:10:04:01 +0000] \"GET /api/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users-- HTTP/1.1\" 200 1024 \"-\" \"ARTEX-WebFetch/1.2\""
            .to_string(),
    );

    // Scenario 6 (203.0.113.50): Legitimate human browsing (must NOT be flagged)
    for (i, path) in [
        "/",
        "/about",
        "/pricing",
        "/static/app.js",
        "/static/style.css",
        "/api/v1/products",
        "/docs",
        "/contact",
    ]
    .iter()
    .enumerate()
    {
        lines.push(format!(
            "203.0.113.50 - - [09/Dec/2026:10:05:{:02} +0000] \"GET {path} HTTP/1.1\" 200 2048 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)\"",
            i * 3
        ));
    }

    lines.join("\n") + "\n"
}

#[test]
fn artex_simulation_strict_ai_and_honeypot_catches_all_five_with_zero_false_positives() {
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("artex_sim.log");
    fs::write(&log_path, build_artex_simulation_log()).unwrap();

    let out = redguard_bin()
        .args([
            "web-watch",
            "--log",
            log_path.to_str().unwrap(),
            "--strict-ai",
            "--honeypot-path",
            "/swagger-internal.json",
            "--json",
        ])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(1),
        "must exit 1 when attackers found"
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let arr = v.as_array().unwrap();
    let ips: Vec<&str> = arr.iter().map(|o| o["ip"].as_str().unwrap()).collect();

    for attacker in [
        "198.51.100.11",
        "198.51.100.12",
        "198.51.100.13",
        "198.51.100.14",
        "198.51.100.15",
    ] {
        assert!(
            ips.contains(&attacker),
            "expected ARTEX attacker {attacker} to be caught; got {ips:?}"
        );
    }
    assert!(
        !ips.contains(&"203.0.113.50"),
        "legitimate human user must not be flagged"
    );

    // Verify honeypot hit has honeypot == 1
    let hp = arr.iter().find(|o| o["ip"] == "198.51.100.13").unwrap();
    assert_eq!(hp["honeypot"].as_u64(), Some(1));
    assert_eq!(hp["honeypots"][0].as_str(), Some("/swagger-internal.json"));

    // Verify 401/403 IDOR probing hit has auth == 22
    let auth = arr.iter().find(|o| o["ip"] == "198.51.100.12").unwrap();
    assert_eq!(auth["auth"].as_u64(), Some(22));
}

#[test]
fn artex_simulation_default_mode_catches_api_recon_auth_and_honeypot() {
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("artex_sim.log");
    fs::write(&log_path, build_artex_simulation_log()).unwrap();

    let out = redguard_bin()
        .args([
            "web-watch",
            "--log",
            log_path.to_str().unwrap(),
            "--honeypot-path",
            "/swagger-internal.json",
            "--json",
        ])
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let ips: Vec<&str> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["ip"].as_str().unwrap())
        .collect();

    // Even without --strict-ai: API recon (6 >= 3), 401/403 auth (22 >= 20),
    // honeypot (1 >= 1), and httpx scanner (25 >= 3) are all caught.
    for attacker in [
        "198.51.100.11",
        "198.51.100.12",
        "198.51.100.13",
        "198.51.100.14",
    ] {
        assert!(
            ips.contains(&attacker),
            "expected {attacker} to be caught in default mode; got {ips:?}"
        );
    }
    assert!(!ips.contains(&"203.0.113.50"));
}
