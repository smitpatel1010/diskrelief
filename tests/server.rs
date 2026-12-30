//! Attacks the local server over a raw socket, the way a hostile page or local program could.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_diskrelief");

struct Server {
    child: Child,
    port: u16,
    start: String,
    home: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.home);
    }
}

fn start(name: &str) -> Server {
    let home = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("srv-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(home.join("bin")).unwrap();
    let mut child = Command::new(BIN)
        .args(["ui", "--no-open"])
        .env("HOME", &home)
        .env("PATH", format!("{}:/usr/bin:/bin", home.join("bin").display()))
        .env("DISKRELIEF_STATE_DIR", home.join("state"))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let line = lines.find_map(|l| l.ok().filter(|l| l.contains("http://"))).unwrap();
    let url = line.trim().trim_start_matches("http://127.0.0.1:");
    let (port, rest) = url.split_once('/').unwrap();
    let start = rest.trim_start_matches("?start=").to_string();
    Server { child, port: port.parse().unwrap(), start, home }
}

struct Reply {
    status: u32,
    head: String,
    body: String,
}

impl Server {
    fn send(&self, raw: &str) -> Reply {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        let mut text = Vec::new();
        let _ = s.read_to_end(&mut text);
        let text = String::from_utf8_lossy(&text).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        Reply { status, head: head.to_string(), body: body.to_string() }
    }

    fn get(&self, path: &str, headers: &str) -> Reply {
        self.send(&format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{headers}\r\n", self.port))
    }

    fn post(&self, path: &str, headers: &str, body: &str) -> Reply {
        self.send(&format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\n{headers}\r\n{body}",
            self.port,
            body.len()
        ))
    }

    /// Spend the start link and return the cookie and the page's API token.
    fn sign_in(&self) -> (String, String) {
        let r = self.get(&format!("/?start={}", self.start), "");
        assert_eq!(r.status, 303, "{}", r.head);
        let cookie = r.head.lines().find_map(|l| l.strip_prefix("Set-Cookie: ")).unwrap().to_string();
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
        let cookie = format!("Cookie: {}\r\n", cookie.split(';').next().unwrap());
        let page = self.get("/", &cookie);
        assert_eq!(page.status, 200);
        let token = page.body.split("const token='").nth(1).unwrap().split('\'').next().unwrap().to_string();
        (cookie, format!("X-Diskrelief-Token: {token}\r\n"))
    }
}

#[test]
fn the_start_link_works_once() {
    let s = start("once");
    assert_eq!(s.get("/", "").status, 403, "no page without the link");
    assert_eq!(s.get("/icon.svg", "").status, 200, "the browser asks for the tab icon without the cookie");
    assert_eq!(s.get("/?start=wrong", "").status, 403);
    s.sign_in();
    assert_eq!(s.get(&format!("/?start={}", s.start), "").status, 403, "a copied link is now useless");
}

#[test]
fn the_api_needs_both_cookie_and_token() {
    let s = start("both");
    let (cookie, token) = s.sign_in();
    assert_eq!(s.get("/api/status", "").status, 403);
    assert_eq!(s.get("/api/status", &cookie).status, 403, "a cookie alone is what a cross-site request has");
    assert_eq!(s.get("/api/status", &token).status, 403);
    assert_eq!(s.get("/api/status", &(cookie.clone() + "X-Diskrelief-Token: wrong\r\n")).status, 403);
    assert_eq!(s.get("/api/status", &(cookie + &token)).status, 200);
}

#[test]
fn other_sites_are_turned_away() {
    let s = start("sites");
    let (cookie, token) = s.sign_in();
    let auth = cookie + &token;
    let rebind = format!("GET /api/status HTTP/1.1\r\nHost: evil.example:{}\r\n{auth}\r\n", s.port);
    assert_eq!(s.send(&rebind).status, 403, "DNS rebinding");
    let origin = format!("{auth}Origin: http://evil.example\r\n");
    assert_eq!(s.post("/api/rules/refresh", &origin, "{}").status, 403, "cross-site request");
    let other_port = format!("{auth}Origin: http://127.0.0.1:1\r\n");
    assert_eq!(s.post("/api/rules/refresh", &other_port, "{}").status, 403, "another local server");
}

#[test]
fn the_page_allows_only_its_own_script() {
    let s = start("csp");
    let (cookie, _) = s.sign_in();
    let page = s.get("/", &cookie);
    let policy = page.head.lines().find_map(|l| l.strip_prefix("Content-Security-Policy: ")).unwrap();
    assert!(policy.contains("script-src 'nonce-"), "{policy}");
    assert!(!policy.split(';').find(|p| p.contains("script-src")).unwrap().contains("unsafe-inline"));
    assert!(policy.contains("frame-ancestors 'none'"));
    let nonce = policy.split("'nonce-").nth(1).unwrap().split('\'').next().unwrap();
    assert!(page.body.contains(&format!("<script nonce=\"{nonce}\">")));
    assert!(!page.body.contains("__NONCE__") && !page.body.contains("__API_TOKEN__"));
    let second = s.get("/", &cookie);
    assert!(!second.body.contains(nonce), "a nonce is never reused");
    for handler in [" onclick=", " onerror=", " onload=", "javascript:"] {
        assert!(!page.body.contains(handler), "{handler}");
    }
}

#[test]
fn bad_requests_do_no_harm() {
    let s = start("bad");
    let (cookie, token) = s.sign_in();
    let auth = cookie + &token;
    assert_eq!(s.post("/api/reveal", &auth, r#"{"path":"-a Calculator"}"#).status, 400, "not read as an option");
    assert_eq!(s.post("/api/peek", &auth, r#"{"rule":"logs","path":"/etc/passwd"}"#).status, 400);
    assert_eq!(s.post("/api/undo", &auth, r#"{"id":"../../etc/passwd"}"#).status, 400);
    assert_eq!(s.post("/api/session", &auth, r#"{"id":"../x"}"#).status, 400);
    assert_eq!(s.post("/api/scan", &auth, r#"{"roots":["/no/such/place"]}"#).status, 400);
    assert_eq!(s.post("/api/apply", &auth, r#"{"id":"made-up"}"#).status, 400);
    assert_eq!(s.post("/api/plan", &auth, "not json").status, 400);
    let huge = format!("POST /api/plan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 999999999\r\n{auth}\r\n", s.port);
    assert_eq!(s.send(&huge).status, 0, "dropped, not buffered");
    assert_eq!(s.get("/api/status", &auth).status, 200, "and the server is still up");
}

#[test]
fn a_hostile_file_name_stays_text_and_exports_safely() {
    let s = start("names");
    let (cookie, token) = s.sign_in();
    let auth = cookie + &token;
    let root = s.home.join("work");
    fs::create_dir_all(&root).unwrap();
    let evil = "=cmd|calc<img src=x onerror=alert(1)>.bin";
    fs::write(root.join(evil), vec![9u8; 4096]).unwrap();
    fs::write(root.join("twin.bin"), vec![9u8; 4096]).unwrap();
    let body = format!(r#"{{"roots":["{}"],"min_file_mb":0}}"#, root.display());
    assert_eq!(s.post("/api/scan", &auth, &body).status, 200);
    for _ in 0..200 {
        if s.get("/api/scan?brief=1", &auth).body.contains("\"scanning\":false") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let csv = s.get("/api/export?format=csv", &auth);
    assert_eq!(csv.status, 200);
    assert!(csv.head.contains("text/csv") && csv.head.contains("nosniff"));
    assert!(csv.body.contains("twin.bin"), "{}", csv.body);
    let page = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/ui.html")).unwrap();
    assert!(page.contains("const esc="));
}

#[test]
fn settings_are_cleaned_and_private() {
    let s = start("config");
    let (cookie, token) = s.sign_in();
    let auth = cookie + &token;
    let saved = s.post("/api/config", &auth, r#"{"theme":"<x>","exclude":["*.tmp"],"reference":["~/Archive"]}"#);
    assert_eq!(saved.status, 200, "{}", saved.body);
    assert!(saved.body.contains("\"theme\":\"auto\"") && saved.body.contains("*.tmp"));
    let file = s.home.join("state/config.json");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(file).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn a_formula_at_the_start_of_a_cell_is_neutralised() {
    assert_eq!(diskrelief::server::csv_cell("=1+1"), "\"'=1+1\"");
    assert_eq!(diskrelief::server::csv_cell("@x"), "\"'@x\"");
    assert_eq!(diskrelief::server::csv_cell("a\"b"), "\"a\"\"b\"");
    assert_eq!(diskrelief::server::csv_cell("/plain/path"), "\"/plain/path\"");
}
