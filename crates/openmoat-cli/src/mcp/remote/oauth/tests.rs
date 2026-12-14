//! The OAuth sign-in (ADR-137): PKCE, the metadata checks, the issuer check
//! of the authorization response, the token answer, and the whole flow and a
//! renewal against a local authorization server. The last bind loopback
//! ports, which some sandboxes refuse: those tests skip there and run in CI.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use openmoat_core::{EvalContext, Policy};
use serde_json::{Value, json};

use super::metadata::{self, Issuer};
use super::*;
use crate::mcp::remote::{endpoint, loopback};

fn ctx() -> EvalContext {
    EvalContext {
        home: "/home/u".to_owned(),
        project: None,
        real_home: None,
        real_project: None,
        moved_dirs: Vec::new(),
        cwd: "/home/u".to_owned(),
        case_insensitive_paths: false,
    }
}

fn probe(url: &str, policy: &str) -> Transport {
    Transport::new(
        endpoint(url).unwrap(),
        None,
        &Policy::parse(policy).unwrap(),
        ctx(),
        Box::new(openmoat_proxy::SystemResolver),
        Duration::from_secs(5),
    )
    .unwrap()
}

/// A loopback listener, or `None` (the test skips) where binding is refused.
fn bind() -> Option<TcpListener> {
    match TcpListener::bind("127.0.0.1:0") {
        Ok(listener) => Some(listener),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!("skipped: this sandbox refuses binding a loopback port ({e})");
            None
        }
        Err(e) => panic!("binding a loopback port: {e}"),
    }
}

#[test]
fn pkce_s256_matches_rfc_7636() {
    // RFC 7636 Appendix B.
    let pair = Pkce::from_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    assert_eq!(
        pair.challenge,
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    let a = Pkce::new().unwrap();
    let b = Pkce::new().unwrap();
    assert_eq!(a.verifier.len(), 43, "32 random bytes");
    assert!(
        a.verifier
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    );
    assert_ne!(a.verifier.as_str(), b.verifier.as_str());
    assert_eq!(Pkce::from_verifier(&a.verifier).challenge, a.challenge);
}

fn issuer_doc(issuer: &str) -> Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "registration_endpoint": format!("{issuer}/register"),
        "code_challenge_methods_supported": ["S256"],
        "response_types_supported": ["code"],
    })
}

#[test]
fn authorization_server_metadata_must_name_itself_exactly_and_offer_s256() {
    let issuer = "https://auth.example.com/tenant1";
    let ok = metadata::check(issuer, issuer_doc(issuer).to_string().as_bytes()).unwrap();
    assert_eq!(ok.token_endpoint, "https://auth.example.com/tenant1/token");
    let bad = |doc: Value| metadata::check(issuer, doc.to_string().as_bytes()).is_err();
    // Another issuer, or the same one spelt another way: not used.
    assert!(bad(issuer_doc("https://evil.example")));
    assert!(bad(issuer_doc("https://auth.example.com/tenant1/")));
    assert!(bad(issuer_doc("https://AUTH.example.com/tenant1")));
    let mut no_pkce = issuer_doc(issuer);
    no_pkce["code_challenge_methods_supported"] = json!(["plain"]);
    assert!(bad(no_pkce));
    let mut absent = issuer_doc(issuer);
    absent
        .as_object_mut()
        .unwrap()
        .remove("code_challenge_methods_supported");
    assert!(bad(absent));
    for (key, url) in [
        ("token_endpoint", "http://auth.example.com/token"),
        ("token_endpoint", "https://user:pw@auth.example.com/token"),
        ("authorization_endpoint", "javascript:alert(1)"),
        (
            "registration_endpoint",
            "https://metadata.google.internal/register",
        ),
        ("token_endpoint", "https://2852039166/token"),
    ] {
        let mut doc = issuer_doc(issuer);
        doc[key] = json!(url);
        assert!(bad(doc), "{key}: {url}");
    }
}

#[test]
fn authorization_server_metadata_is_looked_for_where_mcp_says() {
    let paths = |issuer: &str| -> Vec<String> {
        metadata::places(&endpoint(issuer).unwrap())
            .into_iter()
            .map(|e| e.path)
            .collect()
    };
    assert_eq!(
        paths("https://auth.example.com/tenant1"),
        [
            "/.well-known/oauth-authorization-server/tenant1",
            "/.well-known/openid-configuration/tenant1",
            "/tenant1/.well-known/openid-configuration",
        ]
    );
    assert_eq!(
        paths("https://auth.example.com"),
        [
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
        ]
    );
}

/// An authorization server on a private address or a cloud metadata service
/// is never asked: the connect refuses it before a connection.
#[test]
fn an_authorization_server_on_a_private_or_metadata_address_is_refused() {
    let t = probe("https://mcp.example.com/mcp", "version: 1\n");
    for issuer in [
        "https://169.254.169.254",
        "https://10.1.2.3/tenant",
        "https://[fe80::1]",
        "https://100.100.100.200",
        "http://127.0.0.1:9",
    ] {
        let err = metadata::authorization_server(&t, issuer).expect_err(issuer);
        let text = format!("{err:#}");
        assert!(
            text.contains("resolves to") || text.contains("never"),
            "{issuer}: {text}"
        );
    }
    for issuer in [
        "https://metadata.google.internal",
        "https://0xa9.0xfe.0xa9.0xfe",
    ] {
        assert!(
            metadata::authorization_server(&t, issuer).is_err(),
            "{issuer}"
        );
    }
}

fn issuer(sends_iss: bool) -> Issuer {
    Issuer {
        issuer: "https://auth.example.com".to_owned(),
        authorization_endpoint: "https://auth.example.com/authorize".to_owned(),
        token_endpoint: "https://auth.example.com/token".to_owned(),
        registration_endpoint: None,
        scopes_supported: Vec::new(),
        sends_iss,
    }
}

/// RFC 9207 as MCP's table applies it, with no normalisation.
#[test]
fn the_authorization_response_must_come_from_the_recorded_issuer() {
    let params = |iss: Option<&str>| -> loopback::Params {
        let mut p = vec![("code".to_owned(), "c".to_owned())];
        if let Some(iss) = iss {
            p.push(("iss".to_owned(), iss.to_owned()));
        }
        p
    };
    let good = Some("https://auth.example.com");
    for sends in [true, false] {
        assert!(issuer_matches(&issuer(sends), &params(good)).is_ok());
        for bad in [
            "https://evil.example",
            "https://auth.example.com/",
            "https://AUTH.example.com",
            "https://auth.example.com:443",
        ] {
            assert!(
                issuer_matches(&issuer(sends), &params(Some(bad))).is_err(),
                "{bad}"
            );
        }
    }
    assert!(issuer_matches(&issuer(true), &params(None)).is_err());
    assert!(issuer_matches(&issuer(false), &params(None)).is_ok());
    let decoded = loopback::decode_query("iss=https%3A%2F%2Fauth.example.com&code=a+b");
    assert_eq!(loopback::value(&decoded, "iss"), good);
    assert_eq!(loopback::value(&decoded, "code"), Some("a b"));
}

#[test]
fn the_resource_is_the_servers_canonical_url() {
    assert_eq!(
        canonical("HTTPS://MCP.Example.com/Mcp"),
        "https://mcp.example.com/Mcp"
    );
    assert_eq!(
        canonical("https://mcp.example.com/"),
        "https://mcp.example.com"
    );
    assert_eq!(
        canonical("https://mcp.example.com:8443/v1?t=a"),
        "https://mcp.example.com:8443/v1?t=a"
    );
}

#[test]
fn a_token_answer_must_be_a_bearer_token_openmoat_can_send() {
    let t = random(24).unwrap();
    let ok =
        json!({"access_token": t, "token_type": "Bearer", "expires_in": 60, "refresh_token": "r1"});
    let read = token::read(ok.to_string().as_bytes(), 1_000).unwrap();
    assert_eq!(read.access_token.as_str(), t);
    assert_eq!(read.expires_at_ms, Some(61_000));
    assert_eq!(read.refresh_token.as_deref(), Some("r1"));
    for bad in [
        json!({"access_token": t, "token_type": "mac"}),
        json!({"access_token": "a b", "token_type": "bearer"}),
        json!({"access_token": "a\r\nX-Injected: 1", "token_type": "bearer"}),
        json!({"access_token": "", "token_type": "bearer"}),
        json!({"token_type": "bearer"}),
    ] {
        assert!(token::read(bad.to_string().as_bytes(), 0).is_err(), "{bad}");
    }
}

/// A made-up token, generated at run time.
fn made_up() -> String {
    format!("tok{}", random(18).unwrap())
}

/// Secrets never show in what OpenMoat prints or records: the record's and
/// the sign-in's debug forms, and the audit log's redaction of what a token
/// request would carry.
#[test]
fn tokens_never_reach_the_audit_log_or_a_message() {
    let (access, refresh) = (made_up(), made_up());
    let mut record = crate::mcp::remote::Record::new("https://mcp.example.com/mcp");
    record.token = Some(access.clone());
    record.sign_in = Some(SignIn {
        issuer: "https://auth.example.com".to_owned(),
        token_endpoint: "https://auth.example.com/token".to_owned(),
        client_id: "c".to_owned(),
        client_secret: Some(made_up()),
        refresh_token: Some(refresh.clone()),
        expires_at_ms: None,
        resource: "https://mcp.example.com/mcp".to_owned(),
        scope: None,
    });
    let shown = format!("{record:?}");
    assert!(
        !shown.contains(&access) && !shown.contains(&refresh),
        "{shown}"
    );
    for text in [
        format!("Authorization: Bearer {access}"),
        format!("grant_type=refresh_token&refresh_token={refresh}&client_id=c"),
        json!({"access_token": access, "refresh_token": refresh}).to_string(),
    ] {
        let kept = openmoat_audit::redact(&text);
        assert!(
            !kept.contains(&access) && !kept.contains(&refresh),
            "{kept}"
        );
    }
}

/// What the local authorization server saw.
#[derive(Default)]
struct Seen {
    challenge: Option<String>,
    token_requests: Vec<String>,
    paths: Vec<String>,
}

/// One HTTP request: its path and body.
fn read_request(stream: &mut TcpStream) -> (String, String) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut first = String::new();
    reader.read_line(&mut first).unwrap();
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let path = first.split(' ').nth(1).unwrap_or("").to_owned();
    (path, String::from_utf8(body).unwrap())
}

fn reply(stream: &mut TcpStream, status: u16, body: &Value) {
    let body = body.to_string();
    let answer = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(answer.as_bytes()).unwrap();
}

/// A local MCP server's metadata and its authorization server on one port,
/// with the registration answering `registered` redirect URIs (`None`: the
/// one sent).
fn serve(listener: TcpListener, registered: Option<Value>) -> Arc<Mutex<Seen>> {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let state = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let (path, body) = read_request(&mut stream);
            state.lock().unwrap().paths.push(path.clone());
            match path.as_str() {
                "/.well-known/oauth-protected-resource/mcp" => reply(
                    &mut stream,
                    200,
                    &json!({"resource": format!("{base}/mcp"), "authorization_servers": [base],
                        "scopes_supported": ["files:read"]}),
                ),
                "/.well-known/oauth-authorization-server" => {
                    let mut doc = issuer_doc(&base);
                    doc["authorization_response_iss_parameter_supported"] = json!(true);
                    reply(&mut stream, 200, &doc);
                }
                "/register" => {
                    let sent: Value = serde_json::from_str(&body).unwrap();
                    let uris = registered
                        .clone()
                        .unwrap_or_else(|| sent["redirect_uris"].clone());
                    reply(
                        &mut stream,
                        201,
                        &json!({"client_id": "openmoat-1", "redirect_uris": uris}),
                    );
                }
                "/token" => {
                    let form = loopback::decode_query(&body);
                    let challenge = state.lock().unwrap().challenge.clone();
                    let verified = loopback::value(&form, "code_verifier")
                        .map(|v| Pkce::from_verifier(v).challenge);
                    let grant = loopback::value(&form, "grant_type")
                        .unwrap_or("")
                        .to_owned();
                    state.lock().unwrap().token_requests.push(body.clone());
                    let ok = match grant.as_str() {
                        "authorization_code" => verified.is_some() && verified == challenge,
                        "refresh_token" => loopback::value(&form, "refresh_token") == Some("r-1"),
                        _ => false,
                    };
                    if ok {
                        let token = if grant == "refresh_token" {
                            "renewed-1"
                        } else {
                            "access-1"
                        };
                        reply(
                            &mut stream,
                            200,
                            &json!({"access_token": token, "token_type": "Bearer",
                            "expires_in": 3600, "refresh_token": "r-1"}),
                        );
                    } else {
                        reply(&mut stream, 400, &json!({"error": "invalid_grant"}));
                    }
                }
                _ => reply(&mut stream, 404, &json!({})),
            }
        }
    });
    seen
}

/// The browser: take the authorization URL, check what it asks for, and come
/// back to the redirect URI with a code, the state and `iss`.
fn browser(seen: &Arc<Mutex<Seen>>, iss: Option<String>) -> impl FnMut(&str) -> Result<()> {
    let seen = Arc::clone(seen);
    move |url: &str| {
        let query = loopback::decode_query(url.split_once('?').unwrap().1);
        let get = |n: &str| loopback::value(&query, n).unwrap().to_owned();
        assert_eq!(get("response_type"), "code");
        assert_eq!(get("code_challenge_method"), "S256");
        assert!(get("resource").ends_with("/mcp"), "{url}");
        assert_eq!(get("scope"), "files:read");
        seen.lock().unwrap().challenge = Some(get("code_challenge"));
        let redirect = get("redirect_uri");
        assert!(redirect.starts_with("http://127.0.0.1:") && redirect.ends_with("/callback"));
        let mut back = format!("{redirect}?code=c-1&state={}", get("state"));
        if let Some(iss) = &iss {
            back = format!("{back}&iss={}", encode::percent(iss));
        }
        let path = back.trim_start_matches("http://");
        let (host, path) = path.split_once('/').unwrap();
        std::thread::spawn({
            let (host, path) = (host.to_owned(), path.to_owned());
            move || {
                // A wrong path and a wrong state first: both are refused and
                // the listener goes on waiting for the one answer.
                for wrong in ["/elsewhere?code=x", "/callback?code=x&state=nope"] {
                    let mut s = TcpStream::connect(&host).unwrap();
                    write!(s, "GET {wrong} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
                    let mut answer = String::new();
                    let _ = s.read_to_string(&mut answer);
                    assert!(!answer.starts_with("HTTP/1.1 200"), "{answer}");
                }
                let mut s = TcpStream::connect(&host).unwrap();
                write!(s, "GET /{path} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
                let mut answer = String::new();
                let _ = s.read_to_string(&mut answer);
            }
        });
        Ok(())
    }
}

fn local(listener: &TcpListener) -> (String, Transport) {
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}/mcp");
    let policy =
        format!("version: 1\nallow:\n  - {{ id: local-auth, net: [\"127.0.0.1:{port}\"] }}\n");
    let t = probe(&url, &policy);
    (url, t)
}

const OPTIONS: Options<'static> = Options {
    client_id: None,
    scope: None,
    wait: Duration::from_secs(20),
};

/// The whole sign-in against a local server: metadata, registration, PKCE
/// checked by the token endpoint, the issuer, then a renewal with no person
/// that goes to the recorded token endpoint for the same resource.
#[test]
fn a_person_signs_in_and_a_renewal_stays_bound_to_the_same_server() {
    let Some(listener) = bind() else { return };
    let (url, t) = local(&listener);
    let issuer = url.trim_end_matches("/mcp").to_owned();
    let seen = serve(listener, None);
    let server = endpoint(&url).unwrap();
    let mut show = browser(&seen, Some(issuer.clone()));
    let grant = sign_in(&t, &server, &url, &OPTIONS, &mut show).unwrap();
    assert_eq!(grant.access_token.as_str(), "access-1");
    let mut signed = grant.sign_in;
    assert_eq!(signed.issuer, issuer);
    assert_eq!(signed.client_id, "openmoat-1");
    assert_eq!(signed.resource, url);
    assert_eq!(signed.token_endpoint, format!("{issuer}/token"));
    assert_eq!(signed.refresh_token.as_deref(), Some("r-1"));
    let before = seen.lock().unwrap().paths.len();
    let renewed = refresh(&t, &mut signed).unwrap();
    assert_eq!(renewed.as_str(), "renewed-1");
    let seen = seen.lock().unwrap();
    // The renewal asked nothing but the recorded token endpoint, for the
    // recorded resource: no metadata was read again.
    assert_eq!(seen.paths[before..], ["/token"]);
    let form = loopback::decode_query(seen.token_requests.last().unwrap());
    assert_eq!(loopback::value(&form, "resource"), Some(url.as_str()));
    assert_eq!(loopback::value(&form, "client_id"), Some("openmoat-1"));
    let first = loopback::decode_query(&seen.token_requests[0]);
    assert_eq!(loopback::value(&first, "resource"), Some(url.as_str()));
    assert!(
        loopback::value(&first, "redirect_uri")
            .unwrap()
            .starts_with("http://127.0.0.1:")
    );
}

/// An answer naming another issuer is refused before the code goes to the
/// token endpoint.
#[test]
fn an_answer_from_another_issuer_never_reaches_the_token_endpoint() {
    let Some(listener) = bind() else { return };
    let (url, t) = local(&listener);
    let seen = serve(listener, None);
    let mut show = browser(&seen, Some("https://evil.example".to_owned()));
    let err = sign_in(&t, &endpoint(&url).unwrap(), &url, &OPTIONS, &mut show).unwrap_err();
    assert!(
        format!("{err:#}").contains("another authorization server"),
        "{err:#}"
    );
    assert_eq!(seen.lock().unwrap().token_requests, Vec::<String>::new());
    // The server says it names itself, so an answer without `iss` is refused too.
    let Some(listener) = bind() else { return };
    let (url, t) = local(&listener);
    let seen = serve(listener, None);
    let mut show = browser(&seen, None);
    assert!(sign_in(&t, &endpoint(&url).unwrap(), &url, &OPTIONS, &mut show).is_err());
    assert_eq!(seen.lock().unwrap().token_requests, Vec::<String>::new());
}

/// A registration that comes back with another redirect URI is not used.
#[test]
fn a_registration_with_another_redirect_uri_is_refused() {
    let Some(listener) = bind() else { return };
    let (url, t) = local(&listener);
    let seen = serve(listener, Some(json!(["http://127.0.0.1:1/elsewhere"])));
    let mut show = |_: &str| -> Result<()> { panic!("no browser for a refused registration") };
    let err = sign_in(&t, &endpoint(&url).unwrap(), &url, &OPTIONS, &mut show).unwrap_err();
    assert!(format!("{err:#}").contains("redirect"), "{err:#}");
    assert_eq!(seen.lock().unwrap().token_requests, Vec::<String>::new());
}

/// A token endpoint's error text is never shown: only its code.
#[test]
fn a_token_endpoint_error_is_named_by_its_code_alone() {
    let Some(listener) = bind() else { return };
    let (url, t) = local(&listener);
    let _seen = serve(listener, None);
    let secret = made_up();
    let mut signed = SignIn {
        issuer: url.clone(),
        token_endpoint: url.replace("/mcp", "/token"),
        client_id: "c".to_owned(),
        client_secret: None,
        refresh_token: Some(secret.clone()),
        expires_at_ms: None,
        resource: url.clone(),
        scope: None,
    };
    let err = format!("{:#}", refresh(&t, &mut signed).unwrap_err());
    assert!(
        err.contains("invalid_grant") && !err.contains(&secret),
        "{err}"
    );
}
