use std::{io, time::Duration};

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(30))
        .build()
}

pub(crate) fn get(url: &str, token: Option<&str>, accept: &str) -> io::Result<String> {
    let agent = agent();
    let mut request = agent
        .get(url)
        .set("User-Agent", "defenderemus")
        .set("Accept", accept);
    if let Some(token) = token {
        if token.contains(['\r', '\n']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "token contains newline",
            ));
        }
        let scheme = if url.starts_with("https://api.github.com/") {
            "Bearer"
        } else {
            "token"
        };
        request = request.set("Authorization", &format!("{scheme} {token}"));
    }
    request
        .call()
        .map_err(|error| io::Error::other(format!("HTTP request failed: {error}")))?
        .into_string()
}

pub(crate) fn post_json(url: &str, body: &serde_json::Value) -> io::Result<serde_json::Value> {
    agent()
        .post(url)
        .set("User-Agent", "defenderemus")
        .send_json(body.clone())
        .map_err(|error| io::Error::other(format!("HTTP request failed: {error}")))?
        .into_json()
        .map_err(io::Error::other)
}

pub(crate) fn encode_path(value: &str, slash: bool) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.' | b'~')
                || (slash && b == b'/')
            {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
