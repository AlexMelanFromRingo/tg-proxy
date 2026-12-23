//! Telegram's HTTP transport (`POST /api`, port 80), used by Telegram Desktop next
//! to plain TCP.
//!
//! The web gateway speaks the very same transport over TLS, only under another name:
//! `https://venus.web.telegram.org/apiw1` for DC2, and so on. So a request needs a new
//! path and `Host`; its body and the whole response travel untouched, and what is
//! particular to HTTP keeps working: `http_wait` long polls are held open, an unknown
//! auth key is a 404. (Wrapping the bodies into the *WebSocket* transport instead
//! does not work: `http_wait` is an error there and is answered at once, which sends
//! the client into a busy loop of polls.)

use std::io;

/// Path the gateway serves the HTTP transport on.
const GATEWAY_PATH: &str = "/apiw1";
const MAX_HEAD: usize = 32 * 1024;

/// Does a client stream start with an HTTP-transport request?
pub fn is_api_request(data: &[u8]) -> bool {
    data.starts_with(b"POST /api ")
}

/// Does a client stream start with an HTTP request of any kind?
pub fn is_http(data: &[u8]) -> bool {
    [&b"POST "[..], b"GET ", b"HEAD ", b"OPTIONS "].iter().any(|p| data.starts_with(p))
}

/// Redirects a client's stream of `POST /api` requests to the gateway: fed the bytes
/// as they arrive, cut anywhere, it returns what to send on.
pub struct HttpRewriter {
    host: String,
    /// The head of the next request, as far as it has arrived.
    head: Vec<u8>,
    /// Bytes of the current request's body still to come.
    body_left: u64,
}

impl HttpRewriter {
    pub fn new(host: impl Into<String>) -> Self {
        Self { host: host.into(), head: Vec::new(), body_left: 0 }
    }

    pub fn push(&mut self, mut data: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(data.len() + 64);
        while !data.is_empty() {
            if self.body_left > 0 {
                let n = data.len().min(usize::try_from(self.body_left).unwrap_or(usize::MAX));
                out.extend_from_slice(&data[..n]);
                self.body_left -= n as u64;
                data = &data[n..];
                continue;
            }
            // The terminator may straddle two reads: look again at the last three bytes.
            let seen = self.head.len();
            self.head.extend_from_slice(data);
            let from = seen.saturating_sub(3);
            let Some(i) = self.head[from..].windows(4).position(|w| w == b"\r\n\r\n") else {
                if self.head.len() > MAX_HEAD {
                    return Err(invalid("HTTP request head too large"));
                }
                break;
            };
            let end = from + i + 4;
            data = &data[end - seen..];
            self.body_left = rewrite_head(&self.head[..end], &self.host, &mut out)?;
            self.head.clear();
        }
        Ok(out)
    }
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// Append the rewritten `head` to `out`; returns the length of the body that follows.
fn rewrite_head(head: &[u8], host: &str, out: &mut Vec<u8>) -> io::Result<u64> {
    let text = std::str::from_utf8(head).map_err(|_| invalid("HTTP request head is not text"))?;
    let mut lines = text.split("\r\n").take_while(|l| !l.is_empty());
    let version = lines
        .next()
        .and_then(|l| l.strip_prefix("POST /api "))
        .ok_or_else(|| invalid("not an HTTP-transport request"))?;
    out.extend_from_slice(format!("POST {GATEWAY_PATH} {version}\r\nHost: {host}\r\n").as_bytes());

    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or_else(|| invalid("bad HTTP header"))?;
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        // Where a body ends must be beyond doubt, or the next request is misread.
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(invalid("chunked HTTP requests are not supported"));
        }
        if name.eq_ignore_ascii_case("content-length") {
            let n: u64 = value.trim().parse().map_err(|_| invalid("bad Content-Length"))?;
            if length.replace(n).is_some() {
                return Err(invalid("repeated Content-Length"));
            }
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    length.ok_or_else(|| invalid("HTTP request without a Content-Length"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "venus.web.telegram.org";

    fn request(body: &str) -> String {
        format!("POST /api HTTP/1.1\r\nhost: 149.154.167.51\r\nContent-Length: {}\r\nX: y\r\n\r\n{body}", body.len())
    }

    fn expected(body: &str) -> String {
        format!("POST /apiw1 HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {}\r\nX: y\r\n\r\n{body}", body.len())
    }

    #[test]
    fn recognises_requests() {
        assert!(is_api_request(b"POST /api HTTP/1.1\r\n"));
        assert!(!is_api_request(b"POST /apiw1 HTTP/1.1\r\n") && !is_api_request(b"GET /api HTTP/1.1\r\n"));
        assert!(is_http(b"GET / HTTP/1.1\r\n") && !is_http(&[0x16, 3, 1, 2]));
    }

    #[test]
    fn rewrites_a_stream_however_it_is_cut() {
        // Bodies are opaque: one is empty, one looks like a request itself.
        let bodies = ["hello", "", "POST /api HTTP/1.1\r\n\r\n", "\r\n\r\n"];
        let input: String = bodies.iter().map(|b| request(b)).collect();
        let want: String = bodies.iter().map(|b| expected(b)).collect();
        for step in 1..=input.len() {
            let mut rw = HttpRewriter::new(HOST);
            let mut out = Vec::new();
            for chunk in input.as_bytes().chunks(step) {
                out.extend(rw.push(chunk).unwrap());
            }
            assert_eq!(String::from_utf8(out).unwrap(), want, "chunks of {step}");
        }
    }

    #[test]
    fn refuses_what_it_cannot_delimit() {
        for bad in [
            "GET /api HTTP/1.1\r\n\r\n",
            "POST /other HTTP/1.1\r\nContent-Length: 1\r\n\r\n",
            "POST /api HTTP/1.1\r\n\r\n",
            "POST /api HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
            "POST /api HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "POST /api HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert!(HttpRewriter::new(HOST).push(bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert!(HttpRewriter::new(HOST).push(&vec![b'a'; MAX_HEAD + 1]).is_err(), "endless head");
    }
}
