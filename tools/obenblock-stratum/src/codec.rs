//! The stratum line protocol: bounded framing, request parsing and the
//! three message shapes the bridge writes.
//!
//! * **Framing** ([`LineReader`] / [`write_line`]): newline-delimited JSON
//!   over any tokio stream half. `MAX_LINE_BYTES` is enforced DURING
//!   accumulation, so a peer that never sends `\n` cannot grow a buffer
//!   without bound, and [`LineReader::next_line`] is cancel-safe (a partial
//!   line survives losing a `select!` arm).
//! * **Parsing** ([`parse_request`]): pure mapping of one untrusted line to
//!   typed values. Nothing here unwraps network input. The dialect's fields
//!   (job ids, nonces) are parsed in [`crate::dialect`].
//! * **Writing**: the objects have the fields, and the field order, of the
//!   reference bridge's Go structs (`gostratum/jsonrpc_event.go`):
//!
//! ```text
//!   response      : {"id":…,"result":…,"error":null}
//!   error         : {"id":…,"result":null,"error":[code,"message",null]}
//!   notification  : {"id":…,"jsonrpc":"2.0","method":…,"params":[…]}
//! ```

use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::types::{Line, PoolError, MAX_LINE_BYTES};

/// Bounded, cancellation-friendly line reader.
pub struct LineReader<R: AsyncBufRead + Unpin> {
    inner: R,
    /// Partial-line accumulator, kept across calls.
    buf: Vec<u8>,
}

impl<R: AsyncBufRead + Unpin> LineReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner, buf: Vec::with_capacity(512) }
    }

    /// Read one line, INCLUDING its trailing `\n` (a final unterminated line
    /// at EOF is delivered once without it).
    ///
    /// * `Ok(None)`: clean EOF with nothing buffered.
    /// * `Err(PoolError::Protocol)`: over `MAX_LINE_BYTES`, or not UTF-8.
    pub async fn next_line(&mut self) -> Result<Option<Line>, PoolError> {
        loop {
            let available = self.inner.fill_buf().await.map_err(PoolError::Io)?;
            if available.is_empty() {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                let bytes = std::mem::take(&mut self.buf);
                return String::from_utf8(bytes)
                    .map(Some)
                    .map_err(|_| PoolError::Protocol("non-utf8 stratum line".into()));
            }
            if let Some(i) = available.iter().position(|&b| b == b'\n') {
                self.buf.extend_from_slice(&available[..=i]);
                self.inner.consume(i + 1);
                if self.buf.len() > MAX_LINE_BYTES {
                    return Err(PoolError::Protocol(format!("stratum line exceeds {MAX_LINE_BYTES} bytes")));
                }
                let bytes = std::mem::take(&mut self.buf);
                return String::from_utf8(bytes)
                    .map(Some)
                    .map_err(|_| PoolError::Protocol("non-utf8 stratum line".into()));
            }
            let n = available.len();
            self.buf.extend_from_slice(available);
            self.inner.consume(n);
            if self.buf.len() > MAX_LINE_BYTES {
                return Err(PoolError::Protocol(format!("stratum line exceeds {MAX_LINE_BYTES} bytes")));
            }
        }
    }
}

/// Write one line, appending `\n` if missing, and flush.
pub async fn write_line<W: AsyncWrite + Unpin>(w: &mut W, line: &str) -> Result<(), PoolError> {
    w.write_all(line.as_bytes()).await.map_err(PoolError::Io)?;
    if !line.ends_with('\n') {
        w.write_all(b"\n").await.map_err(PoolError::Io)?;
    }
    w.flush().await.map_err(PoolError::Io)?;
    Ok(())
}

/// A parsed client request.
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    pub id: Value,
    pub method: String,
    pub params: Vec<Value>,
}

/// Parse one client line. `Ok(None)` for a blank line or a line without a
/// `method` (a stray response); `Err` for malformed JSON.
pub fn parse_request(line: &str) -> Result<Option<Request>, PoolError> {
    let t = line.trim();
    if t.is_empty() {
        return Ok(None);
    }
    let v: Value = serde_json::from_str(t).map_err(|e| PoolError::Protocol(format!("client parse: {e}")))?;
    let Some(method) = v.get("method").and_then(Value::as_str) else { return Ok(None) };
    let params = match v.get("params") {
        Some(Value::Array(a)) => a.clone(),
        Some(Value::Null) | None => Vec::new(),
        Some(other) => vec![other.clone()],
    };
    Ok(Some(Request { id: v.get("id").cloned().unwrap_or(Value::Null), method: method.to_string(), params }))
}

/// `{"id":…,"result":…,"error":null}`.
pub fn result_line(id: &Value, result: Value) -> String {
    format!(r#"{{"id":{id},"result":{result},"error":null}}"#)
}

/// `{"id":…,"result":null,"error":[code,"message",null]}`; `message` is JSON
/// escaped (it may echo client input).
pub fn error_line(id: &Value, code: i64, message: &str) -> String {
    format!(r#"{{"id":{id},"result":null,"error":[{code},{},null]}}"#, Value::String(message.to_string()))
}

/// A server message `{"id":…,"jsonrpc":"2.0","method":…,"params":…}`. The
/// reference sends `null` as the id of `mining.set_difficulty` and
/// `mining.set_extranonce`, and the job id (a number) as the id of
/// `mining.notify`.
pub fn notification_line(id: &Value, method: &str, params: Value) -> String {
    format!(r#"{{"id":{id},"jsonrpc":"2.0","method":{},"params":{params}}}"#, Value::String(method.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::BufReader;

    fn reader(bytes: &'static [u8]) -> LineReader<BufReader<&'static [u8]>> {
        LineReader::new(BufReader::new(bytes))
    }

    #[tokio::test]
    async fn reads_multiple_lines_then_eof() {
        let mut r = reader(b"{\"a\":1}\n{\"b\":2}\n");
        assert_eq!(r.next_line().await.unwrap().unwrap(), "{\"a\":1}\n");
        assert_eq!(r.next_line().await.unwrap().unwrap(), "{\"b\":2}\n");
        assert!(r.next_line().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn delivers_final_unterminated_line_then_eof() {
        let mut r = reader(b"no-newline-here");
        assert_eq!(r.next_line().await.unwrap().unwrap(), "no-newline-here");
        assert!(r.next_line().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn oversize_line_is_a_protocol_error() {
        let giant: &'static [u8] = Box::leak(vec![b'x'; MAX_LINE_BYTES + 10].into_boxed_slice());
        let mut r = LineReader::new(BufReader::new(giant));
        assert!(matches!(r.next_line().await, Err(PoolError::Protocol(_))));
    }

    #[tokio::test]
    async fn write_line_appends_newline_once() {
        let mut out: Vec<u8> = Vec::new();
        write_line(&mut out, "{\"x\":1}").await.unwrap();
        write_line(&mut out, "{\"y\":1}\n").await.unwrap();
        assert_eq!(out, b"{\"x\":1}\n{\"y\":1}\n");
    }

    #[test]
    fn parses_requests() {
        let r = parse_request(r#"{"id":1,"method":"mining.subscribe","params":["bmminer/2.0"]}"#).unwrap().unwrap();
        assert_eq!(r.id, json!(1));
        assert_eq!(r.method, "mining.subscribe");
        assert_eq!(r.params, vec![json!("bmminer/2.0")]);
        assert!(parse_request("   \n").unwrap().is_none());
        assert!(parse_request(r#"{"id":5,"result":true,"error":null}"#).unwrap().is_none());
        assert!(parse_request("{not json").is_err());
        // A missing params field is an empty list.
        assert!(parse_request(r#"{"id":2,"method":"mining.extranonce.subscribe"}"#).unwrap().unwrap().params.is_empty());
    }

    #[test]
    fn lines_have_the_reference_field_order() {
        assert_eq!(result_line(&json!(3), json!(true)), r#"{"id":3,"result":true,"error":null}"#);
        assert_eq!(result_line(&json!("a"), json!([true, "EthereumStratum/1.0.0"])),
                   r#"{"id":"a","result":[true,"EthereumStratum/1.0.0"],"error":null}"#);
        assert_eq!(error_line(&json!(4), 21, "Job not found"), r#"{"id":4,"result":null,"error":[21,"Job not found",null]}"#);
        assert_eq!(notification_line(&Value::Null, "mining.set_difficulty", json!([4096])),
                   r#"{"id":null,"jsonrpc":"2.0","method":"mining.set_difficulty","params":[4096]}"#);
        assert_eq!(notification_line(&json!(7), "mining.notify", json!(["7", [1, 2, 3, 4], 5])),
                   r#"{"id":7,"jsonrpc":"2.0","method":"mining.notify","params":["7",[1,2,3,4],5]}"#);
    }

    #[test]
    fn error_lines_escape_client_text() {
        let l = error_line(&json!(3), 20, "bad \"quote\"\nnewline");
        let v: Value = serde_json::from_str(&l).unwrap();
        assert_eq!(v["error"][1], json!("bad \"quote\"\nnewline"));
        assert!(!l.contains('\n'));
    }
}
