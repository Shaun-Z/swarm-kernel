//! An MCP server over stdio: one JSON-RPC 2.0 message per line. It serves both lifecycles of
//! MCP: `initialize` up to revision 2025-11-25, and `_meta` in every request from 2026-07-28 on.
//! One request is worked on at a time, and nothing but answers goes to the output.

use std::io::{self, BufRead, Write};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::tools::{self, Tools};

/// The longest line that is read. A longer one is thrown away and refused.
pub const MAX_LINE: usize = 1_048_576;

const OLD: [&str; 4] = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
const NEW: &str = "2026-07-28";
const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_KEY: &str = "io.modelcontextprotocol/serverInfo";
/// The tools do not change while the process runs.
const LIST_TTL_MS: u64 = 3_600_000;

const PARSE: i64 = -32_700;
const REQUEST: i64 = -32_600;
const METHOD: i64 = -32_601;
const PARAMS: i64 = -32_602;
const VERSION: i64 = -32_022;

enum Line {
    Text(Vec<u8>),
    TooLong,
}

/// Reads one line of at most `max` bytes. `None` at the end of the input.
fn line(input: &mut impl BufRead, max: usize) -> io::Result<Option<Line>> {
    let mut out = Vec::new();
    let mut long = false;
    loop {
        let buf = match input.fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            buf => buf?,
        };
        if buf.is_empty() {
            // A line without its end is no message: the client stopped in the middle of it.
            return Ok(None);
        }
        let end = buf.iter().position(|b| *b == b'\n');
        let part = buf.get(..end.unwrap_or(buf.len())).unwrap_or_default();
        long |= out.len().saturating_add(part.len()) > max;
        if long {
            out = Vec::new();
        } else {
            out.extend_from_slice(part);
        }
        let used = part.len().saturating_add(usize::from(end.is_some()));
        input.consume(used);
        if end.is_some() {
            return Ok(Some(if long { Line::TooLong } else { Line::Text(out) }));
        }
    }
}

fn read_lines(mut input: impl BufRead, lines: &SyncSender<Line>) {
    while let Ok(Some(line)) = line(&mut input, MAX_LINE) {
        if lines.send(line).is_err() {
            return;
        }
    }
}

/// Answers until the input ends. Meanwhile it closes a kernel connection that nobody uses.
pub fn serve(
    input: impl BufRead + Send + 'static,
    output: &mut impl Write,
    tools: Tools,
) -> io::Result<()> {
    let (to, lines) = sync_channel(4);
    std::thread::Builder::new()
        .name("stdin".into())
        .spawn(move || read_lines(input, &to))?;
    let mut server = Server { tools };
    while let Some(line) = server.next(&lines) {
        let answer = match line {
            Line::Text(text) => server.answer(&text),
            Line::TooLong => Some(error(Value::Null, REQUEST, "The line is too long.")),
        };
        if let Some(answer) = answer {
            writeln!(output, "{answer}")?;
            output.flush()?;
        }
    }
    Ok(())
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

#[derive(Debug)]
struct Server {
    tools: Tools,
}

impl Server {
    fn next(&mut self, lines: &Receiver<Line>) -> Option<Line> {
        loop {
            let Some(wait) = self.tools.agent().idle_in() else {
                return lines.recv().ok();
            };
            match lines.recv_timeout(wait) {
                Ok(line) => return Some(line),
                Err(RecvTimeoutError::Timeout) => self.tools.agent().close_idle(),
                Err(RecvTimeoutError::Disconnected) => return None,
            }
        }
    }

    /// The answer to one line, or `None` for a notification.
    fn answer(&mut self, line: &[u8]) -> Option<Value> {
        let Ok(message) = serde_json::from_slice::<Value>(line) else {
            return Some(match id_of(line) {
                None => error(Value::Null, PARSE, "This is not JSON."),
                Some(id) => error(id, PARSE, UNREADABLE),
            });
        };
        let Value::Object(mut message) = message else {
            // Also a batch, which only one old revision had.
            return Some(error(Value::Null, REQUEST, "One JSON object per line."));
        };
        let known = message
            .get("id")
            .filter(|id| id.is_string() || id.is_number());
        let id = known.cloned().unwrap_or_default();
        let method = message.get("method").and_then(Value::as_str);
        let (Some("2.0"), Some(method)) = (message.get("jsonrpc").and_then(Value::as_str), method)
        else {
            // This server asks nothing, so an answer belongs to nothing.
            let answer = message.contains_key("result") || message.contains_key("error");
            return (!answer).then(|| error(id, REQUEST, "This is no JSON-RPC 2.0 request."));
        };
        let method = method.to_owned();
        if !message.contains_key("id") {
            return None;
        }
        if id.is_null() {
            return Some(error(id, REQUEST, "`id` has to be a string or a number."));
        }
        let params = match message.remove("params") {
            None => Map::new(),
            Some(Value::Object(params)) => params,
            Some(_) => return Some(error(id, PARAMS, "`params` has to be an object.")),
        };
        Some(match self.result(&method, params) {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err(mut e) => {
                if let Some(e) = e.as_object_mut() {
                    e.insert("id".into(), id);
                }
                e
            }
        })
    }

    fn result(&mut self, method: &str, mut params: Map<String, Value>) -> Result<Value, Value> {
        let fail = |code, text: &str| Err(error(Value::Null, code, text));
        let new = is_new(method, &params)?;
        let mut result = match method {
            "initialize" if !new => {
                let asked = params.get("protocolVersion").and_then(Value::as_str);
                let newest = OLD.last().copied();
                let version = OLD.iter().copied().find(|v| Some(*v) == asked).or(newest);
                return Ok(
                    json!({"protocolVersion": version, "capabilities": {"tools": {}},
                    "serverInfo": server(), "instructions": INSTRUCTIONS}),
                );
            }
            "ping" if !new => return Ok(json!({})),
            "server/discover" => json!({"supportedVersions": [NEW], "capabilities": {"tools": {}},
                "instructions": INSTRUCTIONS, "ttlMs": LIST_TTL_MS, "cacheScope": "public"}),
            "tools/list" => {
                if params.get("cursor").is_some_and(|c| !c.is_null()) {
                    return fail(PARAMS, "There is no such page.");
                }
                let mut list = json!({"tools": tools::definitions()});
                if new && let Some(list) = list.as_object_mut() {
                    list.insert("ttlMs".into(), json!(LIST_TTL_MS));
                    list.insert("cacheScope".into(), json!("public"));
                }
                list
            }
            "tools/call" => {
                let input = match params.remove("arguments") {
                    None | Some(Value::Null) => Map::new(),
                    Some(Value::Object(input)) => input,
                    Some(_) => return fail(PARAMS, "`arguments` has to be an object."),
                };
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let Some(answer) = self.tools.call(name, input) else {
                    return fail(PARAMS, "Unknown tool.");
                };
                json!({"content": [{"type": "text", "text": answer.text}],
                    "isError": answer.is_error})
            }
            _ => return fail(METHOD, "Unknown method."),
        };
        if new && let Some(result) = result.as_object_mut() {
            result.insert("resultType".into(), json!("complete"));
            result.insert("_meta".into(), json!({SERVER_KEY: server()}));
        }
        Ok(result)
    }
}

/// The `id` of a request that has something in it which no string or value here can hold. Without
/// its `id` a client could not tell which of its requests has ended.
fn id_of(line: &[u8]) -> Option<Value> {
    /// All other fields are passed over without a look at what they stand for.
    #[derive(Deserialize)]
    struct Request {
        id: Value,
    }
    let id = serde_json::from_slice::<Request>(line).ok()?.id;
    (id.is_string() || id.is_number()).then_some(id)
}

const UNREADABLE: &str = "This request has text or a value that cannot be read, for example half \
of a character that is written as two \\u escapes, or too many levels. Nothing was done.";

const INSTRUCTIONS: &str = "Messages between the members of your swarm. Call `swarm_inbox` at \
the start, between steps and before you finish.";

fn server() -> Value {
    json!({"name": "swarm-kernel", "version": env!("CARGO_PKG_VERSION")})
}

/// Whether a request follows the lifecycle without `initialize`. Such a request names its
/// version itself, and `server/discover` exists only there.
fn is_new(method: &str, params: &Map<String, Value>) -> Result<bool, Value> {
    let meta = |key: &str| params.get("_meta").and_then(|m| m.get(key));
    let version = meta(VERSION_KEY);
    if version.is_none() && meta(CAPABILITIES_KEY).is_none() && method != "server/discover" {
        return Ok(false);
    }
    let missing = || {
        let text = "`_meta` has to hold the protocol version and the client capabilities.";
        error(Value::Null, PARAMS, text)
    };
    let version = version.and_then(Value::as_str).ok_or_else(missing)?;
    // A client of an old revision may name its version here too.
    if OLD.contains(&version) && method != "server/discover" {
        return Ok(false);
    }
    if version != NEW {
        let mut e = error(Value::Null, VERSION, "Unsupported protocol version");
        if let Some(e) = e.get_mut("error").and_then(Value::as_object_mut) {
            let data = json!({"supported": [NEW], "requested": version});
            e.insert("data".into(), data);
        }
        return Err(e);
    }
    if meta(CAPABILITIES_KEY).is_some_and(Value::is_object) {
        Ok(true)
    } else {
        Err(missing())
    }
}
