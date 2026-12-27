//! The five tools of an agent: `swarm_send`, `swarm_inbox`, `swarm_read`, `swarm_ack` and
//! `swarm_info`. What a tool returns is JSON text for a model. Only the field `status` and the
//! fields beside it speak about the kernel; everything that a member wrote stands in
//! `from_member`.

use std::collections::BTreeMap;
use std::time::Instant;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use swarm_kernel_core::ErrorCode;
use swarm_kernel_core::ids::{MemberId, NodeId, SwarmId, ThreadId};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::text::{Body, Cursor, Positive, Str, Summary, ThreadTitle};
use swarm_kernel_proto::wire::{MessageIdWire, Tag};

use crate::agent::{Agent, Done, Failed, Options, Why};
use crate::connection::{Object, Refusal};
use crate::memory::{Bodies, Content, Fate, Sends, content};
use crate::texts;
use crate::time::utc;
use crate::{escape, key};

/// The most bytes in one result, by default, and what a caller may choose. Harnesses cut a
/// result that is too long for them, and what they cut away would still count as read.
pub const RESULT_BYTES: usize = 16_384;
pub const MIN_RESULT_BYTES: usize = 8_192;
pub const MAX_RESULT_BYTES: usize = 1_048_576;

/// Room for everything of an inbox result but its messages.
const HEADER: usize = 1_024;
/// Below this, no further page is asked for: a message without its body may take so much.
const ONE_MORE: usize = 4_096;
/// Text grows by the escape to at most three times its size, but U+007F to six times. A page
/// where that is too much goes out with fewer bodies.
const GROWTH: usize = 3;
const DEFAULT_THREAD: &str = "general";

/// What a tool returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// JSON, without an invisible character.
    pub text: String,
    /// The tool did not do what it was asked for.
    pub is_error: bool,
}

impl Answer {
    fn ok(result: &impl Serialize) -> Self {
        Self {
            text: render(result),
            is_error: false,
        }
    }

    fn error(status: &str) -> Self {
        Self {
            text: render(&json!({ "status": status })),
            is_error: true,
        }
    }
}

fn render(value: &impl Serialize) -> String {
    // The values here are strings, numbers and maps with string keys, which always serialize.
    escape::json(&serde_json::to_string(value).unwrap_or_default())
}

/// What is wrong with the input of a tool.
enum Invalid {
    /// This one is missing or not valid.
    Input(&'static str),
    /// This text has more bytes than the kernel takes.
    Long {
        name: &'static str,
        bytes: usize,
        max: usize,
    },
    /// The tool has no such input.
    Extra,
}

impl Invalid {
    fn text(&self) -> String {
        match self {
            Self::Input(name) => format!(
                "The input `{name}` is missing or not valid. See the input schema of this tool."
            ),
            Self::Long { name, bytes, max } => format!(
                "The input `{name}` is too long: it has {bytes} bytes of UTF-8, and at most {max} \
                 are allowed."
            ),
            Self::Extra => {
                "This tool does not have one of these inputs. See its input schema.".to_owned()
            }
        }
    }
}

impl From<Invalid> for Answer {
    fn from(invalid: Invalid) -> Self {
        Self::error(&format!("{} Nothing was sent.", invalid.text()))
    }
}

/// Why `swarm_send` did not come to `message.send`.
enum Before {
    Invalid(Invalid),
    Why(Why),
    /// The kernel gave an answer that does not fit.
    NotOurs,
}

impl From<Invalid> for Before {
    fn from(invalid: Invalid) -> Self {
        Self::Invalid(invalid)
    }
}

impl From<Why> for Before {
    fn from(why: Why) -> Self {
        Self::Why(why)
    }
}

impl From<Before> for Answer {
    fn from(before: Before) -> Self {
        match before {
            Before::Invalid(invalid) => invalid.into(),
            Before::Why(why) => refuse(&why),
            Before::NotOurs => Self::error(texts::NOT_OURS),
        }
    }
}

/// The input of `swarm_send` without its key.
struct Draft {
    to: Str<MemberId>,
    summary: Summary,
    body: Body,
    thread: Option<Str<ThreadId>>,
    title: Option<ThreadTitle>,
    tag: Option<Tag>,
    reply_to: Option<ShortId>,
    again: bool,
}

impl Draft {
    fn new(mut args: Args) -> Result<Self, Invalid> {
        let draft = Self {
            to: args.required("to")?,
            summary: args
                .text("summary", Summary::MAX_BYTES)?
                .ok_or(Invalid::Input("summary"))?,
            body: args
                .text("body", Body::MAX_BYTES)?
                .ok_or(Invalid::Input("body"))?,
            thread: args.optional("thread_id")?,
            title: args.text("thread_title", ThreadTitle::MAX_BYTES)?,
            tag: args.optional("tag")?,
            reply_to: args.optional("reply_to")?,
            again: args.optional("again")?.unwrap_or_default(),
        };
        args.end().map(|()| draft)
    }

    /// Whether an earlier send with these params is the same message. A model that repeats a
    /// call often leaves out what it takes for unimportant: then the earlier send says it. What
    /// the model does name has to be the same, but for `tag` and `thread_title`, which make no
    /// other message. A thread that is left out is that of the earlier send when the model names
    /// its key or its `reply_to`.
    fn repeats(&self, params: &Value, with_key: bool) -> bool {
        let is = |name: &str, own: &str| params.get(name).and_then(Value::as_str) == Some(own);
        let answers = self
            .reply_to
            .is_none_or(|id| answered(params) == Some(format!("{}:{}", id.0.0, id.1.get())));
        let thread = match &self.thread {
            Some(thread) => is("thread_id", &thread.0.to_string()),
            None => with_key || self.reply_to.is_some() || is("thread_id", DEFAULT_THREAD),
        };
        answers
            && thread
            && is("to", &self.to.0.to_string())
            && is("summary", self.summary.as_str())
            && is("body", self.body.as_str())
    }
}

/// The input of a tool. `null` counts as absent: models write it for what they leave out.
struct Args(Object);

impl Args {
    fn optional<T: DeserializeOwned>(&mut self, name: &'static str) -> Result<Option<T>, Invalid> {
        match self.0.remove(name) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => serde_json::from_value(v)
                .map(Some)
                .map_err(|_| Invalid::Input(name)),
        }
    }

    fn required<T: DeserializeOwned>(&mut self, name: &'static str) -> Result<T, Invalid> {
        self.optional(name)?.ok_or(Invalid::Input(name))
    }

    /// A text with a limit in bytes. JSON Schema counts characters, so a model cannot know from
    /// the schema alone that a text is too long.
    fn text<T: DeserializeOwned>(
        &mut self,
        name: &'static str,
        max: usize,
    ) -> Result<Option<T>, Invalid> {
        match self.0.get(name).and_then(Value::as_str).map(str::len) {
            Some(bytes) if bytes > max => Err(Invalid::Long { name, bytes, max }),
            _ => self.optional(name),
        }
    }

    /// Nothing may be left: an input that is silently ignored would mislead the model.
    fn end(self) -> Result<(), Invalid> {
        if self.0.values().all(Value::is_null) {
            Ok(())
        } else {
            Err(Invalid::Extra)
        }
    }
}

/// A message ID as a model writes it: `<origin node>:<number>`. The Swarm is always the own one.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
struct ShortId(Str<NodeId>, Positive);

impl TryFrom<String> for ShortId {
    type Error = &'static str;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        let (node, seq) = text.split_once(':').ok_or("no message ID")?;
        let node: NodeId = node.parse().map_err(|_| "no message ID")?;
        let number: u64 = seq.parse().map_err(|_| "no message ID")?;
        if number.to_string() != seq {
            return Err("no message ID");
        }
        let seq = serde_json::from_value(json!(number)).map_err(|_| "no message ID")?;
        Ok(Self(Str(node), seq))
    }
}

impl ShortId {
    fn wire(self, swarm: Str<SwarmId>) -> MessageIdWire {
        MessageIdWire {
            swarm_id: swarm,
            origin_node: self.0,
            origin_seq: self.1,
        }
    }
}

/// The message that a send with these params answers.
fn answered(params: &Value) -> Option<String> {
    let id = MessageIdWire::deserialize(params.get("reply_to")?).ok()?;
    Some(short(&id))
}

fn content_of(params: &Value) -> Content {
    let part = |name| params.get(name).and_then(Value::as_str).unwrap_or_default();
    let reply_to = answered(params).unwrap_or_default();
    let [to, thread] = ["to", "thread_id"].map(part);
    content(to, thread, &reply_to, part("summary"), part("body"))
}

fn short(id: &MessageIdWire) -> String {
    format!("{}:{}", id.origin_node.0, id.origin_seq.get())
}

// What this program reads of an answer. A later kernel may send more (SPEC §15.15).

#[derive(Deserialize)]
struct Item {
    message: Message,
    delivery_state: String,
    expires_at_ms: u64,
}

#[derive(Deserialize)]
struct Message {
    message_id: MessageIdWire,
    from_member_id: String,
    to_member_id: String,
    thread_id: String,
    thread_title: Option<String>,
    reply_to: Option<MessageIdWire>,
    summary: String,
    tag: Option<String>,
    body: String,
    admitted_at_ms: u64,
    delivery: Delivery,
}

#[derive(Deserialize)]
struct Delivery {
    state: String,
    outcome_unknown: bool,
    #[serde(default)]
    exposed: bool,
    expires_at_ms: u64,
}

impl Delivery {
    /// What became of an own message. "Unread" needs a proof: a state that this program does
    /// not know may mean that the recipient has the message.
    fn outcome(&self) -> &'static str {
        let shown = self.exposed || self.outcome_unknown;
        match self.state.as_str() {
            "consumed" => texts::OUT_READ,
            "queued" if !shown => texts::OUT_WAITS,
            "expired" | "failed" if !shown => texts::OUT_UNREAD,
            "expired" | "failed" => texts::OUT_ENDED,
            _ => texts::OUT_MAYBE,
        }
    }
}

// What the model reads. The order of the fields is their order in the text.

/// Everything that the sender chose.
#[derive(Serialize)]
struct FromMember<'a> {
    thread_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    thread_title: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tag: Option<&'a str>,
    summary: &'a str,
    /// `null` when it does not fit.
    body: Option<&'a str>,
}

impl<'a> FromMember<'a> {
    fn of(m: &'a Message, body: Option<&'a str>) -> Self {
        Self {
            thread_id: &m.thread_id,
            thread_title: m.thread_title.as_deref(),
            tag: m.tag.as_deref(),
            summary: &m.summary,
            body,
        }
    }
}

#[derive(Serialize)]
struct Listed<'a> {
    message_id: &'a str,
    from: &'a str,
    sent_at: String,
    waits_until: String,
    seen_before: bool,
    body_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    reply_to: Option<String>,
    from_member: FromMember<'a>,
}

#[derive(Serialize)]
struct ReadResult<'a> {
    status: &'static str,
    message_id: &'a str,
    from: &'a str,
    to: &'a str,
    sent_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reply_to: Option<String>,
    body_bytes: usize,
    offset: usize,
    /// Absent at the end of the body.
    #[serde(skip_serializing_if = "Option::is_none")]
    next_offset: Option<usize>,
    note: &'static str,
    from_member: FromMember<'a>,
}

#[derive(Serialize)]
struct Sent<'a> {
    status: &'a str,
    message_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    stored_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    waits_until: Option<String>,
}

#[derive(Serialize)]
struct Unknown<'a> {
    status: &'a str,
    retry_key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
}

#[derive(Serialize)]
struct AckUnknown<'a> {
    status: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
}

#[derive(Serialize)]
struct Acknowledged<'a> {
    message_id: String,
    result: &'a str,
}

/// The tools of one agent, with what they remember.
#[derive(Debug)]
pub struct Tools {
    agent: Agent,
    result_bytes: usize,
    sends: Sends,
    bodies: Bodies,
}

impl Tools {
    /// `result_bytes` is brought into the range that the constants give.
    pub fn new(options: Options, result_bytes: usize) -> Self {
        Self {
            agent: Agent::new(options),
            result_bytes: result_bytes.clamp(MIN_RESULT_BYTES, MAX_RESULT_BYTES),
            sends: Sends::default(),
            bodies: Bodies::default(),
        }
    }

    pub fn agent(&mut self) -> &mut Agent {
        &mut self.agent
    }

    /// `None` for a tool that does not exist.
    pub fn call(&mut self, name: &str, input: Object) -> Option<Answer> {
        let args = Args(input);
        let done = match name {
            "swarm_send" => self.send(args),
            "swarm_inbox" => self.inbox(args),
            "swarm_read" => self.read(args),
            "swarm_ack" => self.ack(args),
            "swarm_info" => self.info(args),
            _ => return None,
        };
        Some(done.unwrap_or_else(|error| error))
    }

    /// The own Swarm. It is known from the first connection on.
    fn swarm(&mut self, deadline: Instant) -> Result<Str<SwarmId>, Before> {
        if self.agent.identity().is_none() {
            self.ask(Method::SessionInfo, &json!({}), deadline)?;
        }
        let known = self.agent.identity().map(|i| i.swarm_id);
        known.ok_or(Before::NotOurs)
    }

    /// A call of which nothing has to be known when it fails.
    fn ask(&mut self, method: Method, params: &Value, deadline: Instant) -> Result<Done, Why> {
        self.agent.call(method, params, deadline).map_err(|e| e.why)
    }

    fn message(&mut self, id: &MessageIdWire, deadline: Instant) -> Result<Message, Before> {
        let mut done = self.ask(Method::MessageGet, &json!({ "message_id": id }), deadline)?;
        let found = done.result.remove("message").unwrap_or_default();
        serde_json::from_value(found).map_err(|_| Before::NotOurs)
    }

    // ------------------------------------------------------------------ send

    fn send(&mut self, mut args: Args) -> Result<Answer, Answer> {
        let retry_key: Option<String> = args.optional("retry_key")?;
        if retry_key.as_deref().is_some_and(|k| !key::is_ours(k)) {
            return Err(Answer::error(texts::KEY_FOREIGN));
        }
        let deadline = self.agent.deadline();
        // With a key from before, an earlier call may have stored the message already. Then no
        // failure says that nothing was sent, and every one gives the key back.
        let unclear = |before: Before| match &retry_key {
            None => before.into(),
            Some(key) => match before {
                Before::Invalid(i) => unknown(key, Some(&i.text())),
                Before::Why(why) => unknown(key, texts::beside_unknown(&why)),
                Before::NotOurs => unknown(key, Some(texts::NOT_OURS)),
            },
        };
        let draft = Draft::new(args).map_err(|i| unclear(i.into()))?;

        // The model repeats a call whose end it does not know. Under the same key and with the
        // same params the kernel stores it once. This comes first, because it asks the kernel
        // nothing.
        let named = |params: &Value| match &retry_key {
            Some(key) => {
                params.get("idempotency_key").and_then(Value::as_str) == Some(key.as_str())
            }
            None => !draft.again,
        };
        let earlier = self.sends.unknown(Instant::now(), |recent, params| {
            (recent || retry_key.is_some())
                && named(params)
                && draft.repeats(params, retry_key.is_some())
        });
        let mut before = retry_key.is_some() || earlier.is_some();
        let only_remembered = retry_key.is_none() && earlier.is_some();
        let mut params = match earlier.cloned() {
            Some(params) => params,
            None => Value::Object(self.params(&draft, deadline).map_err(unclear)?),
        };
        let same = content_of(&params);
        if !before
            && !draft.again
            && let Some(answer) = self.same_again(&same)
        {
            return Ok(answer);
        }
        let known = params.get("idempotency_key").and_then(Value::as_str);
        let known = known.map(str::to_owned).or(retry_key);
        let Some(mut key) = known.or_else(key::new) else {
            return Err(Answer::error(texts::NO_RANDOM));
        };
        if let Some(params) = params.as_object_mut() {
            params.insert("idempotency_key".into(), json!(key));
        }
        let mut result = self.agent.call(Method::MessageSend, &params, deadline);
        if only_remembered && result.as_ref().is_err_and(is_other_content) {
            // The model used the key of this send for other words, and those are stored under it.
            // So this one is stored nowhere. Only this one is forgotten: another entry with the
            // key may be the stored message.
            self.sends.forget_unknown(&same);
            if let Some(answer) = self.same_again(&same) {
                return Ok(answer);
            }
            let Some(new) = key::new() else {
                return Err(Answer::error(texts::NO_RANDOM));
            };
            key = new;
            before = false;
            if let Some(params) = params.as_object_mut() {
                params.insert("idempotency_key".into(), json!(key));
            }
            result = self.agent.call(Method::MessageSend, &params, deadline);
        }
        match result {
            Ok(done) => self.stored(same, before, &key, &done, deadline),
            Err(failed) => self.not_stored(same, before, &key, params, &failed),
        }
    }

    /// The answer when exactly this was stored a short time ago.
    fn same_again(&self, same: &Content) -> Option<Answer> {
        let id = self.sends.stored(same, Instant::now())?;
        Some(Answer::ok(&Sent {
            status: texts::SAME_AGAIN,
            message_id: id,
            stored_at: None,
            waits_until: None,
        }))
    }

    /// The params of `message.send` without a key.
    fn params(&mut self, draft: &Draft, deadline: Instant) -> Result<Object, Before> {
        let mut params = Map::new();
        params.insert("to".into(), json!(draft.to));
        params.insert("summary".into(), json!(draft.summary));
        params.insert("body".into(), json!(draft.body));
        if let Some(title) = &draft.title {
            params.insert("thread_title".into(), json!(title));
        }
        if let Some(tag) = &draft.tag {
            params.insert("tag".into(), json!(tag));
        }
        let mut thread = draft.thread.as_ref().map(|t| t.0.to_string());
        if let Some(id) = draft.reply_to {
            let id = id.wire(self.swarm(deadline)?);
            params.insert("reply_to".into(), json!(id));
            if thread.is_none() {
                thread = Some(self.message(&id, deadline)?.thread_id);
            }
        }
        let thread = thread.unwrap_or_else(|| DEFAULT_THREAD.to_owned());
        params.insert("thread_id".into(), json!(thread));
        Ok(params)
    }

    fn stored(
        &mut self,
        same: Content,
        before: bool,
        key: &str,
        done: &Done,
        deadline: Instant,
    ) -> Result<Answer, Answer> {
        #[derive(Deserialize)]
        struct Result {
            message_id: MessageIdWire,
            duplicate: bool,
        }
        let answer = Result::deserialize(Value::Object(done.result.clone()))
            .map_err(|_| Answer::error(texts::STORED_SOMEHOW))?;
        let id = short(&answer.message_id);
        let fate = Fate::Stored(id.clone());
        self.sends.key_is_of(key, &same);
        self.sends.note(same, fate, Instant::now());
        // Only for the times. The message is stored, whatever this answers.
        let message = self.message(&answer.message_id, deadline).ok();
        let earlier = before && answer.duplicate;
        let times = message.map(|m| (utc(m.admitted_at_ms), utc(m.delivery.expires_at_ms)));
        let (stored_at, waits_until) = times.unzip();
        Ok(Answer::ok(&Sent {
            status: match waits_until {
                _ if earlier => texts::STORED_EARLIER,
                Some(_) => texts::STORED_UNTIL,
                None => texts::STORED,
            },
            message_id: &id,
            stored_at: stored_at.filter(|_| earlier),
            waits_until: waits_until.filter(|_| !earlier),
        }))
    }

    /// Says "nothing was sent" only when that is certain (D1): after an attempt that may have
    /// arrived, a refusal speaks about the repeat and not about the message.
    fn not_stored(
        &mut self,
        same: Content,
        before: bool,
        key: &str,
        params: Value,
        failed: &Failed,
    ) -> Result<Answer, Answer> {
        let you = self.agent.identity().map(|i| i.member_id.0.to_string());
        let to_self = you.as_deref() == params.get("to").and_then(Value::as_str);
        let refusal = match &failed.why {
            Why::Refused(r) => Some(r),
            _ => None,
        };
        let reason = refusal.and_then(|r| r.reason.as_deref());
        if before && is_other_content(failed) {
            return Err(Answer::error(texts::KEY_USED));
        }
        if refusal.is_some_and(|r| r.is(ErrorCode::Conflict)) && reason == Some("already_committed")
        {
            self.sends.key_is_of(key, &same);
            self.sends.note(same, Fate::Unknown(params), Instant::now());
            return Ok(Answer::ok(&json!({ "status": texts::STORED_SOMEHOW })));
        }
        // A kernel that failed, or that answers what this program does not know, may have
        // stored the message.
        let unclear = refusal.is_some_and(|r| {
            matches!(
                r.code,
                None | Some(ErrorCode::Internal | ErrorCode::ProtocolError)
            )
        });
        if failed.maybe_done || before || unclear {
            self.sends.note(same, Fate::Unknown(params), Instant::now());
            return Err(unknown(key, texts::beside_unknown(&failed.why)));
        }
        Err(match refusal {
            Some(r) if r.is(ErrorCode::NotFound) => Answer::error(texts::NO_MEMBER),
            Some(r) if r.is(ErrorCode::InvalidParams) && to_self => Answer::error(texts::TO_SELF),
            _ => refuse(&failed.why),
        })
    }

    // ------------------------------------------------------------------ inbox

    fn inbox(&mut self, mut args: Args) -> Result<Answer, Answer> {
        let thread: Option<Str<ThreadId>> = args.optional("thread_id")?;
        let mut cursor: Option<Cursor> = args.optional("cursor")?;
        let limit: Option<u8> = args.optional("limit")?;
        args.end()?;
        let limit = usize::from(limit.unwrap_or(50));
        if !(1..=200).contains(&limit) {
            return Err(Invalid::Input("limit").into());
        }

        let deadline = self.agent.deadline();
        let mut listed: Vec<String> = Vec::new();
        let mut used = HEADER;
        let mut more = true;
        let after = cursor.is_some();
        let mut from_start = false;
        while more && listed.len() < limit {
            let free = self.result_bytes.saturating_sub(used);
            if !listed.is_empty() && free < ONE_MORE {
                break;
            }
            let mut params = Map::new();
            if let Some(thread) = &thread {
                params.insert("thread_id".into(), json!(thread));
            }
            if let Some(cursor) = &cursor {
                params.insert("cursor".into(), json!(cursor));
            }
            let rest = limit.saturating_sub(listed.len());
            params.insert("limit".into(), json!(rest));
            let ask = free.checked_div(GROWTH).unwrap_or(1).max(1);
            params.insert("max_bytes".into(), json!(ask));
            let params = Value::Object(params);
            let page = match self.agent.call(Method::MessageInbox, &params, deadline) {
                Ok(done) => done.result,
                // What was listed counts as shown, so it has to go out.
                Err(_) if !listed.is_empty() => break,
                Err(Failed {
                    why: Why::Refused(r),
                    ..
                }) if cursor.is_some() && r.is(ErrorCode::InvalidParams) => {
                    // A cursor belongs to the credential, and that was renewed (D8).
                    cursor = None;
                    from_start = true;
                    continue;
                }
                Err(failed) => return Err(refuse(&failed.why)),
            };
            #[derive(Deserialize)]
            struct Page {
                items: Vec<Item>,
                next_cursor: Option<Cursor>,
            }
            let Ok(page) = Page::deserialize(Value::Object(page)) else {
                if listed.is_empty() {
                    return Err(Answer::error(texts::NOT_OURS));
                }
                break;
            };
            let got = page.items.len();
            self.list(&page.items, &mut listed, &mut used);
            more = page.next_cursor.is_some();
            cursor = page.next_cursor;
            if got == 0 {
                break;
            }
        }
        let you = self.agent.identity().map(|i| i.member_id.0.to_string());
        // "Nothing waits" is certain only when the kernel was asked for everything. A cursor that
        // it refused does not count.
        let status = match (listed.is_empty(), from_start) {
            (false, true) => texts::INBOX_FROM_START,
            (false, false) => texts::INBOX,
            (true, _) => match (after && !from_start, thread.is_some()) {
                (false, false) => texts::INBOX_EMPTY,
                (true, false) => texts::NONE_AFTER,
                (false, true) => texts::NONE_IN_THREAD,
                (true, true) => texts::NONE_AFTER_IN_THREAD,
            },
        };
        let head = render(&json!({
            "status": status,
        }));
        // Written by hand to have the short facts first: a harness that cuts a result cuts its
        // middle or its end.
        let mut text = head.strip_suffix('}').unwrap_or_default().to_owned();
        for (name, value) in [
            ("messages", json!(listed.len())),
            ("more", json!(more)),
            ("cursor", json!(cursor.filter(|_| more))),
            ("you", json!(you)),
            ("note", json!(texts::NOTE)),
        ] {
            if !value.is_null() {
                text.push_str(&format!(",\"{name}\":{value}"));
            }
        }
        text.push_str(",\"items\":[");
        text.push_str(&listed.join(","));
        text.push_str("]}");
        Ok(Answer {
            text,
            is_error: false,
        })
    }

    /// Adds every message of a page: with its body when it fits beside the others, otherwise
    /// without. The kernel has marked all of them as shown.
    fn list(&mut self, items: &[Item], listed: &mut Vec<String>, used: &mut usize) {
        let with = |item: &Item, body: bool| {
            let m = &item.message;
            let id = short(&m.message_id);
            render(&Listed {
                message_id: &id,
                from: &m.from_member_id,
                sent_at: utc(m.admitted_at_ms),
                waits_until: utc(item.expires_at_ms),
                seen_before: m.delivery.exposed
                    || [&item.delivery_state, &m.delivery.state]
                        .iter()
                        .any(|s| *s != "queued"),
                body_bytes: m.body.len(),
                reply_to: m.reply_to.as_ref().map(short),
                from_member: FromMember::of(m, body.then_some(m.body.as_str())),
            })
        };
        let bare: Vec<String> = items.iter().map(|i| with(i, false)).collect();
        let size = |text: &String| text.len().saturating_add(1);
        let mut later: usize = bare.iter().map(size).sum();
        for (item, bare) in items.iter().zip(bare) {
            later = later.saturating_sub(size(&bare));
            let full = with(item, true);
            let total = used.saturating_add(size(&full)).saturating_add(later);
            let text = if total <= self.result_bytes {
                let (id, len) = (short(&item.message.message_id), item.message.body.len());
                self.bodies.gave(&id, 0, len, len);
                full
            } else {
                bare
            };
            *used = used.saturating_add(size(&text));
            listed.push(text);
        }
    }

    // ------------------------------------------------------------------ read

    fn read(&mut self, mut args: Args) -> Result<Answer, Answer> {
        let id: ShortId = args.required("message_id")?;
        let offset: usize = args.optional("offset")?.unwrap_or_default();
        args.end()?;
        let deadline = self.agent.deadline();
        let id = id.wire(self.swarm(deadline)?);
        let m = self.message(&id, deadline)?;
        let Some(rest) = m.body.get(offset..).filter(|rest| !rest.is_empty()) else {
            return Err(Answer::error(texts::BAD_OFFSET));
        };
        let own = self
            .agent
            .identity()
            .is_some_and(|i| i.member_id.0.to_string() == m.from_member_id);
        let short = short(&id);
        let part = |body: &str, next_offset| {
            render(&ReadResult {
                status: texts::MESSAGE,
                message_id: &short,
                from: &m.from_member_id,
                to: &m.to_member_id,
                sent_at: utc(m.admitted_at_ms),
                outcome: own.then(|| m.delivery.outcome()),
                reply_to: m.reply_to.as_ref().map(self::short),
                body_bytes: m.body.len(),
                offset,
                next_offset,
                note: texts::NOTE,
                from_member: FromMember::of(&m, Some(body)),
            })
        };
        let around = part("", Some(m.body.len())).len();
        let mut room = self.result_bytes.saturating_sub(around);
        let mut end = offset;
        for c in rest.chars() {
            let Some(left) = room.checked_sub(escape::cost(c)) else {
                break;
            };
            room = left;
            end = end.saturating_add(c.len_utf8());
        }
        let len = m.body.len();
        let text = part(
            m.body.get(offset..end).unwrap_or_default(),
            (end < len).then_some(end),
        );
        self.bodies.gave(&short, offset, end, len);
        Ok(Answer {
            text,
            is_error: false,
        })
    }

    // ------------------------------------------------------------------ ack

    fn ack(&mut self, mut args: Args) -> Result<Answer, Answer> {
        let ids: Vec<ShortId> = args.required("message_ids")?;
        let unread_ok = args.optional::<bool>("unread_ok")?.unwrap_or_default();
        args.end()?;
        if !(1..=64).contains(&ids.len()) {
            return Err(Invalid::Input("message_ids").into());
        }
        let deadline = self.agent.deadline();
        let swarm = self.swarm(deadline)?;
        let mut results: Vec<(String, &'static str)> = Vec::new();
        let mut asked: Vec<MessageIdWire> = Vec::new();
        for id in ids {
            let id = id.wire(swarm);
            let name = short(&id);
            if results.iter().any(|(known, _)| *known == name) {
                continue;
            }
            if unread_ok || self.bodies.complete(&name) {
                asked.push(id);
                results.push((name, "unknown"));
            } else {
                results.push((name, "not_read"));
            }
        }
        if !asked.is_empty() {
            let params = json!({ "message_ids": asked });
            let done = match self.agent.call(Method::MessageAck, &params, deadline) {
                Ok(done) => done,
                Err(failed) if failed.maybe_done => {
                    return Err(Answer {
                        text: render(&AckUnknown {
                            status: texts::ACK_UNKNOWN,
                            reason: texts::beside_unknown(&failed.why),
                        }),
                        is_error: true,
                    });
                }
                Err(failed) => return Err(refuse(&failed.why)),
            };
            #[derive(Deserialize)]
            struct One {
                message_id: MessageIdWire,
                result: String,
            }
            #[derive(Deserialize)]
            struct Results {
                results: Vec<One>,
            }
            let answer = Results::deserialize(Value::Object(done.result))
                .map_err(|_| Answer::error(texts::ACK_UNKNOWN))?;
            for one in answer.results {
                let word = match one.result.as_str() {
                    "consumed" => "acknowledged",
                    // The first attempt of this very call may have done it.
                    "already_consumed" if done.repeated => "acknowledged",
                    "already_consumed" => "acknowledged_before",
                    "closed" => "ended",
                    "not_found" => "not_found",
                    _ => "unknown",
                };
                let name = short(&one.message_id);
                for (_, result) in results.iter_mut().filter(|(id, _)| *id == name) {
                    *result = word;
                }
            }
        }
        #[derive(Serialize)]
        struct Out<'a> {
            status: &'a str,
            meaning: BTreeMap<&'a str, &'a str>,
            results: Vec<Acknowledged<'a>>,
        }
        let meaning = texts::ACK
            .into_iter()
            .filter(|(word, _)| results.iter().any(|(_, r)| r == word))
            .collect();
        Ok(Answer::ok(&Out {
            status: texts::ACKNOWLEDGED,
            meaning,
            results: results
                .into_iter()
                .map(|(message_id, result)| Acknowledged { message_id, result })
                .collect(),
        }))
    }

    // ------------------------------------------------------------------ info

    fn info(&mut self, args: Args) -> Result<Answer, Answer> {
        args.end()?;
        #[derive(Deserialize)]
        struct Info {
            swarm_id: Str<SwarmId>,
            member_id: Str<MemberId>,
            expires_at_ms: u64,
        }
        let deadline = self.agent.deadline();
        let done = self
            .ask(Method::SessionInfo, &json!({}), deadline)
            .map_err(|why| refuse(&why))?;
        let info = Info::deserialize(Value::Object(done.result))
            .map_err(|_| Answer::error(texts::NOT_OURS))?;
        #[derive(Serialize)]
        struct Out {
            status: &'static str,
            you: Str<MemberId>,
            swarm_id: Str<SwarmId>,
            access_ends_at: String,
        }
        Ok(Answer::ok(&Out {
            status: texts::INFO,
            you: info.member_id,
            swarm_id: info.swarm_id,
            access_ends_at: utc(info.expires_at_ms),
        }))
    }
}

/// The kernel has a message with other content under the key of this call.
fn is_other_content(failed: &Failed) -> bool {
    matches!(&failed.why, Why::Refused(r) if r.is(ErrorCode::Conflict) && r.reason.is_none())
}

/// The end of a send of which nobody knows whether the message is stored.
fn unknown(retry_key: &str, reason: Option<&str>) -> Answer {
    Answer {
        text: render(&Unknown {
            status: texts::SEND_UNKNOWN,
            retry_key,
            reason,
        }),
        is_error: true,
    }
}

/// The answer when a call has no result and certainly did nothing.
fn refuse(why: &Why) -> Answer {
    let wait = match why {
        Why::Refused(Refusal {
            code: Some(ErrorCode::Busy),
            retry_after: Some(wait),
            ..
        }) => Some(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)),
        _ => None,
    };
    let status = texts::why(why);
    match wait {
        None => Answer::error(status),
        Some(ms) => Answer {
            text: render(&json!({ "status": status, "wait_ms": ms })),
            is_error: true,
        },
    }
}

/// The tools as `tools/list` names them.
pub fn definitions() -> Value {
    let id = json!({"type": "string", "description": "A `message_id` from an earlier result."});
    json!([
        {
            "name": "swarm_send",
            "description": "Send a message to another member of your swarm. The kernel stores it; \
                the recipient reads it later. When a result is unknown, repeat the call with the \
                `retry_key` of that result.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "to": {"type": "string", "description": "The member ID of the recipient."},
                    "summary": {"type": "string", "minLength": 1, "maxLength": Summary::MAX_BYTES,
                        "description": format!("One line without a line break: what this is about. At \
                            most {} bytes of UTF-8.", Summary::MAX_BYTES)},
                    "body": {"type": "string", "minLength": 1, "maxLength": Body::MAX_BYTES,
                        "description": format!("The whole message. At most {} bytes of UTF-8.",
                            Body::MAX_BYTES)},
                    "thread_id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$",
                        "description": "The topic. Left out: the thread of `reply_to`, or `general`."},
                    "thread_title": {"type": "string", "minLength": 1, "maxLength": ThreadTitle::MAX_BYTES,
                        "description": format!("One line without a line break. At most {} bytes \
                            of UTF-8.", ThreadTitle::MAX_BYTES)},
                    "tag": {"type": "string",
                        "enum": ["task", "question", "update", "report", "blocker", "decision"]},
                    "reply_to": id,
                    "retry_key": {"type": "string",
                        "description": "Only from an earlier result of this tool."},
                    "again": {"type": "boolean",
                        "description": "Send the same content once more, although it was sent already."}
                },
                "required": ["to", "summary", "body"],
                "additionalProperties": false
            }
        },
        {
            "name": "swarm_inbox",
            "description": format!("List the messages that wait for you. You may not be told \
                when one arrives, so call this at the start, between steps and before you finish. A \
                message stays here until you acknowledge it with `swarm_ack`. A `body` of null did \
                not fit: call `swarm_read`. Only `status` speaks about the kernel. {}", texts::NOTE),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "thread_id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$",
                        "description": "Only messages of this thread."},
                    "cursor": {"type": "string",
                        "description": "The `cursor` of the last result, for what comes after it."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200}
                },
                "additionalProperties": false
            }
        },
        {
            "name": "swarm_read",
            "description": format!("Read one message, or the next part of a long one. For a \
                message of your own, `outcome` says what became of it. Only `status` and \
                `outcome` speak about the kernel. {}", texts::NOTE),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message_id": id,
                    "offset": {"type": "integer", "minimum": 0,
                        "description": "The `next_offset` of the last result."}
                },
                "required": ["message_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "swarm_ack",
            "description": "Acknowledge messages when you have taken them in. They are not \
                delivered to you again after that.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message_ids": {"type": "array", "items": {"type": "string"},
                        "minItems": 1, "maxItems": 64},
                    "unread_ok": {"type": "boolean",
                        "description": "Also those whose body you have not read completely."}
                },
                "required": ["message_ids"],
                "additionalProperties": false
            }
        },
        {
            "name": "swarm_info",
            "description": "Who you are in the swarm, and until when you have access.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }
    ])
}
