//! The five tools of an agent: `swarm_send`, `swarm_inbox`, `swarm_read`, `swarm_ack` and
//! `swarm_info`. A command of the same name (SPEC §12.8) does the same with the same code; only
//! some sentences differ ([`Caller`]). What a tool returns is JSON text for a model. Only the field `status` and the
//! fields beside it speak about the kernel; everything that a member wrote stands in
//! `from_member`.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use swarm_kernel_core::ErrorCode;
use swarm_kernel_core::ids::{KernelInstanceId, MemberId, NodeId, SwarmId, ThreadId};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::text::{Body, Cursor, Positive, Str, Summary, ThreadTitle};
use swarm_kernel_proto::wire::{MessageIdWire, Tag};

use crate::agent::{Agent, Done, Failed, Options, Why};
use crate::connection::{Object, Refusal};
use crate::end::End;
use crate::memory::{Bodies, Content, Fate, Sends, content};
use crate::texts::{self, Caller, Words};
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
/// The most that `swarm_info` waits for the list of members. Everything else of its result is
/// there without it.
const LIST_TIME: Duration = Duration::from_secs(2);
const SEND: &str = "swarm_send";
const DEFAULT_THREAD: &str = "general";

/// What a tool returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// JSON, without an invisible character.
    pub text: String,
    /// The tool did not do what it was asked for.
    pub is_error: bool,
    /// The same for a script, in more groups.
    pub end: End,
}

impl Answer {
    fn ok(result: &impl Serialize) -> Self {
        Self {
            text: render(result),
            is_error: false,
            end: End::Done,
        }
    }

    /// A call that did not end well, with one sentence about it.
    pub fn error((status, end): (&str, End)) -> Self {
        Self::failed(&json!({ "status": status }), end)
    }

    fn failed(result: &impl Serialize, end: End) -> Self {
        Self {
            text: render(result),
            is_error: true,
            end,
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
    /// The tool has no input of this name.
    Extra(String),
}

impl Invalid {
    fn text(&self, caller: Caller, tool: &str) -> String {
        let words = caller.words();
        match self {
            Self::Input(name) => format!(
                "The input `{}` is missing or not valid. {}",
                caller.input(tool, name),
                words.see
            ),
            Self::Long { name, bytes, max } => format!(
                "The input `{}` is too long: it has {bytes} bytes of UTF-8, and at most {max} \
                 are allowed.",
                caller.input(tool, name)
            ),
            // The caller of a command wrote the name itself, a moment ago.
            Self::Extra(name) if caller == Caller::Command && is_name(name) => {
                format!("There is no input `{name}`. {}", words.extra)
            }
            Self::Extra(_) => words.extra.to_owned(),
        }
    }
}

/// Whether this looks like the name of an input, so that an error may repeat it.
fn is_name(text: &str) -> bool {
    text.len() <= 32 && text.chars().all(|c| c.is_ascii_lowercase() || c == '_')
}

/// Why a call has no result.
enum Stop {
    Invalid(Invalid),
    /// It has no result and certainly did nothing.
    Why(Why),
    /// The kernel gave an answer that does not fit.
    NotOurs,
    /// Everything else is said already.
    Said(Answer),
}

impl Stop {
    fn say((status, end): (&str, End)) -> Self {
        Self::Said(Answer::error((status, end)))
    }

    fn answer(self, caller: Caller, tool: &str) -> Answer {
        match self {
            Self::Invalid(invalid) => {
                let (text, nothing) = (invalid.text(caller, tool), caller.words().nothing);
                Answer::error((&format!("{text} {nothing}"), End::Input))
            }
            Self::Why(why) => refuse(&why),
            Self::NotOurs => Answer::error((texts::NOT_OURS, End::Refused)),
            Self::Said(answer) => answer,
        }
    }
}

impl From<Invalid> for Stop {
    fn from(invalid: Invalid) -> Self {
        Self::Invalid(invalid)
    }
}

impl From<Why> for Stop {
    fn from(why: Why) -> Self {
        Self::Why(why)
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
    fn new(mut args: Args, caller: Caller) -> Result<Self, Invalid> {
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
            // A command does not know what was sent before, so it has no such input.
            again: caller == Caller::Command || args.optional("again")?.unwrap_or_default(),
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
        match self.0.into_iter().find(|(_, value)| !value.is_null()) {
            None => Ok(()),
            Some((name, _)) => Err(Invalid::Extra(name)),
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
    Some(message_key(&id))
}

fn content_of(params: &Value) -> Content {
    let part = |name| params.get(name).and_then(Value::as_str).unwrap_or_default();
    let reply_to = answered(params).unwrap_or_default();
    let [to, thread] = ["to", "thread_id"].map(part);
    content(to, thread, &reply_to, part("summary"), part("body"))
}

/// The message identifier accepted by the agent and operator commands within a Swarm.
pub fn message_key(id: &MessageIdWire) -> String {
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

    /// What became of a message to this member. One that ended stays readable in the history,
    /// and its sender may have sent it again (SPEC §15.16).
    fn received(&self) -> &'static str {
        match self.state.as_str() {
            "queued" | "dispatching" | "handed_off" | "uncertain" => texts::IN_WAITS,
            "consumed" => texts::IN_READ,
            "expired" | "failed" => texts::IN_ENDED,
            _ => texts::IN_UNKNOWN,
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
    outcome: &'static str,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_key: Option<&'a str>,
    this_call: &'a str,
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
    caller: Caller,
    agent: Agent,
    result_bytes: usize,
    sends: Sends,
    bodies: Bodies,
    /// The run of the kernel that does not know `session.members`. It closes the connection on
    /// such a call, so it is not asked again.
    without_list: Option<KernelInstanceId>,
}

impl Tools {
    /// The tools of an MCP server. `result_bytes` is brought into the range that the constants
    /// give.
    pub fn new(options: Options, result_bytes: usize) -> Self {
        Self::of(Caller::Tool, options, result_bytes)
    }

    /// The same for one command, which knows nothing of earlier calls: it does not hold back a
    /// message that was sent before, and it acknowledges what it did not see read.
    pub fn for_command(options: Options, result_bytes: usize) -> Self {
        Self::of(Caller::Command, options, result_bytes)
    }

    fn of(caller: Caller, options: Options, result_bytes: usize) -> Self {
        Self {
            caller,
            agent: Agent::new(options),
            result_bytes: result_bytes.clamp(MIN_RESULT_BYTES, MAX_RESULT_BYTES),
            sends: Sends::default(),
            bodies: Bodies::default(),
            without_list: None,
        }
    }

    fn words(&self) -> &'static Words {
        self.caller.words()
    }

    pub fn agent(&mut self) -> &mut Agent {
        &mut self.agent
    }

    /// `None` for a tool that does not exist.
    pub fn call(&mut self, name: &str, input: Object) -> Option<Answer> {
        let args = Args(input);
        let done = match name {
            SEND => self.send(args),
            "swarm_inbox" => self.inbox(args),
            "swarm_read" => self.read(args),
            "swarm_ack" => self.ack(args),
            "swarm_info" => self.info(args),
            _ => return None,
        };
        let caller = self.caller;
        Some(done.unwrap_or_else(|stop| stop.answer(caller, name)))
    }

    /// The own Swarm. It is known from the first connection on.
    fn swarm(&mut self, deadline: Instant) -> Result<Str<SwarmId>, Stop> {
        if self.agent.identity().is_none() {
            self.ask(Method::SessionInfo, &json!({}), deadline)?;
        }
        let known = self.agent.identity().map(|i| i.swarm_id);
        known.ok_or(Stop::NotOurs)
    }

    /// A call of which nothing has to be known when it fails.
    fn ask(&mut self, method: Method, params: &Value, deadline: Instant) -> Result<Done, Why> {
        self.agent.call(method, params, deadline).map_err(|e| e.why)
    }

    fn message(&mut self, id: &MessageIdWire, deadline: Instant) -> Result<Message, Stop> {
        let mut done = self.ask(Method::MessageGet, &json!({ "message_id": id }), deadline)?;
        let found = done.result.remove("message").unwrap_or_default();
        serde_json::from_value(found).map_err(|_| Stop::NotOurs)
    }

    // ------------------------------------------------------------------ send

    fn send(&mut self, mut args: Args) -> Result<Answer, Stop> {
        let retry_key: Option<String> = args.optional("retry_key")?;
        if retry_key.as_deref().is_some_and(|k| !key::is_ours(k)) {
            return Err(Stop::say((self.words().key_foreign, End::Input)));
        }
        let deadline = self.agent.deadline();
        // With a key from before, an earlier call may have stored the message already. Then no
        // failure says that nothing was sent, and every one gives the key back.
        let caller = self.caller;
        let unclear = |stop: Stop| {
            let Some(key) = &retry_key else { return stop };
            let (this_call, reason) = match &stop {
                Stop::Said(_) => return stop,
                // A command speaks only of itself here. Its user has the key.
                Stop::Invalid(_) if caller == Caller::Command => return stop,
                Stop::Invalid(i) => (texts::CALL_INVALID, Some(i.text(caller, SEND))),
                Stop::Why(why) => (
                    texts::this_call(why, false),
                    texts::beside_unknown(why).map(str::to_owned),
                ),
                Stop::NotOurs => (texts::CALL_NOT_OURS, Some(texts::NOT_OURS.to_owned())),
            };
            Stop::Said(unknown(caller, Some(key), this_call, reason.as_deref()))
        };
        let draft = Draft::new(args, caller).map_err(|i| unclear(i.into()))?;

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
            return Err(Stop::say((texts::NO_RANDOM, End::Failed)));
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
                return Err(Stop::say((texts::NO_RANDOM, End::Failed)));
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
            status: self.words().same_again,
            message_id: id,
            stored_at: None,
            waits_until: None,
        }))
    }

    /// The params of `message.send` without a key.
    fn params(&mut self, draft: &Draft, deadline: Instant) -> Result<Object, Stop> {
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
    ) -> Result<Answer, Stop> {
        #[derive(Deserialize)]
        struct Result {
            message_id: MessageIdWire,
            duplicate: bool,
        }
        let answer = Result::deserialize(Value::Object(done.result.clone()))
            .map_err(|_| Stop::say((texts::STORED_SOMEHOW, End::Done)))?;
        let id = message_key(&answer.message_id);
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
    ) -> Result<Answer, Stop> {
        let you = self.agent.identity().map(|i| i.member_id.0.to_string());
        let to_self = you.as_deref() == params.get("to").and_then(Value::as_str);
        let refusal = match &failed.why {
            Why::Refused(r) => Some(r),
            _ => None,
        };
        let reason = refusal.and_then(|r| r.reason.as_deref());
        if before && is_other_content(failed) {
            return Err(Stop::say((self.words().key_used, End::Refused)));
        }
        if refusal.is_some_and(|r| r.is(ErrorCode::Conflict)) && reason == Some("already_committed")
        {
            self.sends.key_is_of(key, &same);
            self.sends.note(same, Fate::Unknown(params), Instant::now());
            return Ok(Answer::ok(&json!({ "status": texts::STORED_SOMEHOW })));
        }
        if before || is_unclear(failed) {
            self.sends.note(same, Fate::Unknown(params), Instant::now());
            return Err(Stop::Said(unclear(self.caller, Some(key), failed)));
        }
        Err(match refusal {
            Some(r) if r.is(ErrorCode::NotFound) => {
                Stop::say((self.words().no_member, End::Refused))
            }
            Some(r) if r.is(ErrorCode::Forbidden) => {
                Stop::say((self.words().not_to_this, End::Refused))
            }
            Some(r) if r.is(ErrorCode::InvalidParams) && to_self => {
                Stop::say((texts::TO_SELF, End::Input))
            }
            _ => Stop::Said(refuse(&failed.why)),
        })
    }

    // ------------------------------------------------------------------ inbox

    fn inbox(&mut self, mut args: Args) -> Result<Answer, Stop> {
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
                Err(failed) => return Err(failed.why.into()),
            };
            #[derive(Deserialize)]
            struct Page {
                items: Vec<Item>,
                next_cursor: Option<Cursor>,
            }
            let Ok(page) = Page::deserialize(Value::Object(page)) else {
                if listed.is_empty() {
                    return Err(Stop::NotOurs);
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
        let words = self.words();
        let status = match (listed.is_empty(), from_start) {
            (false, true) => words.inbox_from_start,
            (false, false) => words.inbox,
            (true, _) => match (after && !from_start, thread.is_some()) {
                (false, false) => texts::INBOX_EMPTY,
                (true, false) => words.none_after,
                (false, true) => words.none_in_thread,
                (true, true) => words.none_after_in_thread,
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
            end: End::Done,
        })
    }

    /// Adds every message of a page: with its body when it fits beside the others, otherwise
    /// without. The kernel has marked all of them as shown.
    fn list(&mut self, items: &[Item], listed: &mut Vec<String>, used: &mut usize) {
        let with = |item: &Item, body: bool| {
            let m = &item.message;
            let id = message_key(&m.message_id);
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
                reply_to: m.reply_to.as_ref().map(message_key),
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
                let (id, len) = (
                    message_key(&item.message.message_id),
                    item.message.body.len(),
                );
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

    fn read(&mut self, mut args: Args) -> Result<Answer, Stop> {
        let id: ShortId = args.required("message_id")?;
        let offset: usize = args.optional("offset")?.unwrap_or_default();
        args.end()?;
        let deadline = self.agent.deadline();
        let id = id.wire(self.swarm(deadline)?);
        let m = self.message(&id, deadline)?;
        let Some(rest) = m.body.get(offset..).filter(|rest| !rest.is_empty()) else {
            return Err(Stop::say((self.words().bad_offset, End::Input)));
        };
        let own = self
            .agent
            .identity()
            .is_some_and(|i| i.member_id.0.to_string() == m.from_member_id);
        let short = message_key(&id);
        let part = |body: &str, next_offset| {
            render(&ReadResult {
                status: texts::MESSAGE,
                message_id: &short,
                from: &m.from_member_id,
                to: &m.to_member_id,
                sent_at: utc(m.admitted_at_ms),
                outcome: if own {
                    m.delivery.outcome()
                } else {
                    m.delivery.received()
                },
                reply_to: m.reply_to.as_ref().map(message_key),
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
            end: End::Done,
        })
    }

    // ------------------------------------------------------------------ ack

    fn ack(&mut self, mut args: Args) -> Result<Answer, Stop> {
        let ids: Vec<ShortId> = args.required("message_ids")?;
        // A command cannot know what an earlier one gave out.
        let unread_ok = self.caller == Caller::Command
            || args.optional::<bool>("unread_ok")?.unwrap_or_default();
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
            let name = message_key(&id);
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
                Err(failed) if is_unclear(&failed) => {
                    return Err(Stop::Said(unclear(self.caller, None, &failed)));
                }
                Err(failed) => return Err(failed.why.into()),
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
            let answer = Results::deserialize(Value::Object(done.result)).map_err(|_| {
                let this_call = texts::CALL_NOT_OURS;
                Stop::Said(unknown(self.caller, None, this_call, Some(texts::NOT_OURS)))
            })?;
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
                let name = message_key(&one.message_id);
                for (_, result) in results.iter_mut().filter(|(id, _)| *id == name) {
                    *result = word;
                }
            }
        }
        #[derive(Serialize)]
        struct Out<'a> {
            status: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            this_call: Option<&'a str>,
            meaning: BTreeMap<&'a str, &'a str>,
            results: Vec<Acknowledged<'a>>,
        }
        let meaning = self
            .words()
            .ack
            .iter()
            .copied()
            .filter(|(word, _)| results.iter().any(|(_, r)| r == word))
            .collect();
        // The answer left a message out, or has a word that this program does not know.
        let (this_call, end) = if results.iter().any(|(_, r)| *r == "unknown") {
            (Some(texts::CALL_NOT_OURS), End::Unknown)
        } else {
            (None, End::Done)
        };
        let mut answer = Answer::ok(&Out {
            status: texts::ACKNOWLEDGED,
            this_call,
            meaning,
            results: results
                .into_iter()
                .map(|(message_id, result)| Acknowledged { message_id, result })
                .collect(),
        });
        answer.end = end;
        Ok(answer)
    }

    // ------------------------------------------------------------------ info

    fn info(&mut self, mut args: Args) -> Result<Answer, Stop> {
        let after: Option<Str<MemberId>> = args.optional("after")?;
        args.end()?;
        #[derive(Deserialize)]
        struct Info {
            swarm_id: Str<SwarmId>,
            member_id: Str<MemberId>,
            expires_at_ms: u64,
        }
        let deadline = self.agent.deadline();
        let done = self.ask(Method::SessionInfo, &json!({}), deadline)?;
        let info = Info::deserialize(Value::Object(done.result)).map_err(|_| Stop::NotOurs)?;
        #[derive(Serialize)]
        struct Out<'a> {
            status: &'static str,
            you: Str<MemberId>,
            swarm_id: Str<SwarmId>,
            access_ends_at: String,
            about_the_list: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            more_after: Option<&'a str>,
            /// Absent when the kernel did not give it: an empty list means that there is nobody.
            #[serde(skip_serializing_if = "Option::is_none")]
            you_may_write_to: Option<&'a [String]>,
        }
        let list = self.may_write_to(after.as_ref(), deadline)?;
        let names = list.names.as_deref();
        let words = self.words();
        let mut out = Out {
            status: texts::INFO,
            you: info.member_id,
            swarm_id: info.swarm_id,
            access_ends_at: utc(info.expires_at_ms),
            about_the_list: list.about,
            more_after: names
                .filter(|_| list.more)
                .and_then(<[_]>::last)
                .map(String::as_str),
            you_may_write_to: names,
        };
        let whole = Answer::ok(&out);
        let (Some(names), true) = (names, whole.text.len() > self.result_bytes) else {
            return Ok(whole);
        };
        // As many as fit, with room for the longest `more_after`. A name needs no escape.
        let longest = names.iter().max_by_key(|n| n.len()).map(String::as_str);
        out.about_the_list = words.list_cut;
        out.more_after = longest;
        out.you_may_write_to = Some(&[]);
        let mut room = self.result_bytes.saturating_sub(render(&out).len());
        let fit = names.iter().take_while(|name| {
            // Two quotes and a comma.
            let left = room.checked_sub(name.len().saturating_add(3));
            room = left.unwrap_or_default();
            left.is_some()
        });
        let shown = names.get(..fit.count()).unwrap_or_default();
        out.more_after = shown.last().map(String::as_str);
        out.you_may_write_to = Some(shown);
        Ok(Answer::ok(&out))
    }

    /// The members to whom this one may write now, as the kernel decides it. That there is no
    /// list is an answer too, unless the access has ended meanwhile.
    fn may_write_to(
        &mut self,
        after: Option<&Str<MemberId>>,
        deadline: Instant,
    ) -> Result<List, Stop> {
        #[derive(Deserialize)]
        struct Page {
            members: Vec<Str<MemberId>>,
            next_cursor: Option<Value>,
            none_because: Option<Value>,
        }
        let without = |about| List {
            about,
            more: false,
            names: None,
        };
        if self.without_list.is_some() && self.without_list == self.agent.kernel() {
            return Ok(without(texts::LIST_NEVER));
        }
        let soon = Instant::now().checked_add(LIST_TIME).unwrap_or(deadline);
        let params = after.map_or_else(|| json!({}), |name| json!({ "cursor": name }));
        let done = match self.ask(Method::SessionMembers, &params, soon.min(deadline)) {
            Ok(done) => done.result,
            Err(why @ (Why::Ended | Why::NoCredential)) => return Err(why.into()),
            Err(Why::Refused(r)) if r.is(ErrorCode::ProtocolError) => {
                self.without_list = self.agent.kernel();
                return Ok(without(texts::LIST_NEVER));
            }
            Err(_) => return Ok(without(texts::LIST_LATER)),
        };
        let Ok(page) = Page::deserialize(Value::Object(done)) else {
            return Ok(without(texts::LIST_LATER));
        };
        let more = page.next_cursor.is_some();
        let about = match (page.members.is_empty(), page.none_because) {
            (false, _) if more => self.words().list_cut,
            (false, _) => texts::LIST,
            // A list goes on after a name, or it has none. The kernel says neither.
            (true, None) if more || after.is_none() => return Ok(without(texts::LIST_LATER)),
            (true, None) => self.words().list_end,
            (true, Some(why)) => match why.as_str() {
                Some("above_not_live") => texts::NONE_ABOVE,
                Some("not_granted") => texts::NONE_GRANTED,
                Some("no_recipient") => texts::NONE_THERE,
                // A later kernel may have another reason (SPEC §15.15).
                _ => texts::NONE_NOW,
            },
        };
        Ok(List {
            about,
            more,
            names: Some(page.members.iter().map(|m| m.0.to_string()).collect()),
        })
    }
}

/// What the kernel said of the members to whom this one may write.
struct List {
    /// A fixed sentence.
    about: &'static str,
    /// There are more after the last of `names`.
    more: bool,
    names: Option<Vec<String>>,
}

/// The kernel has a message with other content under the key of this call.
fn is_other_content(failed: &Failed) -> bool {
    matches!(&failed.why, Why::Refused(r) if r.is(ErrorCode::Conflict) && r.reason.is_none())
}

/// Whether the kernel may have carried out a call that changes something. A kernel that failed,
/// or that answers what this program does not know, may have done so.
fn is_unclear(failed: &Failed) -> bool {
    let refusal = match &failed.why {
        Why::Refused(r) => Some(r.code),
        _ => None,
    };
    failed.maybe_done
        || matches!(
            refusal,
            Some(None | Some(ErrorCode::Internal | ErrorCode::ProtocolError))
        )
}

fn unclear(caller: Caller, retry_key: Option<&str>, failed: &Failed) -> Answer {
    let this_call = texts::this_call(&failed.why, failed.maybe_done);
    let reason = texts::beside_unknown(&failed.why);
    unknown(caller, retry_key, this_call, reason)
}

/// The end of a call of which nobody knows whether the kernel carried it out: of a send with
/// its key, or of an acknowledgement. `this_call` is one of the fixed values of SPEC §12.7.
fn unknown(
    caller: Caller,
    retry_key: Option<&str>,
    this_call: &str,
    reason: Option<&str>,
) -> Answer {
    let words = caller.words();
    let status = match retry_key {
        Some(_) => words.send_unknown,
        None => words.ack_unknown,
    };
    let result = Unknown {
        status,
        retry_key,
        this_call,
        reason,
    };
    Answer::failed(&result, End::Unknown)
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
    let (status, end) = texts::ended(why);
    match wait {
        None => Answer::error((status, end)),
        Some(ms) => Answer::failed(&json!({ "status": status, "wait_ms": ms }), end),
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
            "description": format!("Read one message, or the next part of a long one. \
                `outcome` says what became of the message. Only `status` and \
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
            "description": "Who you are in the swarm, until when you have access, and to whom you \
                may write now.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "after": {"type": "string",
                        "description": "Only members after this one: the `more_after` of the \
                            last result, when not all of them fit."}
                },
                "additionalProperties": false
            }
        }
    ])
}
