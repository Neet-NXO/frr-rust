//! NETCONF: RFC 6241, its framing (RFC 6242), with-defaults (RFC 6243) and the
//! download of the modules (RFC 6022).
//!
//! It is spoken on a Unix socket. OpenSSH does the rest: with `Subsystem netconf
//! /usr/bin/vtysh --netconf` it starts a program that connects the two.

use crate::data::{self, Node};
use crate::edit::{canonical, Change, Op, Refusal};
use crate::schema::{self, Kind, Schema};
use crate::state;
use crate::store::{Datastore, Session, Store};
use roxmltree::{Document, Node as Xml};
use std::collections::BTreeMap;
use std::io::{self, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use yang5::data::DataFormat;
use yang5::schema::DataValueType;

const BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
const WITH_DEFAULTS: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults";
/// How large a request can be.
const LIMIT: usize = 256 << 20;
const CAPABILITIES: &[&str] = &[
    "urn:ietf:params:netconf:base:1.0",
    "urn:ietf:params:netconf:base:1.1",
    "urn:ietf:params:netconf:capability:writable-running:1.0",
    "urn:ietf:params:netconf:capability:candidate:1.0",
    "urn:ietf:params:netconf:capability:confirmed-commit:1.1",
    "urn:ietf:params:netconf:capability:rollback-on-error:1.0",
    "urn:ietf:params:netconf:capability:validate:1.0",
    "urn:ietf:params:netconf:capability:validate:1.1",
    "urn:ietf:params:netconf:capability:startup:1.0",
    "urn:ietf:params:netconf:capability:xpath:1.0",
    "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=explicit&also-supported=report-all,trim",
    MONITORING,
];

struct Client {
    socket: UnixStream,
    since: String,
    user: String,
}

pub struct Server {
    store: Arc<Store>,
    /// Those that can be ended by others.
    sessions: Mutex<BTreeMap<Session, Client>>,
}

/// Accept clients in the background.
pub fn serve(l: UnixListener, store: Arc<Store>) -> io::Result<()> {
    let server = Arc::new(Server { store, sessions: Mutex::default() });
    std::thread::Builder::new().name("netconf".into()).spawn(move || {
        for s in l.incoming() {
            let v = server.clone();
            let r = s.and_then(|s| std::thread::Builder::new().name("netconf-client".into()).stack_size(8 << 20).spawn(move || v.client(s)));
            if let Err(e) = r {
                eprintln!("netconf: {e}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    })?;
    Ok(())
}

/// Who is on the other side: with SSH, whoever has logged in.
fn user(s: &UnixStream) -> String {
    // SAFETY: the kernel writes a plain structure of the given size.
    let uid = unsafe {
        let mut c: libc::ucred = std::mem::zeroed();
        let mut n = size_of::<libc::ucred>() as libc::socklen_t;
        libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut c).cast(), &mut n);
        c.uid.to_string()
    };
    let all = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let name = all.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|w| w.get(2) == Some(&&*uid)).map(|w| w[0].to_string());
    name.unwrap_or(uid)
}

struct Failure {
    kind: &'static str,
    tag: &'static str,
    path: String,
    message: String,
    /// The content of `error-info`.
    info: String,
}

impl From<Refusal> for Failure {
    fn from(r: Refusal) -> Failure {
        Failure { kind: "application", tag: r.tag, path: r.path, message: r.message, info: String::new() }
    }
}

fn fail(kind: &'static str, tag: &'static str, message: impl Into<String>) -> Failure {
    Failure { kind, tag, path: String::new(), message: message.into(), info: String::new() }
}

fn element(tag: &'static str, name: &str) -> Failure {
    Failure { info: format!("<bad-element>{}</bad-element>", escape(name)), ..fail("protocol", tag, format!("{tag}: {name}")) }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

type Result<T = String> = std::result::Result<T, Failure>;

enum Framing {
    /// Messages end with `]]>]]>`.
    End,
    Chunks,
}

struct Reader(BufReader<UnixStream>);

impl Reader {
    fn byte(&mut self) -> io::Result<u8> {
        let mut b = [0];
        self.0.read_exact(&mut b)?;
        Ok(b[0])
    }

    fn message(&mut self, f: &Framing) -> io::Result<Vec<u8>> {
        let bad = |m| io::Error::new(io::ErrorKind::InvalidData, m);
        let mut out = vec![];
        if let Framing::End = f {
            loop {
                out.push(self.byte()?);
                if out.ends_with(b"]]>]]>") {
                    out.truncate(out.len() - 6);
                    return Ok(out);
                }
                if out.len() > LIMIT {
                    return Err(bad("the message is too long"));
                }
            }
        }
        loop {
            if self.byte()? != b'\n' || self.byte()? != b'#' {
                return Err(bad("this is no chunk"));
            }
            let mut n = 0usize;
            loop {
                match self.byte()? {
                    b'#' if n == 0 => {
                        return if self.byte()? == b'\n' && !out.is_empty() { Ok(out) } else { Err(bad("this is no end of chunks")) };
                    }
                    d @ b'0'..=b'9' if n < LIMIT => n = n * 10 + usize::from(d - b'0'),
                    b'\n' if n > 0 => break,
                    _ => return Err(bad("this is no size of a chunk")),
                }
            }
            if out.len() + n > LIMIT {
                return Err(bad("the message is too long"));
            }
            let from = out.len();
            // As it comes, not all at once: the size can be a lie.
            if (&mut self.0).take(n as u64).read_to_end(&mut out)? != n {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            debug_assert_eq!(out.len(), from + n);
        }
    }
}

fn send(mut s: &UnixStream, f: &Framing, m: &str) -> io::Result<()> {
    let m = match f {
        Framing::End => format!("{m}]]>]]>"),
        Framing::Chunks => format!("\n#{}\n{m}\n##\n", m.len()),
    };
    s.write_all(m.as_bytes())
}

fn elements<'a, 'i: 'a>(x: Xml<'a, 'i>) -> impl Iterator<Item = Xml<'a, 'i>> + 'a {
    x.children().filter(|c| c.is_element())
}

fn child<'a, 'i>(x: Xml<'a, 'i>, name: &str) -> Option<Xml<'a, 'i>> {
    x.children().find(|c| c.is_element() && c.tag_name().name() == name)
}

fn text(x: Xml) -> String {
    x.children().filter(|c| c.is_text()).filter_map(|c| c.text()).collect::<String>().trim().to_string()
}

impl Server {
    fn client(&self, s: UnixStream) {
        let id = self.store.new_session();
        let _ = self.talk(&s, id);
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
        self.store.end_session(id);
        let _ = s.shutdown(std::net::Shutdown::Both);
    }

    fn talk(&self, s: &UnixStream, id: Session) -> io::Result<()> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).insert(id, Client { socket: s.try_clone()?, since: state::date(state::now()), user: user(s) });
        let mut hello = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<hello xmlns=\"{BASE}\"><capabilities>");
        for c in CAPABILITIES.iter().map(|c| c.to_string()).chain(modules()) {
            hello += &format!("<capability>{}</capability>", escape(&c));
        }
        hello += &format!("</capabilities><session-id>{id}</session-id></hello>");
        send(s, &Framing::End, &hello)?;
        let mut r = Reader(BufReader::with_capacity(1 << 16, s.try_clone()?));
        let m = r.message(&Framing::End)?;
        let m = String::from_utf8_lossy(&m);
        let Ok(d) = Document::parse(m.trim()) else { return Ok(()) };
        let h = d.root_element();
        let theirs: Vec<String> = child(h, "capabilities").map(|c| elements(c).map(text).collect()).unwrap_or_default();
        let has = |v: &str| theirs.iter().any(|c| c == &format!("urn:ietf:params:netconf:base:{v}"));
        if h.tag_name().name() != "hello" || child(h, "session-id").is_some() || !(has("1.0") || has("1.1")) {
            return Ok(());
        }
        let framing = if has("1.1") { Framing::Chunks } else { Framing::End };
        loop {
            let m = r.message(&framing)?;
            let (reply, end) = self.message(&m, id);
            send(s, &framing, &reply)?;
            if end {
                return Ok(());
            }
        }
    }

    /// The reply, and whether the session ends.
    fn message(&self, m: &[u8], id: Session) -> (String, bool) {
        let malformed = |e: String| reply(None, Err(Failure { kind: "rpc", ..fail("rpc", "malformed-message", e) }));
        let m = match std::str::from_utf8(m) {
            Ok(m) => m.trim(),
            Err(e) => return (malformed(e.to_string()), false),
        };
        let d = match Document::parse(m) {
            Ok(d) => d,
            Err(e) => return (malformed(e.to_string()), false),
        };
        let rpc = d.root_element();
        if !rpc.has_tag_name((BASE, "rpc")) {
            return (malformed("expected: rpc".into()), false);
        }
        if rpc.attribute("message-id").is_none() {
            let f = Failure { info: "<bad-attribute>message-id</bad-attribute><bad-element>rpc</bad-element>".into(), ..fail("rpc", "missing-attribute", "no message-id") };
            return (reply(Some(rpc), Err(f)), false);
        }
        let Some(op) = elements(rpc).next() else { return (reply(Some(rpc), Err(fail("protocol", "missing-element", "no operation"))), false) };
        // A fault here must not end the other sessions.
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.operation(op, id))).unwrap_or_else(|_| Err(fail("application", "operation-failed", "internal error")));
        let end = r.is_ok() && op.has_tag_name((BASE, "close-session"));
        (reply(Some(rpc), r), end)
    }

    fn operation(&self, op: Xml, id: Session) -> Result {
        let ok = |r: std::result::Result<(), Refusal>| r.map(|_| "<ok/>".to_string()).map_err(Failure::from);
        let name = op.tag_name().name();
        let ns = op.tag_name().namespace().unwrap_or("");
        if ns == MONITORING && name == "get-schema" {
            return get_schema(op);
        }
        if ns != BASE {
            return self.command(op, ns, name);
        }
        let s = &self.store;
        match name {
            "get-config" => {
                let n = match source(op, "source")? {
                    Source::Store(d) => s.get(d)?,
                    Source::Data(_) => return Err(element("bad-element", "source")),
                };
                output(n, op)
            }
            "get" => {
                let wanted = child(op, "filter").map(|f| op.document().input_text()[f.range()].to_string()).unwrap_or_default();
                let mut n = s.get(Datastore::Running)?;
                n.merge(&state::read(s, state::wants_routes(&wanted)));
                n.merge(&self.monitoring());
                output(n, op)
            }
            "edit-config" => {
                let Source::Store(d) = source(op, "target")? else { return Err(element("bad-element", "target")) };
                let default = match child(op, "default-operation").map(text).as_deref() {
                    None | Some("merge") => Op::Merge,
                    Some("replace") => Op::Replace,
                    Some("none") => Op::None,
                    Some(_) => return Err(element("invalid-value", "default-operation")),
                };
                let test = child(op, "test-option").map(text).unwrap_or_else(|| "test-then-set".into());
                if !matches!(test.as_str(), "test-then-set" | "set" | "test-only") {
                    return Err(element("invalid-value", "test-option"));
                }
                // Everything is all or nothing, which is allowed for the other options too.
                if child(op, "error-option").map(text).is_some_and(|e| !matches!(e.as_str(), "stop-on-error" | "continue-on-error" | "rollback-on-error")) {
                    return Err(element("invalid-value", "error-option"));
                }
                let config = child(op, "config").ok_or_else(|| element("missing-element", "config"))?;
                // `replace` for the whole means that only what is given stays.
                let changes = elements(config).map(|e| change(e, None, if default == Op::Replace { Op::Merge } else { default })).collect::<Result<Vec<_>>>()?;
                let edit = |n: &mut Node| {
                    if default == Op::Replace {
                        *n = Node::default();
                    }
                    changes.iter().try_for_each(|c| c.apply(n))
                };
                if test == "test-only" {
                    let mut n = s.get(d)?;
                    edit(&mut n)?;
                    return ok(s.validate(&n, false));
                }
                ok(s.edit(d, id, edit))
            }
            "copy-config" => {
                let Source::Store(to) = source(op, "target")? else { return Err(element("bad-element", "target")) };
                ok(match source(op, "source")? {
                    Source::Store(d) => s.copy(Some(d), None, to, id),
                    Source::Data(n) => s.copy(None, Some(&n), to, id),
                })
            }
            "delete-config" => Err(fail("protocol", "operation-not-supported", "the configuration at start cannot be deleted")),
            "lock" | "unlock" => {
                let Source::Store(d) = source(op, "target")? else { return Err(element("bad-element", "target")) };
                if name == "unlock" {
                    return ok(s.unlock(d, id));
                }
                s.lock(d, id).map(|_| "<ok/>".into()).map_err(|(by, m)| Failure { info: format!("<session-id>{by}</session-id>"), ..fail("protocol", "lock-denied", m) })
            }
            "commit" => {
                let confirmed = match child(op, "confirmed") {
                    None => None,
                    Some(_) => {
                        let t = child(op, "confirm-timeout").map_or(Ok(600), |t| text(t).parse::<u64>());
                        let t = t.ok().filter(|t| (1..=4_294_967).contains(t)).ok_or_else(|| element("invalid-value", "confirm-timeout"))?;
                        Some((Duration::from_secs(t), child(op, "persist").map(text)))
                    }
                };
                ok(s.commit(id, confirmed, child(op, "persist-id").map(text).as_deref()))
            }
            "cancel-commit" => ok(s.cancel_commit(id, child(op, "persist-id").map(text).as_deref())),
            "discard-changes" => ok(s.discard(id)),
            "validate" => {
                let n = match source(op, "source")? {
                    Source::Store(d) => s.get(d)?,
                    Source::Data(n) => n,
                };
                ok(s.validate(&n, true))
            }
            "close-session" => Ok("<ok/>".into()),
            "kill-session" => {
                let t: Session = child(op, "session-id").map(text).and_then(|t| t.parse().ok()).ok_or_else(|| element("invalid-value", "session-id"))?;
                let all = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                match all.get(&t) {
                    Some(o) if t != id => {
                        let _ = o.socket.shutdown(std::net::Shutdown::Both);
                        Ok("<ok/>".into())
                    }
                    _ => Err(element("invalid-value", "session-id")),
                }
            }
            _ => Err(element("operation-not-supported", name)),
        }
    }

    /// The operations that the modules define.
    fn command(&self, op: Xml, ns: &str, name: &str) -> Result {
        let module = schema::get().module_by_namespace(ns).map(|m| m.name().to_string()).ok_or_else(|| element("unknown-namespace", name))?;
        let input: Vec<(String, String)> = elements(op).map(|e| (e.tag_name().name().to_string(), text(e))).collect();
        execute(&self.store, &format!("{module}:{name}"), &input).map(|_| "<ok/>".into()).map_err(|e| match e {
            None => element("operation-not-supported", name),
            Some(e) => fail("application", "operation-failed", e),
        })
    }

    /// What RFC 6022 has about this server.
    fn monitoring(&self) -> Node {
        let mut root = Node::default();
        let Some(s) = schema::get().root.find("netconf-state") else { return root };
        let n = root.put(&s.name, "");
        let name = |x: &str| format!("ietf-netconf-monitoring:{x}");
        let caps = n.put(&name("capabilities"), "");
        for c in CAPABILITIES {
            caps.put(&name("capability"), c).value = Some(c.to_string());
        }
        let stores = n.put(&name("datastores"), "");
        for d in ["running", "candidate", "startup"] {
            stores.put(&name("datastore"), d).put(&name("name"), "").value = Some(d.into());
        }
        let list = s.find("schemas").and_then(|s| s.find("schema"));
        let schemas = n.put(&name("schemas"), "");
        for (m, l) in schema::get().modules().zip(std::iter::repeat(list)) {
            let Some(l) = l else { break };
            let e = schemas.put_list(l, &[m.name().into(), m.revision().unwrap_or("").into(), "ietf-netconf-monitoring:yang".into()]);
            e.put(&name("namespace"), "").value = Some(m.namespace().into());
            e.put(&name("location"), "NETCONF").value = Some("NETCONF".into());
        }
        if let Some(l) = s.find("sessions").and_then(|s| s.find("session")) {
            let to = n.put(&name("sessions"), "");
            for (id, c) in self.sessions.lock().unwrap_or_else(|e| e.into_inner()).iter() {
                let e = to.put_list(l, &[id.to_string()]);
                e.put(&name("transport"), "").value = Some("ietf-netconf-monitoring:netconf-ssh".into());
                e.put(&name("username"), "").value = Some(c.user.clone());
                e.put(&name("login-time"), "").value = Some(c.since.clone());
            }
        }
        root
    }
}

/// Do what an operation of a module says. `Err(None)`: there is no such one.
pub fn execute(s: &Store, name: &str, input: &[(String, String)]) -> std::result::Result<(), Option<String>> {
    let line = match name {
        "frr-ripd:clear-rip-route" => "clear ip rip",
        "frr-ripngd:clear-ripng-route" => "clear ipv6 ripng",
        _ => return Err(None),
    };
    let vrf = match input {
        [] => String::new(),
        [(n, v)] if n == "vrf" && !v.is_empty() && !v.contains(char::is_whitespace) => format!(" vrf {v}"),
        _ => return Err(Some("the only input is vrf".into())),
    };
    s.ask(&format!("{line}{vrf}")).map(drop).map_err(Some)
}

fn modules() -> impl Iterator<Item = String> {
    schema::get().modules().filter(|m| m.is_implemented()).map(|m| {
        let mut c = format!("{}?module={}", m.namespace(), m.name());
        if let Some(r) = m.revision() {
            c += &format!("&revision={r}");
        }
        let f = Schema::features(m.name());
        if !f.is_empty() {
            c += &format!("&features={}", f.join(","));
        }
        if m.name() == "ietf-key-chain" {
            c += "&deviations=frr-deviations-ietf-key-chain";
        }
        c
    })
}

fn reply(rpc: Option<Xml>, r: Result) -> String {
    let mut attrs = String::new();
    if let Some(rpc) = rpc {
        // All that the client has put there comes back.
        for a in rpc.attributes() {
            let prefix = a.namespace().and_then(|ns| rpc.lookup_prefix(ns)).map_or(String::new(), |p| format!("{p}:"));
            attrs += &format!(" {prefix}{}=\"{}\"", a.name(), escape(a.value()));
        }
        for n in rpc.namespaces() {
            if let Some(p) = n.name().filter(|p| *p != "xml") {
                attrs += &format!(" xmlns:{p}=\"{}\"", escape(n.uri()));
            }
        }
    }
    let body = r.unwrap_or_else(|f| {
        let mut b = format!("<rpc-error><error-type>{}</error-type><error-tag>{}</error-tag><error-severity>error</error-severity>", f.kind, f.tag);
        if !f.path.is_empty() {
            b += &path_element(&f.path);
        }
        b += &format!("<error-message xml:lang=\"en\">{}</error-message>", escape(&f.message));
        if !f.info.is_empty() {
            b += &format!("<error-info>{}</error-info>", f.info);
        }
        b + "</rpc-error>"
    });
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rpc-reply xmlns=\"{BASE}\"{attrs}>{body}</rpc-reply>")
}

/// The path with module names as prefixes, which have to be declared.
fn path_element(p: &str) -> String {
    let mut ns = String::new();
    for m in schema::get().modules() {
        if p.contains(&format!("/{}:", m.name())) {
            ns += &format!(" xmlns:{}=\"{}\"", m.name(), m.namespace());
        }
    }
    format!("<error-path{ns}>{}</error-path>", escape(p))
}

enum Source {
    Store(Datastore),
    Data(Node),
}

fn source(op: Xml, what: &str) -> Result<Source> {
    let s = child(op, what).ok_or_else(|| element("missing-element", what))?;
    let d = elements(s).next().ok_or_else(|| element("missing-element", what))?;
    Ok(Source::Store(match d.tag_name().name() {
        "running" => Datastore::Running,
        "candidate" => Datastore::Candidate,
        "startup" => Datastore::Startup,
        "config" => {
            let mut n = Node::default();
            for e in elements(d) {
                change(e, None, Op::Merge)?.apply(&mut n)?;
            }
            return Ok(Source::Data(n));
        }
        other => return Err(element("operation-not-supported", other)),
    }))
}

/// What an element in `<config>` asks for.
fn change(x: Xml, parent: Option<&'static schema::Node>, inherited: Op) -> Result<Change> {
    let name = x.tag_name().name();
    let s = resolve(x, parent)?;
    let op = match x.attribute((BASE, "operation")) {
        None => inherited,
        Some("merge") => Op::Merge,
        Some("replace") => Op::Replace,
        Some("create") => Op::Create,
        Some("delete") => Op::Delete,
        Some("remove") => Op::Remove,
        Some(_) => return Err(Failure { info: format!("<bad-attribute>operation</bad-attribute><bad-element>{name}</bad-element>"), ..fail("application", "bad-attribute", "unknown operation") }),
    };
    if matches!(s.kind, Kind::Leaf | Kind::LeafList) {
        return Ok(Change { schema: s, op, keys: vec![], value: Some(canonical(s, &value(x, s)?)), sub: vec![] });
    }
    let mut keys = vec![];
    for k in &s.keys {
        let d = s.kid(k).expect("keys are leaves of their list");
        let e = child(x, d.bare()).ok_or_else(|| Failure { info: format!("<bad-element>{}</bad-element>", d.bare()), ..fail("application", "missing-element", format!("{name}: no key {}", d.bare())) })?;
        keys.push(canonical(d, &value(e, d)?));
    }
    let below = if matches!(op, Op::Replace | Op::Create) { Op::Merge } else { op };
    let sub = elements(x).filter(|e| !s.keys.iter().any(|k| k.ends_with(&format!(":{}", e.tag_name().name())))).map(|e| change(e, Some(s), below)).collect::<Result<_>>()?;
    Ok(Change { schema: s, op, keys, value: None, sub })
}

fn resolve(x: Xml, parent: Option<&'static schema::Node>) -> Result<&'static schema::Node> {
    let name = x.tag_name().name();
    let module = x.tag_name().namespace().and_then(|ns| schema::get().module_by_namespace(ns));
    let module = module.ok_or_else(|| Failure { info: format!("<bad-element>{name}</bad-element>"), ..fail("application", "unknown-namespace", format!("{name}: no such module")) })?;
    let p = parent.unwrap_or(&schema::get().root);
    p.kid(&format!("{}:{name}", module.name())).ok_or_else(|| Failure { info: format!("<bad-element>{name}</bad-element>"), ..fail("application", "unknown-element", format!("no {name} here")) })
}

fn value(x: Xml, s: &schema::Node) -> Result<String> {
    let v = text(x);
    if s.base != Some(DataValueType::IdentityRef) {
        // Spaces can be meant in text.
        let raw: String = x.children().filter(|c| c.is_text()).filter_map(|c| c.text()).collect();
        return Ok(if s.base == Some(DataValueType::String) && v == raw { raw } else { v });
    }
    // The prefix is one of the document.
    let (p, n) = v.split_once(':').map_or((None, v.as_str()), |(p, n)| (Some(p), n));
    let module = x.lookup_namespace_uri(p).and_then(|ns| schema::get().module_by_namespace(ns));
    // Without a declaration, by the name of the module.
    let module = module.map(|m| m.name().to_string()).or_else(|| p.map(String::from));
    module.map(|m| format!("{m}:{n}")).ok_or_else(|| fail("application", "invalid-value", format!("{v}: unknown prefix")))
}

/// The data that a filter selects, in the wanted way of showing defaults.
fn output(mut n: Node, op: Xml) -> Result {
    match child(op, "with-defaults").map(text).as_deref() {
        None | Some("explicit") => {}
        Some("trim") => n.trim(),
        Some("report-all") => {
            n = data::with_defaults(&n).map_err(|e| fail("application", "operation-failed", e))?;
        }
        Some(_) => return Err(Failure { info: format!("<bad-element xmlns:wd=\"{WITH_DEFAULTS}\">wd:with-defaults</bad-element>"), ..fail("protocol", "invalid-value", "with-defaults") }),
    }
    if let Some(f) = child(op, "filter") {
        n = match f.attribute((BASE, "type")).or_else(|| f.attribute("type")) {
            None | Some("subtree") => {
                let mut out = Node::default();
                for e in elements(f) {
                    select(e, &n, &schema::get().root, &mut out);
                }
                out
            }
            Some("xpath") => {
                let x = f.attribute((BASE, "select")).or_else(|| f.attribute("select")).ok_or_else(|| element("missing-attribute", "filter"))?;
                data::select(&n, &to_modules(x, f)?).map_err(|e| fail("protocol", "invalid-value", e))?
            }
            Some(_) => return Err(element("bad-attribute", "filter")),
        };
    }
    Ok(format!("<data>{}</data>", data::print(&n, DataFormat::XML)))
}

/// Whether an element of a filter is about a node.
fn names(x: Xml, n: &Node) -> bool {
    let Some((module, name)) = n.name.split_once(':') else { return false };
    let ns = x.tag_name().namespace();
    x.tag_name().name() == name && ns.is_none_or(|ns| ns.is_empty() || ns == BASE || schema::get().module_by_namespace(ns).is_some_and(|m| m.name() == module))
}

/// Subtree filtering, RFC 6241 section 6. Entries of lists always come with their keys.
fn select(x: Xml, from: &Node, s: &schema::Node, out: &mut Node) {
    for n in from.kids.iter().filter(|n| names(x, n)) {
        let Some(d) = s.kid(&n.name) else { continue };
        if elements(x).next().is_none() {
            if text(x).is_empty() || n.value.as_deref() == Some(text(x).as_str()) {
                let to = out.put(&n.name, &n.key);
                to.value.clone_from(&n.value);
                to.merge(n);
            }
            continue;
        }
        let matches = |e: &Xml| elements(*e).next().is_none() && !text(*e).is_empty();
        let fits = elements(x).filter(matches).all(|e| {
            n.kids.iter().any(|k| {
                let v = d.kid(&k.name).and_then(|s| value(e, s).ok().map(|v| canonical(s, &v)));
                names(e, k) && k.value.is_some() && k.value == v
            })
        });
        if !fits {
            continue;
        }
        let mut part = Node::default();
        if elements(x).all(|e| matches(&e)) {
            part.merge(n);
        }
        for e in elements(x) {
            if matches(&e) {
                n.kids.iter().filter(|k| names(e, k)).for_each(|k| {
                    part.adopt(k.clone());
                });
            } else {
                select(e, n, d, &mut part);
            }
        }
        if part.kids.is_empty() {
            continue;
        }
        let to = out.put(&n.name, &n.key);
        d.keys.iter().filter_map(|k| n.get(k, "")).for_each(|k| {
            to.adopt(k.clone());
        });
        to.merge(&part);
    }
}

/// An expression with the names of modules instead of the prefixes of the document.
fn to_modules(x: &str, at: Xml) -> Result {
    let mut out = String::new();
    let mut word = String::new();
    let mut quote = None;
    let mut chars = x.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            out.push(c);
            if c == q {
                quote = None;
            }
            continue;
        }
        if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') {
            word.push(c);
            continue;
        }
        if c == ':' && chars.peek() != Some(&':') && !out.ends_with(':') && !word.is_empty() {
            let m = at.lookup_namespace_uri(Some(word.as_str())).and_then(|ns| schema::get().module_by_namespace(ns));
            out += &m.map(|m| m.name().to_string()).or_else(|| schema::Schema::source(&word).map(|_| word.clone())).ok_or_else(|| fail("protocol", "invalid-value", format!("unknown prefix {word}")))?;
            word.clear();
            out.push(c);
            continue;
        }
        out += &word;
        word.clear();
        if matches!(c, '\'' | '"') {
            quote = Some(c);
        }
        out.push(c);
    }
    Ok(out + &word)
}

fn get_schema(op: Xml) -> Result {
    let name = child(op, "identifier").map(text).ok_or_else(|| element("missing-element", "identifier"))?;
    let revision = child(op, "version").map(text).filter(|v| !v.is_empty());
    let format = child(op, "format").map(text).unwrap_or_else(|| "yang".into());
    let m = schema::get().modules().find(|m| m.name() == name && revision.as_deref().is_none_or(|r| m.revision() == Some(r)));
    match (m, Schema::source(&name)) {
        (Some(_), Some(t)) if format.rsplit(':').next() == Some("yang") => Ok(format!("<data xmlns=\"{MONITORING}\">{}</data>", escape(t))),
        (Some(_), Some(_)) => Err(fail("application", "invalid-value", "the only format is yang")),
        _ => Err(fail("application", "invalid-value", format!("no module {name}"))),
    }
}
