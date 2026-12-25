//! gRPC with FRR's own service, `proto/frr-northbound.proto`.
//!
//! As with FRR there is neither encryption nor a check of who asks, so it is only for
//! addresses that nobody else can reach.

use crate::data::{self, Node};
use crate::edit::{at_path, Op, Refusal};
use crate::netconf::execute;
use crate::proto::*;
use crate::proto::northbound_server::{Northbound, NorthboundServer};
use crate::schema;
use crate::state;
use crate::store::{first_number, Datastore, Session, Store};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_stream::wrappers::TcpListenerStream;
use tokio_stream::Iter;
use tonic::{Code, Request, Response, Status};
use yang5::data::DataFormat;

/// How many candidates there can be.
const CANDIDATES: usize = 1000;
/// How large a request can be.
const LIMIT: usize = 256 << 20;

struct Candidate {
    data: Node,
    /// The running configuration that it began with.
    base: Node,
}

#[derive(Default)]
struct Inner {
    candidates: BTreeMap<u32, Candidate>,
    last: u32,
    /// The candidate that is ready to be applied, as it was then.
    prepared: Option<(u32, Node)>,
}

#[derive(Clone)]
struct Service {
    store: Arc<Store>,
    inner: Arc<Mutex<Inner>>,
    /// All clients are one, since they are not told apart.
    session: Session,
    version: &'static str,
}

/// Answer in the background.
pub fn serve(l: std::net::TcpListener, store: Arc<Store>, version: &'static str) -> std::io::Result<()> {
    l.set_nonblocking(true)?;
    let service = Service { session: store.new_session(), store, inner: Arc::new(Mutex::new(Inner { last: first_number(), ..Inner::default() })), version };
    let service = NorthboundServer::new(service).max_decoding_message_size(LIMIT).max_encoding_message_size(usize::MAX);
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("grpc").enable_all().build()?;
    std::thread::Builder::new().name("grpc".into()).spawn(move || {
        let r = rt.block_on(async {
            let l = tokio::net::TcpListener::from_std(l).map_err(|e| e.to_string())?;
            tonic::transport::Server::builder().add_service(service).serve_with_incoming(TcpListenerStream::new(l)).await.map_err(|e| e.to_string())
        });
        if let Err(e) = r {
            eprintln!("grpc: {e}");
        }
    })?;
    Ok(())
}

type Result<T> = std::result::Result<T, Status>;
type Stream<T> = Iter<std::vec::IntoIter<Result<T>>>;

fn invalid(r: Refusal) -> Status {
    let at = if r.path.is_empty() { String::new() } else { format!("{}: ", r.path) };
    let code = match r.tag {
        "in-use" => Code::FailedPrecondition,
        _ => Code::InvalidArgument,
    };
    Status::new(code, format!("{at}{}", r.message))
}

fn failed(r: Refusal) -> Status {
    Status::unavailable(r.message)
}

fn unknown(id: u32) -> Status {
    Status::not_found(format!("no candidate {id}"))
}

fn format(e: i32) -> Result<DataFormat> {
    match Encoding::try_from(e) {
        Ok(Encoding::Json) => Ok(DataFormat::JSON),
        Ok(Encoding::Xml) => Ok(DataFormat::XML),
        Err(_) => Err(Status::invalid_argument("unknown encoding")),
    }
}

fn tree(n: &Node, encoding: i32, defaults: bool) -> Result<Option<DataTree>> {
    let f = format(encoding)?;
    let data = if defaults { data::print(&data::with_defaults(n).map_err(Status::internal)?, f) } else { data::print(n, f) };
    Ok(Some(DataTree { encoding, data }))
}

/// The changes from `base` to `mine`, made to `to`.
fn rebase(base: &Node, mine: &Node, to: &mut Node) {
    for k in &base.kids {
        if mine.get(&k.name, &k.key).is_none() {
            to.remove(&k.name, &k.key);
        }
    }
    for k in &mine.kids {
        match base.get(&k.name, &k.key) {
            Some(b) if b == k => {}
            b => {
                let empty = Node::default();
                let t = to.put(&k.name, &k.key);
                if b.is_none_or(|b| b.value != k.value) {
                    t.value.clone_from(&k.value);
                }
                rebase(b.unwrap_or(&empty), k, t);
            }
        }
    }
}

impl Service {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn candidate(&self, id: u32) -> Result<Node> {
        self.inner().candidates.get(&id).map(|c| c.data.clone()).ok_or_else(|| unknown(id))
    }

    fn change(&self, id: u32, f: impl FnOnce(&mut Node) -> std::result::Result<(), Refusal>) -> Result<()> {
        let mut i = self.inner();
        let c = i.candidates.get_mut(&id).ok_or_else(|| unknown(id))?;
        let mut n = c.data.clone();
        f(&mut n).map_err(invalid)?;
        c.data = crate::store::check_form(&n).map_err(invalid)?;
        Ok(())
    }

    /// Out of the way of the threads that serve all clients.
    async fn run<T: Send + 'static>(&self, f: impl FnOnce(Service) -> Result<T> + Send + 'static) -> Result<Response<T>> {
        let s = self.clone();
        tokio::task::spawn_blocking(move || f(s)).await.map_err(|_| Status::internal("internal error"))?.map(Response::new)
    }

    fn get(&self, r: GetRequest) -> Result<Vec<Result<GetResponse>>> {
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as i64;
        let what = get_request::DataType::try_from(r.r#type).map_err(|_| Status::invalid_argument("unknown type of data"))?;
        let mut all = Node::default();
        if what != get_request::DataType::State {
            all = self.store.get(Datastore::Running).map_err(failed)?;
            if r.with_defaults {
                all = data::with_defaults(&all).map_err(Status::internal)?;
            }
        }
        if what != get_request::DataType::Config {
            all.merge(&state::read(&self.store, r.path.iter().any(|p| state::wants_routes(p))));
        }
        let paths = if r.path.is_empty() { vec!["/".to_string()] } else { r.path };
        paths
            .iter()
            .map(|p| {
                let data = if matches!(p.as_str(), "/" | "/*") { tree(&all, r.encoding, false)? } else { tree(&data::select(&all, p).map_err(Status::invalid_argument)?, r.encoding, false)? };
                Ok(Ok(GetResponse { timestamp, data }))
            })
            .collect()
    }

    fn commit(&self, r: CommitRequest) -> Result<CommitResponse> {
        use commit_request::Phase;
        let phase = Phase::try_from(r.phase).map_err(|_| Status::invalid_argument("unknown phase"))?;
        let id = r.candidate_id;
        let done = |transaction_id| Ok(CommitResponse { transaction_id, error_message: String::new() });
        let check = |n: &Node| {
            self.store.allowed(Datastore::Running, self.session).map_err(invalid)?;
            if data::differences(&self.store.get(Datastore::Running).map_err(failed)?, n).is_empty() {
                return Err(Status::aborted("no changes"));
            }
            self.store.validate(n, true).map_err(invalid)
        };
        let apply = |n: &Node| {
            self.store.allowed(Datastore::Running, self.session).map_err(invalid)?;
            self.store.replace(n, crate::store::Confirm::Now, &r.comment).map_err(invalid)?;
            // From here on it is what others change that it is compared with.
            let running = self.store.get(Datastore::Running).map_err(failed)?;
            if let Some(c) = self.inner().candidates.get_mut(&id) {
                c.base = running;
            }
            done(self.store.transactions().last().map_or(0, |t| t.id))
        };
        let misuse = || Status::failed_precondition("this candidate is not prepared");
        match phase {
            Phase::Validate => {
                self.store.validate(&self.candidate(id)?, true).map_err(invalid)?;
                done(0)
            }
            Phase::Prepare => {
                let n = self.candidate(id)?;
                if self.inner().prepared.is_some() {
                    return Err(Status::failed_precondition("another transaction is prepared"));
                }
                check(&n)?;
                let mut i = self.inner();
                if i.prepared.is_some() {
                    return Err(Status::failed_precondition("another transaction is prepared"));
                }
                i.prepared = Some((id, n));
                done(0)
            }
            Phase::Abort => self.inner().prepared.take_if(|p| p.0 == id).map_or_else(|| Err(misuse()), |_| done(0)),
            Phase::Apply => {
                let (_, n) = self.inner().prepared.take_if(|p| p.0 == id).ok_or_else(misuse)?;
                apply(&n)
            }
            Phase::All => {
                let n = self.candidate(id)?;
                if self.inner().prepared.is_some() {
                    return Err(Status::failed_precondition("another transaction is prepared"));
                }
                check(&n)?;
                apply(&n)
            }
        }
    }
}

#[tonic::async_trait]
impl Northbound for Service {
    type GetStream = Stream<GetResponse>;
    type ListTransactionsStream = Stream<ListTransactionsResponse>;

    async fn get_capabilities(&self, _: Request<GetCapabilitiesRequest>) -> Result<Response<GetCapabilitiesResponse>> {
        let text = |t: Option<&str>| t.unwrap_or_default().to_string();
        let supported_modules =
            schema::get().modules().filter(|m| m.is_implemented()).map(|m| ModuleData { name: m.name().into(), organization: text(m.organization()), revision: text(m.revision()) }).collect();
        Ok(Response::new(GetCapabilitiesResponse {
            frr_version: self.version.into(),
            rollback_support: true,
            supported_modules,
            supported_encodings: vec![Encoding::Json as i32, Encoding::Xml as i32],
        }))
    }

    async fn get(&self, r: Request<GetRequest>) -> Result<Response<Self::GetStream>> {
        self.run(|s| s.get(r.into_inner()).map(tokio_stream::iter)).await
    }

    async fn create_candidate(&self, _: Request<CreateCandidateRequest>) -> Result<Response<CreateCandidateResponse>> {
        self.run(|s| {
            let data = s.store.get(Datastore::Running).map_err(failed)?;
            let mut i = s.inner();
            if i.candidates.len() >= CANDIDATES {
                return Err(Status::resource_exhausted("too many candidates"));
            }
            i.last += 1;
            let candidate_id = i.last;
            i.candidates.insert(candidate_id, Candidate { base: data.clone(), data });
            Ok(CreateCandidateResponse { candidate_id })
        })
        .await
    }

    async fn delete_candidate(&self, r: Request<DeleteCandidateRequest>) -> Result<Response<DeleteCandidateResponse>> {
        let id = r.into_inner().candidate_id;
        let mut i = self.inner();
        i.prepared.take_if(|p| p.0 == id);
        i.candidates.remove(&id).map(|_| Response::new(DeleteCandidateResponse {})).ok_or_else(|| unknown(id))
    }

    async fn update_candidate(&self, r: Request<UpdateCandidateRequest>) -> Result<Response<UpdateCandidateResponse>> {
        let id = r.into_inner().candidate_id;
        self.run(move |s| {
            let running = s.store.get(Datastore::Running).map_err(failed)?;
            let mut i = s.inner();
            let c = i.candidates.get_mut(&id).ok_or_else(|| unknown(id))?;
            let mut n = running.clone();
            rebase(&c.base, &c.data, &mut n);
            *c = Candidate { data: n, base: running };
            Ok(UpdateCandidateResponse {})
        })
        .await
    }

    async fn edit_candidate(&self, r: Request<EditCandidateRequest>) -> Result<Response<EditCandidateResponse>> {
        let r = r.into_inner();
        self.run(move |s| {
            s.change(r.candidate_id, |n| {
                r.update.iter().try_for_each(|u| at_path(&u.path, Some(&u.value), Op::Merge)?.apply(n))?;
                r.delete.iter().try_for_each(|d| at_path(&d.path, Some(&d.value), Op::Remove)?.apply(n))
            })?;
            Ok(EditCandidateResponse {})
        })
        .await
    }

    async fn load_to_candidate(&self, r: Request<LoadToCandidateRequest>) -> Result<Response<LoadToCandidateResponse>> {
        let r = r.into_inner();
        self.run(move |s| {
            let c = r.config.ok_or_else(|| Status::invalid_argument("no configuration"))?;
            let new = Node::read(&data::parse(&c.data, format(c.encoding)?).map_err(Status::invalid_argument)?);
            let replace = r.r#type == load_to_candidate_request::LoadType::Replace as i32;
            s.change(r.candidate_id, |n| {
                if replace {
                    *n = new;
                } else {
                    crate::edit::merge(&new, n)?;
                }
                Ok(())
            })?;
            Ok(LoadToCandidateResponse {})
        })
        .await
    }

    async fn commit(&self, r: Request<CommitRequest>) -> Result<Response<CommitResponse>> {
        self.run(|s| s.commit(r.into_inner())).await
    }

    async fn list_transactions(&self, _: Request<ListTransactionsRequest>) -> Result<Response<Self::ListTransactionsStream>> {
        self.run(|s| {
            // The newest first, as FRR does it.
            let list = s.store.transactions().into_iter().rev().map(|t| Ok(ListTransactionsResponse { id: t.id, client: t.client, date: t.date, comment: t.comment }));
            Ok(tokio_stream::iter(list.collect::<Vec<_>>()))
        })
        .await
    }

    async fn get_transaction(&self, r: Request<GetTransactionRequest>) -> Result<Response<GetTransactionResponse>> {
        let r = r.into_inner();
        self.run(move |s| {
            let n = s.store.transaction(r.transaction_id).ok_or_else(|| Status::not_found(format!("no transaction {}", r.transaction_id)))?;
            Ok(GetTransactionResponse { config: tree(&n, r.encoding, r.with_defaults)? })
        })
        .await
    }

    async fn lock_config(&self, _: Request<LockConfigRequest>) -> Result<Response<LockConfigResponse>> {
        self.store.lock(Datastore::Running, self.session).map(|_| Response::new(LockConfigResponse {})).map_err(|e| Status::failed_precondition(e.1))
    }

    async fn unlock_config(&self, _: Request<UnlockConfigRequest>) -> Result<Response<UnlockConfigResponse>> {
        self.store.unlock(Datastore::Running, self.session).map(|_| Response::new(UnlockConfigResponse {})).map_err(|e| Status::failed_precondition(e.message))
    }

    async fn execute(&self, r: Request<ExecuteRequest>) -> Result<Response<ExecuteResponse>> {
        let r = r.into_inner();
        self.run(move |s| {
            let name = r.path.trim_matches('/');
            let input: Vec<_> = r.input.iter().map(|i| (i.path.rsplit(['/', ':']).next().unwrap_or("").to_string(), i.value.clone())).collect();
            execute(&s.store, name, &input).map_err(|e| e.map_or_else(|| Status::invalid_argument(format!("no operation {name}")), Status::internal))?;
            Ok(ExecuteResponse { output: vec![] })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_are_moved() {
        let n = |t: &[(&str, &str)]| {
            let mut n = Node::default();
            t.iter().for_each(|(a, v)| n.put(a, "").put("x", "").value = Some(v.to_string()));
            n
        };
        let base = n(&[("same", "1"), ("gone", "1"), ("mine", "1"), ("theirs", "1"), ("both", "1")]);
        let mine = n(&[("same", "1"), ("mine", "2"), ("theirs", "1"), ("both", "2"), ("new", "2")]);
        let mut to = n(&[("same", "1"), ("gone", "1"), ("mine", "1"), ("theirs", "3"), ("both", "3"), ("other", "3")]);
        rebase(&base, &mine, &mut to);
        let all: Vec<_> = to.kids.iter().map(|k| format!("{}{}", k.name, k.value_of("x").unwrap())).collect();
        assert_eq!(all, ["same1", "mine2", "theirs3", "both2", "other3", "new2"]);
    }
}
