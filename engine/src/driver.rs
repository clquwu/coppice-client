//! High-level integration loop: opaque transport, private governance, and application storage.
use crate::codec::Wire;
use crate::{
    Client, Error, Event, Fetch, HistoryInvitation, HistoryProgress, HistoryRange, Id, JoinRequest,
    MembershipService, Outbound, Policy, Result, Store, Transport,
};
use std::collections::{BTreeSet, VecDeque};

/// Host-side scheduling and I/O budgets. These do not change authenticated protection/history.
#[derive(Clone)]
pub struct DriverOptions {
    /// Maximum queued events resolved in one dependency-resolution pass.
    pub operations: usize,
    /// Maximum response bytes accepted during a call, including control and plaintext frames.
    pub download_bytes: usize,
    /// Maximum outgoing records uploaded by one flush, at least one. Later calls upload the rest.
    pub upload_records: usize,
    /// Maximum mailbox records processed by one poll.
    pub mailbox_page: usize,
    /// Require fresh global membership before each send, blocking sends during a partition.
    pub sync_before_send: bool,
}

/// One bounded call of an explicitly authorized source archive export.
pub struct CheckedHistoryExport {
    /// Stable grant identity, including while the source index is being prepared.
    pub grant: crate::HistoryGrantId,
    /// Source preparation progress when the root has yet to be published.
    pub progress: Option<crate::HistoryExportProgress>,
    /// Immutable private forwarding root after durable publication.
    pub root: Option<Outbound>,
    /// Bounded I/O and event summary.
    pub report: DriverReport,
}
impl Default for DriverOptions {
    fn default() -> Self {
        Self {
            operations: 512,
            download_bytes: 8 * 1024 * 1024,
            upload_records: 100_000,
            mailbox_page: 64,
            sync_before_send: false,
        }
    }
}
/// Measured canonical API payload bytes and operations. HTTP/relay framing, source-IP hiding,
/// authentication issuance, and service storage overhead are separate deployment costs.
#[derive(Clone, Default, Debug)]
pub struct IoStats {
    /// Bytes uploaded in canonical request payloads.
    pub uploaded: u64,
    /// Bytes downloaded in protocol responses.
    pub downloaded: u64,
    /// Service operations, with a batched selector lookup counted once.
    pub requests: u64,
    /// Blinded roster-proof requests.
    pub proof_requests: u64,
    /// Full private membership reads needed for management/contribution validation.
    pub membership_reads: u64,
}
/// A completed or explicitly deferred integration step. Plaintext notifications have already
/// been stored atomically by `Store::commit` before being returned here.
#[derive(Default)]
pub struct DriverReport {
    /// Verified message, membership, history and deferred-work notifications.
    pub events: Vec<Event>,
    /// Missing immutable objects; the core retains their dependent ciphertexts for later retry.
    pub unavailable: Vec<Fetch>,
    /// Canonical API traffic incurred by this step.
    pub io: IoStats,
    /// This poll filled its bounded mailbox page, by records or by bytes. Schedule another
    /// poll even when every record was an already-seen retry and `events` is empty. False does not promise
    /// future delivery; asynchronous hosts must still poll when new traffic may arrive.
    pub mailbox_more: bool,
    /// Set by `poll_delivery` if queued ciphertext could not be uploaded. What was received is
    /// stored all the same, and the ciphertext stays queued for the next flush, send or poll.
    pub upload_error: Option<Error>,
}
/// A durably prepared application send and the independent result of its upload attempt.
/// An upload error must be retried with `send_once` and the same operation, or with `flush`.
/// It must never be retried by calling the non-idempotent `send` method.
pub struct SendAttempt {
    /// Durable operation identity, recoverable through `Client::send_operation`.
    pub operation: crate::SendOperation,
    /// Outcome of bounded outbox progress; check `operation.upload_pending` for this message.
    /// A recorded server acknowledgment is not a recipient delivery/read receipt.
    pub upload: Result<DriverReport>,
}
/// Verified progress for one exact recipient-addressed enrollment delivery.
pub struct EnrollmentAcceptance {
    /// True only after the exact ciphertext's authenticated key import and its
    /// receipt were committed together. False leaves the private item pending.
    pub accepted: bool,
    /// Bounded dependency/readiness work. Its events alone are not a receipt.
    pub report: DriverReport,
}
/// Integratable device: applications provide transport, independent governance and storage.
/// This type handles control uploads, fetches, directory proofs, sender updates and retries.
pub struct Driver<S: Store, T: Transport, A: MembershipService> {
    client: Client<S>,
    transport: T,
    authority: A,
    options: DriverOptions,
}
impl<S: Store, T: Transport, A: MembershipService> Driver<S, T, A> {
    /// Attach adapters to an existing/new client without copying its sending identity.
    pub fn new(
        client: Client<S>,
        transport: T,
        mut authority: A,
        options: DriverOptions,
    ) -> Result<Self> {
        if options.operations == 0
            || options.mailbox_page == 0
            || options.mailbox_page > 256
            || options.download_bytes == 0
        {
            return Err(Error::Limit);
        }
        if let Some((contact, anchor)) = client.owner_contact()? {
            authority.owner_changed(&contact, &anchor)?;
        }
        Ok(Self {
            client,
            transport,
            authority,
            options,
        })
    }
    /// Read the protocol client and its application storage.
    pub fn client(&self) -> &Client<S> {
        &self.client
    }
    /// Access explicit lifecycle APIs when a deployment needs finer orchestration.
    pub fn client_mut(&mut self) -> &mut Client<S> {
        &mut self.client
    }
    /// Recover owned adapters for shutdown, testing or configuration changes.
    pub fn into_parts(self) -> (Client<S>, T, A) {
        (self.client, self.transport, self.authority)
    }
    /// Current private enrollment offer, with fresh inventory issued automatically after imports.
    pub fn join_request(&self) -> Result<JoinRequest> {
        self.client.join_request()
    }
    fn account(report: &mut DriverReport, up: usize, down: usize, limit: usize) -> Result<()> {
        report.io.requests = report.io.requests.checked_add(1).ok_or(Error::Limit)?;
        report.io.uploaded = report
            .io
            .uploaded
            .checked_add(up as u64)
            .ok_or(Error::Limit)?;
        report.io.downloaded = report
            .io
            .downloaded
            .checked_add(down as u64)
            .ok_or(Error::Limit)?;
        if report.io.downloaded > limit as u64 {
            return Err(Error::Limit);
        }
        Ok(())
    }
    fn register_current(&mut self, report: &mut DriverReport, expected: Id) -> Result<()> {
        if self
            .client
            .current_era()?
            .is_some_and(|(era, _)| era == expected)
        {
            let registration = self.client.delivery_registration()?.ok_or(Error::State)?;
            self.transport.register(&registration)?;
            Self::account(
                report,
                registration.to_bytes().len(),
                0,
                self.options.download_bytes,
            )?;
        }
        Ok(())
    }
    fn flush_into(&mut self, report: &mut DriverReport) -> Result<()> {
        self.flush_outbox(report, self.client.history_scoped_outbox(None)?)
    }
    fn flush_outbox(&mut self, report: &mut DriverReport, outbox: Vec<Outbound>) -> Result<()> {
        self.upload_outbox(report, outbox)?
    }
    /// The inner result is what the transport said about the uploads, the outer one everything else.
    fn upload_outbox(
        &mut self,
        report: &mut DriverReport,
        mut outbox: Vec<Outbound>,
    ) -> Result<Result<()>> {
        // Refusing a longer outbox would leave it stuck for good: nothing else ever empties it.
        outbox.truncate(self.options.upload_records.max(1));
        if let Some(registration) = self.client.delivery_registration()? {
            if outbox
                .iter()
                .any(|o| o.authorization == registration.capability)
            {
                if let Err(err) = self.transport.register(&registration) {
                    return Ok(Err(err));
                }
                Self::account(
                    report,
                    registration.to_bytes().len(),
                    0,
                    self.options.download_bytes,
                )?;
            }
        }
        let mut accepted = Vec::new();
        for out in outbox {
            if let Err(err) = self.transport.put(&out) {
                if !accepted.is_empty() {
                    let _ = self.client.acknowledge_many(&accepted);
                }
                return Ok(Err(err));
            }
            Self::account(report, out.to_bytes().len(), 0, self.options.download_bytes)?;
            accepted.push(out.id);
        }
        if !accepted.is_empty() {
            self.client.acknowledge_many(&accepted)?;
        }
        Ok(Ok(()))
    }
    /// Publish only already committed immutable records, acknowledging successful durable writes.
    pub fn flush(&mut self) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        self.flush_into(&mut report)?;
        Ok(report)
    }
    fn obtain_view(&mut self, report: &mut DriverReport, era: Option<Id>) -> Result<()> {
        if self.client.has_membership_evidence(era)? {
            return Ok(());
        }
        report.io.membership_reads += 1;
        let request = self.client.membership_evidence_request(era)?;
        let evidence_selector = request.selector;
        let events = self.fetch_many(std::slice::from_ref(&request), report)?;
        self.resolve(events, report, false)?;
        if self.client.has_membership_evidence(era)? {
            return Ok(());
        }
        // Legacy groups or withholding replicas can fall back to a separately authenticated
        // owner query. Ordinary refresh does not require owner availability when retained
        // encrypted evidence is served by an honest relay.
        let request = self.client.membership_request(era)?;
        let view = self.authority.authenticated_membership(&request)?;
        Self::account(
            report,
            request.to_private_bytes().len(),
            view.to_private_bytes().len(),
            self.options.download_bytes,
        )?;
        self.client.install_membership_view(view)?;
        report
            .unavailable
            .retain(|f| f.selector != evidence_selector);
        Ok(())
    }
    fn receive_one(&mut self, bytes: &[u8]) -> Result<Vec<Event>> {
        match self.client.receive(bytes) {
            Ok(events) => Ok(events),
            Err(Error::Replay) => Ok(Vec::new()),
            Err(Error::Limit) => {
                self.client.defer_record(bytes)?;
                Ok(vec![Event::BudgetLimited])
            }
            Err(Error::Crypto | Error::Unauthorized | Error::Malformed | Error::Conflict) => {
                Ok(vec![Event::Rejected {
                    id: crate::crypto::hash(b"rejected delivery", &[bytes]),
                    reason: "record authentication/context rejected".into(),
                }])
            }
            Err(e) => Err(e),
        }
    }
    fn sync_head(&mut self, report: &mut DriverReport) -> Result<Vec<Event>> {
        if let Some((contact, anchor)) = self.client.owner_contact()? {
            self.authority.owner_changed(&contact, &anchor)?;
        }
        let request = self.client.begin_sync()?;
        let response = self.authority.head(&request)?;
        Self::account(
            report,
            request.to_bytes().len(),
            response.to_bytes().len(),
            self.options.download_bytes,
        )?;
        let fetches = self.client.finish_sync(response)?;
        self.fetch_many(&fetches, report)
    }
    fn sync_into(&mut self, report: &mut DriverReport) -> Result<Vec<Event>> {
        match self.sync_head(report) {
            Ok(events) => Ok(events),
            Err(first) => {
                // A retired owner cannot answer a fresh challenge. Recover its signed successor
                // chain from relays, without trusting relay arrival order or identity claims.
                let request = self.client.owner_updates_request()?;
                let mut changed = false;
                for _ in 0..self.options.operations {
                    let before = self.client.owner_anchor_fingerprint()?;
                    let page = self.transport.owner_update_page(&request, before, 16)?;
                    if page.updates.len() > 16 {
                        return Err(Error::Limit);
                    }
                    Self::account(
                        report,
                        request.to_bytes().len() + 36,
                        page.updates.iter().map(Vec::len).sum(),
                        self.options.download_bytes,
                    )?;
                    let mut pending = page.updates;
                    let mut page_changed = false;
                    for _ in 0..16 {
                        let mut progress = false;
                        let mut deferred = Vec::new();
                        for b in pending {
                            let bytes = crate::model::Record::decode(&b)
                                .ok()
                                .filter(|r| r.kind == 24)
                                .map_or_else(|| b.clone(), |r| r.first);
                            match self.client.accept_owner_transition(&bytes) {
                                Ok(events) => {
                                    progress = true;
                                    page_changed |= events
                                        .iter()
                                        .any(|e| matches!(e, Event::OwnerChanged { .. }));
                                    report.events.extend(events);
                                }
                                Err(
                                    Error::Crypto
                                    | Error::Unauthorized
                                    | Error::Malformed
                                    | Error::Conflict
                                    | Error::Limit,
                                ) => deferred.push(b),
                                Err(e) => return Err(e),
                            }
                        }
                        pending = deferred;
                        if !progress || pending.is_empty() {
                            break;
                        }
                    }
                    changed |= page_changed;
                    if !page.more {
                        break;
                    }
                    if !page_changed || before == self.client.owner_anchor_fingerprint()? {
                        return Err(first);
                    }
                }
                if changed {
                    self.sync_head(report)
                } else {
                    Err(first)
                }
            }
        }
    }
    fn fetch_many(&mut self, requests: &[Fetch], report: &mut DriverReport) -> Result<Vec<Event>> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        if requests.len() > 256 {
            let mut events = Vec::new();
            for batch in requests.chunks(256) {
                events.extend(self.fetch_many(batch, report)?);
            }
            return Ok(events);
        }
        let responses = self.transport.fetch_batch(requests)?;
        if responses.len() != requests.len() {
            return Err(Error::Malformed);
        }
        let down = 4
            + responses.len() * 4
            + responses
                .iter()
                .flatten()
                .map(|b| 4 + b.len())
                .sum::<usize>();
        Self::account(
            report,
            requests.iter().map(|r| r.to_bytes().len()).sum::<usize>() + 4,
            down,
            self.options.download_bytes,
        )?;
        let mut batch = Vec::new();
        let mut fallbacks = Vec::new();
        for (request, records) in requests.iter().zip(responses) {
            if matches!(
                request.kind,
                crate::FetchKind::RosterProof { .. } | crate::FetchKind::RosterSearch { .. }
            ) {
                report.io.proof_requests += 1;
            }
            if records.is_empty() && !matches!(request.kind, crate::FetchKind::Discovery) {
                if let Some(fallback) = self.client.fetch_fallback(request)? {
                    fallbacks.push(Event::Fetch(fallback));
                } else {
                    report.unavailable.push(request.clone());
                }
            }
            batch.extend(records);
        }
        let mut events = self.client.receive_batch(&batch)?;
        events.extend(fallbacks);
        Ok(events)
    }
    fn resolve(
        &mut self,
        initial: Vec<Event>,
        report: &mut DriverReport,
        already_synced: bool,
    ) -> Result<()> {
        self.resolve_with_owner(initial, report, already_synced, true)
    }

    fn resolve_with_owner(
        &mut self,
        initial: Vec<Event>,
        report: &mut DriverReport,
        already_synced: bool,
        allow_owner: bool,
    ) -> Result<()> {
        let mut queue: VecDeque<_> = initial.into();
        let mut fetched = BTreeSet::new();
        let mut synced = already_synced;
        let mut views = BTreeSet::new();
        let mut operations = 0;
        while let Some(event) = queue.pop_front() {
            if operations >= self.options.operations {
                report.events.push(Event::WorkRemaining);
                report.events.push(event);
                report.events.extend(queue);
                return Ok(());
            }
            operations += 1;
            match &event {
                Event::OwnerChanged { contact, anchor } => {
                    self.authority.owner_changed(contact, anchor)?
                }
                Event::Fetch(request) if fetched.insert(request.selector) => {
                    queue.extend(self.fetch_many(std::slice::from_ref(request), report)?)
                }
                Event::SyncRequired if !synced => {
                    synced = true;
                    let events = if allow_owner {
                        self.sync_into(report)?
                    } else {
                        self.delivery_head_events(report)?
                    };
                    queue.extend(events);
                }
                Event::MembershipRequired { era } if views.insert(*era) => {
                    if allow_owner {
                        self.obtain_view(report, Some(*era))?;
                    } else if !self.client.has_membership_evidence(Some(*era))? {
                        let request = self.client.membership_evidence_request(Some(*era))?;
                        queue.extend(self.fetch_many(&[request], report)?);
                    }
                    if self.client.has_membership_evidence(Some(*era))? {
                        queue.extend(self.client.retry_pending()?);
                    }
                }
                Event::WorkRemaining => queue.extend(self.client.retry_pending()?),
                _ => (),
            }
            report.events.push(event);
        }
        Ok(())
    }
    /// Resume the latest prepared entry through a fresh head, batched wrapper lookup, common
    /// ciphertext, and blinded own-membership proof. No full roster read is required.
    pub fn sync(&mut self) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        let events = self.sync_into(&mut report)?;
        self.resolve(events, &mut report, true)?;
        self.flush_into(&mut report)?;
        Ok(report)
    }
    /// Encrypt, persist and publish one message; sender updates/credential publication are automatic.
    pub fn send(&mut self, plaintext: &[u8]) -> Result<(Id, DriverReport)> {
        let mut report = DriverReport::default();
        if self.options.sync_before_send {
            let events = self.sync_into(&mut report)?;
            self.resolve(events, &mut report, true)?;
        }
        let out = self.client.encrypt(plaintext)?;
        self.flush_into(&mut report)?;
        Ok((out.id, report))
    }
    /// Prepare one durable application operation, then attempt its immutable upload.
    /// Retry the same positive sequence and bytes after any error, including an uncertain
    /// storage commit. Completed retries do not consume another sender counter or emit another
    /// message. The host must persist its sequence/draft before calling this method.
    pub fn send_once(&mut self, sequence: u64, plaintext: &[u8]) -> Result<SendAttempt> {
        let mut report = DriverReport::default();
        let existing = self.client.send_operation(sequence)?;
        if existing.is_some_and(|o| o.abandoned) {
            return Err(Error::Replay);
        }
        if self.options.sync_before_send && existing.is_none_or(|o| o.message_id.is_none()) {
            let events = self.sync_into(&mut report)?;
            self.resolve(events, &mut report, true)?;
        }
        let operation = self.client.prepare_send(sequence, plaintext)?;
        let upload = self.flush_into(&mut report).map(|()| report);
        let operation = self.client.send_operation(sequence)?.unwrap_or(operation);
        Ok(SendAttempt { operation, upload })
    }
    /// Prepare a durable send only after independent application audience authorization.
    ///
    /// This variant obtains the authenticated complete roster for the encryption era
    /// and calls independent application authorization before preparing ciphertext.
    /// As with `send_once`, `sync_before_send` requires a fresh owner response; otherwise
    /// verified cached membership allows sends while the owner is unavailable. The
    /// callback must check current independent authorization and not reenter this driver.
    /// Already prepared immutable retries keep their original audience and never
    /// re-encrypt under a newer membership.
    pub fn send_once_checked(
        &mut self,
        sequence: u64,
        plaintext: &[u8],
        authorize: impl FnMut(Id, &[Id]) -> Result<()>,
    ) -> Result<SendAttempt> {
        self.checked_send(sequence, plaintext, authorize, false)
    }
    /// Use the latest owner-signed head available through delivery before a new
    /// ciphertext. An explicitly strict driver still requires a fresh owner reply.
    /// A committed operation always retries its exact original ciphertext.
    pub fn send_once_checked_observed(
        &mut self,
        sequence: u64,
        plaintext: &[u8],
        authorize: impl FnMut(Id, &[Id]) -> Result<()>,
    ) -> Result<SendAttempt> {
        self.checked_send(sequence, plaintext, authorize, true)
    }
    fn checked_send(
        &mut self,
        sequence: u64,
        plaintext: &[u8],
        mut authorize: impl FnMut(Id, &[Id]) -> Result<()>,
        observe_delivery: bool,
    ) -> Result<SendAttempt> {
        let mut report = DriverReport::default();
        let existing = self.client.send_operation(sequence)?;
        let mut authorized_era = None;
        if existing.is_none_or(|o| o.message_id.is_none()) {
            if self.options.sync_before_send {
                let events = self.sync_into(&mut report)?;
                self.resolve(events, &mut report, true)?;
            } else if observe_delivery {
                self.observe_delivery_into(&mut report)?;
            }
            self.obtain_view(&mut report, None)?;
            let (era, members) = self.client.verified_audience()?;
            authorize(self.client.group_id()?, &members)?;
            authorized_era = Some(era);
        }
        let operation = self
            .client
            .prepare_send_in_era(sequence, plaintext, authorized_era)?;
        let upload = self.flush_into(&mut report).map(|()| report);
        let operation = self.client.send_operation(sequence)?.unwrap_or(operation);
        Ok(SendAttempt { operation, upload })
    }
    /// Synchronize and return authenticated current membership for explicit management
    /// and history authorization. This does not itself authorize a history transfer.
    pub fn current_membership(&mut self) -> Result<(Vec<Id>, DriverReport)> {
        let mut report = self.sync()?;
        self.obtain_view(&mut report, None)?;
        Ok((self.client.verified_members()?, report))
    }
    fn delivery_head_events(&mut self, report: &mut DriverReport) -> Result<Vec<Event>> {
        let request = self.client.delivery_head_request()?;
        let head = self.transport.published_head(&request)?;
        Self::account(
            report,
            request.to_bytes().len(),
            head.as_ref().map_or(1, |c| 1 + c.to_bytes().len()),
            self.options.download_bytes,
        )?;
        let fetches = self.client.observe_published_head(head)?;
        self.fetch_many(&fetches, report)
    }

    fn observe_delivery_into(&mut self, report: &mut DriverReport) -> Result<()> {
        let events = self.delivery_head_events(report)?;
        self.resolve(events, report, true)?;
        self.client.require_current_session()
    }
    /// Verify the signed head served by a relay and acquire the authenticated full
    /// roster. A censored replica can hide a newer head but cannot roll one back.
    pub fn observed_membership(&mut self) -> Result<(Id, Vec<Id>, DriverReport)> {
        let mut report = DriverReport::default();
        self.observe_delivery_into(&mut report)?;
        self.obtain_view(&mut report, None)?;
        let (checkpoint, members) = self.client.verified_audience()?;
        Ok((checkpoint, members, report))
    }
    /// Process one delivered record and automatically fetch its authenticated dependencies.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        report.io.downloaded = bytes.len() as u64;
        if bytes.len() > self.options.download_bytes {
            return Err(Error::Limit);
        }
        let events = self.receive_one(bytes)?;
        self.resolve(events, &mut report, false)?;
        self.flush_into(&mut report)?;
        Ok(report)
    }
    /// Process a bounded shared-mailbox page, persisting its cursor after records are safely
    /// consumed or placed in the core's durable pending queue. Crash retries are idempotent.
    pub fn poll(&mut self) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        self.poll_into(&mut report, true)?;
        Ok(report)
    }
    /// Read a delivery page using signed relay data and local keys. Records
    /// needing an owner or historical credentials remain in the durable pending
    /// queue for normal sync; they cannot hold the delivery cursor back. Neither can a failed
    /// upload, which is only named in the report.
    pub fn poll_delivery(&mut self) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        self.poll_into(&mut report, false)?;
        Ok(report)
    }
    fn poll_into(&mut self, report: &mut DriverReport, allow_owner: bool) -> Result<()> {
        let inbox = self.client.inbox()?;
        let cursors = self.client.delivery_cursors()?;
        let scoped = self
            .transport
            .poll_scoped(&inbox, &cursors, self.options.mailbox_page)?;
        let stream = scoped.stream;
        let after = *cursors.get(&stream).unwrap_or(&0);
        let page = scoped.page;
        if page.items.len() > self.options.mailbox_page || page.next_cursor < after {
            return Err(Error::Malformed);
        }
        // A replica also ends a page before the record that would exceed the wire limit.
        let bytes: usize = page.items.iter().map(|i| i.bytes.len()).sum();
        report.mailbox_more =
            page.items.len() == self.options.mailbox_page || bytes > crate::codec::MAX_WIRE / 2;
        let mut previous = after;
        Self::account(
            report,
            inbox.to_bytes().len() + 12,
            12 + page.items.iter().map(|i| i.bytes.len() + 12).sum::<usize>(),
            self.options.download_bytes,
        )?;
        let mut records = Vec::new();
        for item in page.items {
            if item.cursor <= previous || item.cursor > page.next_cursor {
                return Err(Error::Malformed);
            }
            previous = item.cursor;
            records.push(item.bytes);
        }
        if !records.is_empty() {
            let events = self.client.receive_batch(&records)?;
            self.resolve_with_owner(events, report, false, allow_owner)?;
        }
        self.client.finish_inventory_maintenance()?;
        // The records are stored by now. A replica that takes no uploads must not hold back
        // what comes after this page.
        self.client.acknowledge_stream(stream, page.next_cursor)?;
        if allow_owner {
            return self.flush_into(report);
        }
        let outbox = self.client.history_scoped_outbox(None)?;
        report.upload_error = self.upload_outbox(report, outbox)?.err();
        Ok(())
    }
    /// Retry unavailable dependencies/local replay work after transport or quota conditions change.
    pub fn retry(&mut self) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        let events = self.client.retry_pending()?;
        self.resolve(events, &mut report, false)?;
        self.flush_into(&mut report)?;
        Ok(report)
    }
    /// Read past messages that never arrived, see `Client::skip_missing`. Call this when every
    /// replica answered and none had more, or when `poll` fails with `Limit` because the queue is
    /// full of messages that wait. Like `poll_delivery`, this never contacts the owner.
    pub fn skip_missing(&mut self) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        let events = self.client.skip_missing()?;
        self.resolve_with_owner(events, &mut report, false, false)?;
        self.flush_into(&mut report)?;
        Ok(report)
    }
    /// Create fresh entropy without changing group membership. Publication, self-delivery and
    /// contribution installation are handled automatically.
    pub fn refresh_keys(&mut self) -> Result<(Id, DriverReport)> {
        let mut report = DriverReport::default();
        let id = match self.client.contribute() {
            Ok(id) => id,
            Err(Error::MembershipRequired(_)) => {
                self.obtain_view(&mut report, None)?;
                self.client.contribute()?
            }
            Err(e) => return Err(e),
        };
        self.flush_into(&mut report)?;
        self.poll_into(&mut report, true)?;
        Ok((id, report))
    }
    /// Prepare/authorize a membership or policy change, publish it, then enter through this
    /// author's own wrapper. Independent application governance decides whether to approve.
    pub fn change_members(&mut self, members: &[Id], policy: Policy) -> Result<DriverReport> {
        self.change_members_capacity(members, policy, None)
    }
    /// Authorize explicit directory growth without changing existing stable slots or reusing
    /// removed slots. Normal fresh-era self-delivery and finality checks apply.
    pub fn change_members_with_capacity(
        &mut self,
        members: &[Id],
        policy: Policy,
        capacity: u64,
    ) -> Result<DriverReport> {
        self.change_members_capacity(members, policy, Some(capacity))
    }
    fn change_members_capacity(
        &mut self,
        members: &[Id],
        policy: Policy,
        capacity: Option<u64>,
    ) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        let prepare = |client: &mut Client<S>, policy: Policy| match capacity {
            Some(capacity) => client.prepare_era_with_capacity(members, policy, capacity),
            None => client.prepare_era(members, policy),
        };
        let request = match prepare(&mut self.client, policy.clone()) {
            Ok(r) => r,
            Err(Error::MembershipRequired(_)) => {
                self.obtain_view(&mut report, None)?;
                prepare(&mut self.client, policy)?
            }
            Err(e) => return Err(e),
        };
        let certificate = self.authority.finalize(&request)?;
        Self::account(
            &mut report,
            request.to_private_bytes().len(),
            certificate.to_bytes().len(),
            self.options.download_bytes,
        )?;
        self.client.complete_era(certificate)?;
        self.flush_into(&mut report)?;
        let events = self.sync_into(&mut report)?;
        self.resolve(events, &mut report, true)?;
        self.flush_into(&mut report)?;
        self.register_current(&mut report, request.checkpoint())?;
        Ok(report)
    }
    /// Resume an immutable proposal after a lost authorization response or process restart.
    pub fn resume_change(&mut self) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        let request = self.client.finalization_request()?;
        let certificate = self.authority.finalize(&request)?;
        Self::account(
            &mut report,
            request.to_private_bytes().len(),
            certificate.to_bytes().len(),
            self.options.download_bytes,
        )?;
        self.client.complete_era(certificate)?;
        self.flush_into(&mut report)?;
        let events = self.sync_into(&mut report)?;
        self.resolve(events, &mut report, true)?;
        self.register_current(&mut report, request.checkpoint())?;
        Ok(report)
    }
    /// Provision this publisher's path for one eligible producer. Return private recipient
    /// selectors for enrollment; recipients call `accept_inventory`, which emits readiness.
    pub fn provision_path(
        &mut self,
        offers: &[JoinRequest],
        producer: Id,
        tickets: u32,
    ) -> Result<(Vec<Fetch>, DriverReport)> {
        let mut report = DriverReport::default();
        let request = self.client.prepare_cohort(offers, producer, tickets)?;
        let approval = self.authority.authorize_setup(&request)?;
        Self::account(
            &mut report,
            request.to_private_bytes().len(),
            approval.to_bytes().len(),
            self.options.download_bytes,
        )?;
        let fetches = self.client.complete_cohort(approval)?;
        self.flush_into(&mut report)?;
        Ok((fetches, report))
    }
    /// Provision this publisher's unique scopes in a shared plan. The application forwards the
    /// returned private deliveries to their named recipients and collects their fresh offers.
    pub fn provision_inventory(
        &mut self,
        plan: &crate::InventoryPlan,
        offers: &[JoinRequest],
        producer: Id,
        tickets: u32,
    ) -> Result<(Vec<crate::EnrollmentDelivery>, DriverReport)> {
        let request = self
            .client
            .prepare_inventory(plan, offers, producer, tickets)?;
        self.finish_inventory(request)
    }
    /// Provision one authenticated application job exactly once. Persist and reuse
    /// its ID, shared plan and leased offers; conflicting retries are refused.
    pub fn provision_inventory_once(
        &mut self,
        id: Id,
        plan: &crate::InventoryPlan,
        offers: &[JoinRequest],
        producer: Id,
        tickets: u32,
    ) -> Result<(crate::InventoryOperation, DriverReport)> {
        self.client
            .prepare_inventory_once(id, plan, offers, producer, tickets)?;
        self.resume_inventory_operation(id)
    }
    /// Resume only this previously committed publisher job. Owner approval remains
    /// independent; completed jobs flush their original ciphertext without reapproval.
    pub fn resume_inventory_operation(
        &mut self,
        id: Id,
    ) -> Result<(crate::InventoryOperation, DriverReport)> {
        let op = self.client.inventory_operation(id)?.ok_or(Error::State)?;
        if op.cancelled {
            return Err(Error::Replay);
        }
        let report = if op.completed {
            if op.forwarded {
                DriverReport::default()
            } else {
                self.flush()?
            }
        } else {
            let request = self.client.inventory_setup(id)?;
            self.finish_inventory(request)?.1
        };
        Ok((
            self.client.inventory_operation(id)?.ok_or(Error::State)?,
            report,
        ))
    }
    /// Resume a prepared setup after interruption; ticket pools and encrypted packages stay fixed.
    pub fn resume_inventory(&mut self) -> Result<(Vec<crate::EnrollmentDelivery>, DriverReport)> {
        match self.client.setup_request() {
            Ok(request) => self.finish_inventory(request),
            Err(Error::State) => {
                let deliveries = self.client.pending_enrollments()?;
                let report = self.flush()?;
                Ok((deliveries, report))
            }
            Err(e) => Err(e),
        }
    }
    fn finish_inventory(
        &mut self,
        request: crate::SetupRequest,
    ) -> Result<(Vec<crate::EnrollmentDelivery>, DriverReport)> {
        let mut report = DriverReport::default();
        let approval = self.authority.authorize_setup(&request)?;
        Self::account(
            &mut report,
            request.to_private_bytes().len(),
            approval.to_bytes().len(),
            self.options.download_bytes,
        )?;
        let deliveries = self.client.complete_inventory(approval)?;
        self.flush_into(&mut report)?;
        Ok((deliveries, report))
    }
    /// Fetch enrollment deliveries over the private setup exchange. All pool validation,
    /// atomic import, single-use-key erasure and readiness publication happen internally.
    pub fn accept_inventory(&mut self, requests: &[Fetch]) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        let events = self.fetch_many(requests, &mut report)?;
        self.resolve(events, &mut report, false)?;
        self.flush_into(&mut report)?;
        Ok(report)
    }
    /// Process one private enrollment delivery and check its durable exact-item
    /// receipt. A successful fetch or an unrelated processed event cannot confirm
    /// it. Retry the same delivery after any error; committed imports skip fetching
    /// and flush their existing readiness outbox without regenerating key material.
    pub fn accept_enrollment(
        &mut self,
        delivery: &crate::EnrollmentDelivery,
    ) -> Result<EnrollmentAcceptance> {
        let report = if self.client.enrollment_received(delivery)? {
            self.flush()?
        } else {
            self.accept_inventory(std::slice::from_ref(&delivery.request))?
        };
        Ok(EnrollmentAcceptance {
            accepted: self.client.enrollment_received(delivery)?,
            report,
        })
    }
    /// Issue a recipient-bound optional archive grant without exporting live state.
    pub fn grant_history(
        &mut self,
        recipient: &JoinRequest,
        range: HistoryRange,
    ) -> Result<(Outbound, DriverReport)> {
        let mut report = DriverReport::default();
        let out = match self.client.grant_history(recipient, range) {
            Ok(out) => out,
            Err(Error::Missing(_) | Error::MembershipRequired(_)) => {
                self.obtain_view(&mut report, None)?;
                self.client.grant_history(recipient, range)?
            }
            Err(e) => return Err(e),
        };
        self.flush_into(&mut report)?;
        Ok((out, report))
    }
    /// Import a separately prepared history grant; archive downloads remain a separate call.
    pub fn accept_history_grant(&mut self) -> Result<DriverReport> {
        let request = self.client.history_grant_request()?;
        self.accept_inventory(&[request])
    }
    /// Import an explicitly forwarded opaque grant request. New grants use unpredictable
    /// selectors; the issuer forwards `Outbound::retrieval_request()` to this recipient.
    pub fn accept_history_grant_from(&mut self, request: &Fetch) -> Result<DriverReport> {
        self.accept_inventory(std::slice::from_ref(request))
    }
    /// Retrieve only the authorized archive range, independently of current sending/return.
    pub fn read_history(&mut self, range: HistoryRange) -> Result<DriverReport> {
        let requests = self.client.history_requests(range)?;
        let mut report = DriverReport::default();
        for batch in requests.chunks(64) {
            let events = self.fetch_many(batch, &mut report)?;
            self.resolve(events, &mut report, false)?;
        }
        Ok(report)
    }
}
impl<S: Store, T: Transport, A: MembershipService> Driver<S, T, A> {
    /// Produce ready-to-forward, signed private replenishment work at the local low-water mark.
    /// Missing current roster evidence is fetched through governance automatically.
    pub fn maintain_inventory(
        &mut self,
        policy: crate::InventoryPolicy,
    ) -> Result<(Vec<crate::InventoryWork>, DriverReport)> {
        let mut report = DriverReport::default();
        let mut work = match self.client.inventory_maintenance(policy.clone()) {
            Ok(work) => work,
            Err(Error::MembershipRequired(_)) => {
                self.obtain_view(&mut report, None)?;
                self.client.inventory_maintenance(policy)?
            }
            Err(e) => return Err(e),
        };
        if self.client.finish_inventory_maintenance()? {
            work.clear();
        }
        self.flush_into(&mut report)?;
        Ok((work, report))
    }
    /// Execute a privately received ceremony instruction. Exchange implementations need only
    /// lease signed offers and queue opaque recipient messages, including for offline holders.
    pub fn execute_inventory_work(
        &mut self,
        work: &crate::InventoryWork,
        exchange: &mut impl crate::EnrollmentExchange,
    ) -> Result<DriverReport> {
        let required = work.plan.required_offers(work.publisher, work.producer)?;
        // Validate the signed/current work before leasing offers or doing key generation.
        let mut report = DriverReport::default();
        match self.client.validate_inventory_work(work) {
            Ok(()) => (),
            Err(Error::MembershipRequired(_)) => {
                self.obtain_view(&mut report, None)?;
                self.client.validate_inventory_work(work)?
            }
            Err(e) => return Err(e),
        }
        let existing = self.client.inventory_work_deliveries(work.id());
        let deliveries = if let Ok(existing) = existing {
            existing
        } else {
            let mut offers = Vec::new();
            for member in required {
                offers.push(exchange.claim_offer(member, work.id())?)
            }
            if let Some(request) = self.client.prepare_inventory_work(work, &offers)? {
                let approval = self.authority.authorize_setup(&request)?;
                Self::account(
                    &mut report,
                    request.to_private_bytes().len(),
                    approval.to_bytes().len(),
                    self.options.download_bytes,
                )?;
                self.client.complete_inventory(approval)?
            } else {
                self.client.inventory_work_deliveries(work.id())?
            }
        };
        self.flush_into(&mut report)?;
        let mut acknowledged = Vec::new();
        for delivery in deliveries {
            exchange.deliver(&delivery)?;
            acknowledged.push(delivery.request.selector);
        }
        if !acknowledged.is_empty() {
            self.client.acknowledge_enrollments(&acknowledged)?;
        }
        Ok(report)
    }
}

impl<S: Store, T: Transport, A: MembershipService> Driver<S, T, A> {
    /// Send application content with embedded attachment capabilities. Completed attachment
    /// references are part of the original signed bytes and survive history grants unchanged.
    pub fn send_content(&mut self, content: &crate::MessageContent) -> Result<(Id, DriverReport)> {
        content.check_group(self.client.delivery_config()?.group)?;
        let mut report = DriverReport::default();
        if self.options.sync_before_send {
            let events = self.sync_into(&mut report)?;
            self.resolve(events, &mut report, true)?;
        }
        let out = self
            .client
            .encrypt_retained(&content.to_message_bytes(), Some(&content.retention()))?;
        self.flush_into(&mut report)?;
        Ok((out.id, report))
    }
    /// Upload pending immutable attachment records. Keep the job store separate from the
    /// endpoint Store; a crash retries identical bytes and does not advance file input twice.
    pub fn flush_content<J: Store>(
        &mut self,
        jobs: &mut crate::ContentJobs<J>,
    ) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        jobs.check_group(self.client.delivery_config()?.group)?;
        for out in jobs.outbox()? {
            self.transport.put(&out)?;
            Self::account(
                &mut report,
                out.to_bytes().len(),
                0,
                self.options.download_bytes,
            )?;
            jobs.acknowledge(out.id)?;
        }
        Ok(report)
    }
    /// Encrypt and upload one bounded attachment chunk, retaining an immutable retry on error.
    pub fn write_attachment_chunk<J: Store>(
        &mut self,
        jobs: &mut crate::ContentJobs<J>,
        job: crate::AttachmentJob,
        bytes: &[u8],
    ) -> Result<DriverReport> {
        jobs.write_attachment_chunk(job, bytes)?;
        self.flush_content(jobs)
    }
    /// Publish a completed attachment's manifest and return its opaque message reference.
    pub fn finish_attachment<J: Store>(
        &mut self,
        jobs: &mut crate::ContentJobs<J>,
        job: crate::AttachmentJob,
    ) -> Result<(crate::Attachment, DriverReport)> {
        jobs.finish_attachment(job)?;
        let report = self.flush_content(jobs)?;
        Ok((jobs.attachment(job)?, report))
    }
    /// Fetch/verify at most one manifest and one file chunk. Persist returned bytes to the sink
    /// before jobs.acknowledge_chunk; an unacknowledged chunk can be read again after restart.
    pub fn read_attachment_chunk<J: Store>(
        &mut self,
        jobs: &mut crate::ContentJobs<J>,
        job: crate::AttachmentJob,
    ) -> Result<(Option<crate::AttachmentChunk>, DriverReport)> {
        jobs.check_group(self.client.delivery_config()?.group)?;
        let mut report = DriverReport::default();
        for _ in 0..2 {
            let Some(request) = jobs.next_fetch(job)? else {
                return Ok((None, report));
            };
            let records = self.transport.fetch(&request)?;
            Self::account(
                &mut report,
                request.to_bytes().len(),
                records.iter().map(Vec::len).sum(),
                self.options.download_bytes,
            )?;
            if records.is_empty() {
                report.unavailable.push(request);
                return Ok((None, report));
            }
            let mut valid = None;
            for bytes in records {
                match jobs.receive_attachment(job, &bytes) {
                    Ok(result) => {
                        valid = Some(result);
                        break;
                    }
                    Err(Error::Crypto | Error::Malformed | Error::Unauthorized) => (),
                    Err(e) => return Err(e),
                }
            }
            match valid {
                Some(Some(chunk)) => return Ok((Some(chunk), report)),
                Some(None) => (),
                None => return Err(Error::Crypto),
            }
        }
        Ok((None, report))
    }
}

impl<S: Store, T: Transport, A: MembershipService> Driver<S, T, A> {
    /// Prepare and upload an explicit immutable paged export. The returned root is forwarded
    /// privately using retrieval_request(); admission never prepares history automatically.
    pub fn prepare_history_grant(
        &mut self,
        recipient: &JoinRequest,
        range: HistoryRange,
    ) -> Result<(crate::HistoryGrantId, Outbound, DriverReport)> {
        self.publish_paged_history(recipient, range, None, DriverReport::default())
    }

    /// Explicitly authorize and publish a paged grant for a stable application
    /// sequence. Every retry rechecks the installed roster before releasing the
    /// saved ciphertext and selector. Persist the sequence and exact offer/range
    /// before calling, and advance the sequence only after settling forwarding.
    pub fn grant_paged_history_once(
        &mut self,
        sequence: u64,
        recipient: &JoinRequest,
        range: HistoryRange,
        authorize: impl FnOnce(Id, &[Id]) -> Result<()>,
    ) -> Result<(crate::HistoryGrantId, Outbound, DriverReport)> {
        let mut report = DriverReport::default();
        let era = self.authorize_history_export(authorize, &mut report)?;
        self.publish_paged_history(recipient, range, Some((sequence, era)), report)
    }

    fn authorize_history_export(
        &mut self,
        authorize: impl FnOnce(Id, &[Id]) -> Result<()>,
        report: &mut DriverReport,
    ) -> Result<Id> {
        if self.options.sync_before_send {
            let events = self.sync_into(report)?;
            self.resolve(events, report, true)?;
        } else {
            self.observe_delivery_into(report)?;
        }
        self.obtain_view(report, None)?;
        let (era, members) = self.client.verified_audience()?;
        authorize(self.client.group_id()?, &members)?;
        Ok(era)
    }
    fn publish_paged_history(
        &mut self,
        recipient: &JoinRequest,
        range: HistoryRange,
        operation: Option<(u64, Id)>,
        mut report: DriverReport,
    ) -> Result<(crate::HistoryGrantId, Outbound, DriverReport)> {
        // Legacy stored capabilities may need their original segment once to recover signed
        // ordering fields. The normal path already cached these when sending/receiving.
        let mut membership = false;
        for _ in 0..self.options.operations {
            match self
                .client
                .prepare_paged_history(recipient, range, operation)
            {
                Ok((id, out)) => {
                    self.flush_outbox(
                        &mut report,
                        self.client
                            .history_scoped_outbox(operation.map(|(sequence, _)| sequence))?,
                    )?;
                    return Ok((id, out, report));
                }
                Err(Error::MembershipRequired(_)) if !membership => {
                    self.obtain_view(&mut report, None)?;
                    membership = true;
                }
                Err(Error::Missing(id)) => {
                    let request = match self.client.archive_order_request(id) {
                        Ok(r) => r,
                        Err(Error::Missing(_)) if !membership => {
                            self.obtain_view(&mut report, None)?;
                            membership = true;
                            continue;
                        }
                        Err(e) => return Err(e),
                    };
                    let records = self.transport.fetch(&request)?;
                    Self::account(
                        &mut report,
                        request.to_bytes().len(),
                        records.iter().map(Vec::len).sum(),
                        self.options.download_bytes,
                    )?;
                    if records.is_empty() {
                        return Err(Error::Missing(id));
                    }
                    let mut accepted = false;
                    for bytes in records {
                        match self.client.recover_archive_order(&bytes) {
                            Ok(()) => {
                                accepted = true;
                                break;
                            }
                            Err(Error::Crypto | Error::Malformed | Error::Unauthorized) => (),
                            Err(e) => return Err(e),
                        }
                    }
                    if !accepted {
                        return Err(Error::Crypto);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(Error::Limit)
    }
    /// Resume immutable page uploads and recover the same private forwarding root after a crash.
    pub fn resume_history_grant(
        &mut self,
        grant: crate::HistoryGrantId,
    ) -> Result<(Outbound, DriverReport)> {
        let out = self.client.resume_history_grant(grant)?;
        let report = self.flush()?;
        Ok((out, report))
    }
    /// Import only the encrypted root named in a private application invitation.
    /// An exact replay returns its durable progress, even after ticket rotation.
    /// An unavailable object returns no progress and remains retryable.
    pub fn accept_paged_history(
        &mut self,
        request: &Fetch,
        invite: &HistoryInvitation,
    ) -> Result<(Option<HistoryProgress>, DriverReport)> {
        let mut report = DriverReport::default();
        if let Some(progress) = self.client.accepted_history_invitation(request, invite)? {
            return Ok((Some(progress), report));
        }
        let records = self.transport.fetch(request)?;
        Self::account(
            &mut report,
            request.to_bytes().len(),
            records.iter().map(Vec::len).sum(),
            self.options.download_bytes,
        )?;
        if records.is_empty() {
            report.unavailable.push(request.clone());
            return Ok((None, report));
        }
        for bytes in records {
            match self
                .client
                .receive_history_invitation(request, invite, &bytes)
            {
                Ok((progress, events)) => {
                    report.events = events;
                    return Ok((Some(progress), report));
                }
                Err(Error::Malformed | Error::Crypto | Error::Unauthorized) => (),
                Err(e) => return Err(e),
            }
        }
        Err(Error::Unauthorized)
    }
    /// Read at most one encrypted leaf (64 segments), committing each segment and cursor
    /// atomically. Missing objects leave progress resumable; large messages may exhaust this
    /// call's byte budget before the leaf ends. Attachments remain embedded, fetched separately.
    pub fn read_history_page(&mut self, grant: crate::HistoryGrantId) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        for _ in 0..self.options.operations.min(72) {
            let Some(request) = self.client.history_page_request(grant)? else {
                return Ok(report);
            };
            let leaf = self.client.history_leaf_pending(grant)?;
            let records = self.transport.fetch(&request)?;
            Self::account(
                &mut report,
                request.to_bytes().len(),
                records.iter().map(Vec::len).sum(),
                self.options.download_bytes,
            )?;
            if records.is_empty() {
                report.unavailable.push(request);
                return Ok(report);
            }
            let mut accepted = None;
            for bytes in records {
                match self.client.receive_history_page_record(grant, &bytes) {
                    Ok(events) => {
                        accepted = Some(events);
                        break;
                    }
                    Err(Error::Crypto | Error::Malformed | Error::Unauthorized) => (),
                    Err(e) => return Err(e),
                }
            }
            report.events.extend(accepted.ok_or(Error::Crypto)?);
            if leaf && !self.client.history_leaf_pending(grant)? {
                return Ok(report);
            }
        }
        Ok(report)
    }
}

impl<S: Store, T: Transport, A: MembershipService> Driver<S, T, A> {
    /// Initialize a distinct attachment Store using this group's service bootstrap. The host
    /// supplies its own independent witness and namespace, as for the endpoint Store.
    pub fn create_content_jobs<J: Store>(&self, store: J) -> Result<crate::ContentJobs<J>> {
        crate::ContentJobs::create(store, self.client.delivery_config()?)
    }
    /// Reopen a job Store and verify that it belongs to this group before doing any I/O.
    pub fn open_content_jobs<J: Store>(&self, store: J) -> Result<crate::ContentJobs<J>> {
        let jobs = crate::ContentJobs::open(store)?;
        jobs.check_group(self.client.delivery_config()?.group)?;
        Ok(jobs)
    }
}

impl<S: Store, T: Transport, A: MembershipService> Driver<S, T, A> {
    /// Initialize a separately witnessed source archive and bind its stable ID to this device.
    /// Keep the root Store's namespace distinct from live state and attachment jobs.
    pub fn create_archive_vault<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        store: V,
        objects: O,
    ) -> Result<crate::ArchiveVault<V, O>> {
        if self.client.archive_vault_id()?.is_some() {
            return Err(Error::State);
        }
        let vault = crate::ArchiveVault::create(
            store,
            objects,
            self.client.delivery_config()?,
            self.client.device_id()?,
        )?;
        self.client.bind_archive(vault.id()?)?;
        Ok(vault)
    }
    /// Reopen the same witnessed source archive. An empty/replaced vault cannot silently
    /// replace a previously bound one, even if it belongs to the same group/device.
    pub fn open_archive_vault<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        store: V,
        objects: O,
    ) -> Result<crate::ArchiveVault<V, O>> {
        let vault = crate::ArchiveVault::open(store, objects)?;
        self.check_archive(&vault)?;
        self.client.bind_archive(vault.id()?)?;
        Ok(vault)
    }
    fn check_archive<V: Store, O: crate::ArchiveObjects>(
        &self,
        vault: &crate::ArchiveVault<V, O>,
    ) -> Result<()> {
        vault.check(
            self.client.delivery_config()?.group,
            self.client.device_id()?,
        )?;
        let actual = vault.id()?;
        if self
            .client
            .archive_vault_id()?
            .is_some_and(|id| actual != id)
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    fn merge_report(&self, report: &mut DriverReport, other: DriverReport) -> Result<()> {
        report.events.extend(other.events);
        report.unavailable.extend(other.unavailable);
        report.upload_error = report.upload_error.take().or(other.upload_error);
        report.io.uploaded = report
            .io
            .uploaded
            .checked_add(other.io.uploaded)
            .ok_or(Error::Limit)?;
        report.io.downloaded = report
            .io
            .downloaded
            .checked_add(other.io.downloaded)
            .ok_or(Error::Limit)?;
        report.io.requests = report
            .io
            .requests
            .checked_add(other.io.requests)
            .ok_or(Error::Limit)?;
        report.io.proof_requests = report
            .io
            .proof_requests
            .checked_add(other.io.proof_requests)
            .ok_or(Error::Limit)?;
        report.io.membership_reads = report
            .io
            .membership_reads
            .checked_add(other.io.membership_reads)
            .ok_or(Error::Limit)?;
        if report.io.downloaded > self.options.download_bytes as u64 {
            return Err(Error::Limit);
        }
        Ok(())
    }
    /// Hand off at most 64 retained capabilities. The archive root commits first; only then
    /// does the live Store retire exact matching copies. Interrupted handoffs are idempotent.
    pub fn archive_history<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        vault: &mut crate::ArchiveVault<V, O>,
        limit: usize,
    ) -> Result<(crate::ArchiveTransfer, DriverReport)> {
        if limit == 0 || limit > 64 {
            return Err(Error::Limit);
        }
        self.check_archive(vault)?;
        let id = vault.id()?;
        self.client.bind_archive(id)?;
        let mut report = DriverReport::default();
        for _ in 0..self.options.operations {
            match self.client.archive_batch(id, limit) {
                Ok(items) => {
                    let moved = items.len();
                    if moved == 0 {
                        return Ok((
                            crate::ArchiveTransfer {
                                moved: 0,
                                remaining: 0,
                            },
                            report,
                        ));
                    }
                    vault.ingest(&items)?;
                    let remaining = self.client.acknowledge_archives(id, &items)?;
                    return Ok((crate::ArchiveTransfer { moved, remaining }, report));
                }
                Err(Error::Missing(segment)) => {
                    let request = self.client.archive_order_request(segment)?;
                    let records = self.transport.fetch(&request)?;
                    Self::account(
                        &mut report,
                        request.to_bytes().len(),
                        records.iter().map(Vec::len).sum(),
                        self.options.download_bytes,
                    )?;
                    if records.is_empty() {
                        return Err(Error::Missing(segment));
                    }
                    let mut accepted = false;
                    for bytes in records {
                        match self.client.recover_archive_order(&bytes) {
                            Ok(()) => {
                                accepted = true;
                                break;
                            }
                            Err(Error::Crypto | Error::Unauthorized | Error::Malformed) => (),
                            Err(e) => return Err(e),
                        }
                    }
                    if !accepted {
                        return Err(Error::Crypto);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(Error::Limit)
    }
    /// Send while automatically draining staged source history before/after the message.
    /// Network and storage errors leave immutable retries and either complete handoff copy.
    pub fn send_archived<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        vault: &mut crate::ArchiveVault<V, O>,
        bytes: &[u8],
    ) -> Result<(Id, DriverReport)> {
        let (_, mut report) = self.archive_history(vault, 64)?;
        let (id, sent) = self.send(bytes)?;
        self.merge_report(&mut report, sent)?;
        let (_, after) = self.archive_history(vault, 64)?;
        self.merge_report(&mut report, after)?;
        Ok((id, report))
    }
    /// Poll with automatic bounded source-archive handoff. Verified plaintext still commits
    /// atomically with live ratchet consumption before any archive copy is retired.
    pub fn poll_archived<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        vault: &mut crate::ArchiveVault<V, O>,
    ) -> Result<DriverReport> {
        let (_, mut report) = self.archive_history(vault, 64)?;
        // One payload can add one archive capability. Adapt mailbox work to actual staging
        // headroom so small live staging limits do not require application protocol knowledge.
        let available = self.client.archive_headroom()?;
        if available == 0 {
            return Err(Error::Limit);
        }
        let original = self.options.mailbox_page;
        self.options.mailbox_page = original.min(available);
        let result = self.poll();
        self.options.mailbox_page = original;
        let polled = result?;
        self.merge_report(&mut report, polled)?;
        let (_, after) = self.archive_history(vault, 64)?;
        self.merge_report(&mut report, after)?;
        Ok(report)
    }
    /// Freeze the separately stored source index for an explicit recipient grant. This drains
    /// bounded live staging first; subsequent preparation is advanced one page per call.
    pub fn begin_history_export<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        vault: &mut crate::ArchiveVault<V, O>,
        recipient: &JoinRequest,
        range: HistoryRange,
    ) -> Result<(crate::HistoryGrantId, DriverReport)> {
        let mut report = DriverReport::default();
        let mut drained = false;
        for _ in 0..self.options.operations {
            let (transfer, r) = self.archive_history(vault, 64)?;
            self.merge_report(&mut report, r)?;
            if transfer.remaining == 0 {
                drained = true;
                break;
            }
        }
        if !drained {
            return Err(Error::Limit);
        }
        let material = match self.client.export_context(recipient, range) {
            Ok(m) => m,
            Err(Error::Missing(_) | Error::MembershipRequired(_)) => {
                self.obtain_view(&mut report, None)?;
                self.client.export_context(recipient, range)?
            }
            Err(e) => return Err(e),
        };
        let grant = vault.begin(material.0, material.1)?;
        Ok((grant, report))
    }
    /// Build at most one page, durably upload it and acknowledge exactly those bytes. Missing
    /// owner connectivity does not block preparation after an authorized admission was frozen.
    pub fn advance_history_export<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        vault: &mut crate::ArchiveVault<V, O>,
        grant: crate::HistoryGrantId,
    ) -> Result<(crate::HistoryExportProgress, DriverReport)> {
        self.check_archive(vault)?;
        vault.advance_export(grant)?;
        let mut report = DriverReport::default();
        if let Some(out) = vault.export_outbox(grant)? {
            self.transport.put(&out)?;
            Self::account(
                &mut report,
                out.to_bytes().len(),
                0,
                self.options.download_bytes,
            )?;
            vault.acknowledge_export(grant, out.id)?;
        }
        Ok((vault.export_progress(grant)?, report))
    }
    /// Sign/queue the completed root once, then retire the source job's frozen keys. If either
    /// Store reports an uncertain commit, retry returns the original root, never new ciphertext.
    pub fn finish_history_export<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        vault: &mut crate::ArchiveVault<V, O>,
        grant: crate::HistoryGrantId,
    ) -> Result<(Outbound, DriverReport)> {
        self.check_archive(vault)?;
        let out = match self.client.resume_history_grant(grant) {
            Ok(out) => out,
            Err(Error::State) => {
                let (root, key) = vault.material(grant)?;
                self.client.complete_archive_export(root, key, None)?
            }
            Err(e) => return Err(e),
        };
        vault.cancel_export(grant)?;
        let report = self.flush()?;
        Ok((out, report))
    }

    /// Build, publish or resume a checked export of an independently witnessed
    /// source vault. Every call reauthorizes the exact recipient before publishing
    /// a prepared page or root. One call hands off at most 64 source records and
    /// advances at most one frozen export page.
    pub fn checked_archive_export_step<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        vault: &mut crate::ArchiveVault<V, O>,
        sequence: u64,
        recipient: &JoinRequest,
        range: HistoryRange,
        authorize: impl FnOnce(Id, &[Id]) -> Result<()>,
    ) -> Result<CheckedHistoryExport> {
        self.check_archive(vault)?;
        let mut report = DriverReport::default();
        let era = self.authorize_history_export(authorize, &mut report)?;
        let (material, key, completed) = self
            .client
            .reserve_checked_archive_export(sequence, era, recipient, range)?;
        let grant = crate::HistoryGrantId::from_id(material.export);
        let existing = vault.exports()?.into_iter().find(|p| p.grant == grant);
        let root = if let Some(complete) = completed {
            if existing.is_some() {
                vault.cancel_export(grant)?;
            }
            complete
        } else {
            if existing.is_none() {
                let (transfer, handoff) = self.archive_history(vault, 64)?;
                self.merge_report(&mut report, handoff)?;
                if transfer.remaining > 0 {
                    return Ok(CheckedHistoryExport {
                        grant,
                        progress: None,
                        root: None,
                        report,
                    });
                }
                vault.begin(material, key)?;
            }
            let (progress, upload) = self.advance_history_export(vault, grant)?;
            self.merge_report(&mut report, upload)?;
            if !progress.root_ready {
                return Ok(CheckedHistoryExport {
                    grant,
                    progress: Some(progress),
                    root: None,
                    report,
                });
            }
            let (root, recipient_key) = vault.material(grant)?;
            let result =
                self.client
                    .complete_archive_export(root, recipient_key, Some(sequence))?;
            vault.cancel_export(grant)?;
            result
        };
        self.flush_outbox(
            &mut report,
            self.client.history_scoped_outbox(Some(sequence))?,
        )?;
        Ok(CheckedHistoryExport {
            grant,
            progress: None,
            root: Some(root),
            report,
        })
    }

    /// Settle checked export sequences. Explicit abandonment drops any
    /// unfinished frozen vault jobs before retiring the endpoint journal.
    pub fn retire_checked_archive_exports<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        vault: &mut crate::ArchiveVault<V, O>,
        through: u64,
        abandon: bool,
    ) -> Result<()> {
        self.check_archive(vault)?;
        if abandon {
            let ids = self.client.archive_exports_through(through)?;
            for operation in vault.exports()? {
                if ids.contains(&operation.grant) {
                    vault.cancel_export(operation.grant)?;
                }
            }
        }
        self.client.retire_history_exports(through, abandon)
    }
    /// Irreversibly forget both live staging/import cursors and external source keys. Cancels
    /// all source export jobs; continue_archive_forget completes bounded path deletion.
    pub fn forget_archived_history<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        vault: &mut crate::ArchiveVault<V, O>,
        range: HistoryRange,
    ) -> Result<bool> {
        self.check_archive(vault)?;
        vault.forget_history(range)?;
        self.client.forget_local_history(range)?;
        vault.continue_forgetting()
    }
    /// Resume a range deletion after interruption, including any live-key retirement that had
    /// not committed. New source writes/exports remain deferred while deletion is incomplete.
    pub fn continue_archive_forget<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        vault: &mut crate::ArchiveVault<V, O>,
    ) -> Result<bool> {
        self.check_archive(vault)?;
        if let Some(range) = vault.pending_forget()? {
            self.client.forget_local_history(range)?;
        }
        vault.continue_forgetting()
    }
}
impl<S: Store, T: Transport, A: MembershipService> Driver<S, T, A> {
    /// Send signed content with embedded attachments and automatic source-archive handoff.
    pub fn send_content_archived<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        vault: &mut crate::ArchiveVault<V, O>,
        content: &crate::MessageContent,
    ) -> Result<(Id, DriverReport)> {
        content.check_group(self.client.delivery_config()?.group)?;
        let (_, mut report) = self.archive_history(vault, 64)?;
        let (id, sent) = self.send_content(content)?;
        self.merge_report(&mut report, sent)?;
        let (_, after) = self.archive_history(vault, 64)?;
        self.merge_report(&mut report, after)?;
        Ok((id, report))
    }
    /// Process an explicitly delivered record with automatic source handoff before/after it.
    /// Legacy bulk grants still obey live staging limits; prefer paged grants for large imports.
    pub fn receive_archived<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        vault: &mut crate::ArchiveVault<V, O>,
        bytes: &[u8],
    ) -> Result<DriverReport> {
        let (_, mut report) = self.archive_history(vault, 64)?;
        let received = self.receive(bytes)?;
        self.merge_report(&mut report, received)?;
        let (_, after) = self.archive_history(vault, 64)?;
        self.merge_report(&mut report, after)?;
        Ok(report)
    }
}
impl<S: Store, T: Transport, A: MembershipService> Driver<S, T, A> {
    /// Open a frozen local history view without a recipient grant or online owner.
    pub fn begin_archive_read<V: Store, O: crate::ArchiveObjects>(
        &self,
        vault: &mut crate::ArchiveVault<V, O>,
        range: HistoryRange,
    ) -> Result<crate::ArchiveReadId> {
        self.check_archive(vault)?;
        vault.begin_read(range)
    }
    /// Authenticate at most 64 retained source segments and commit their plaintext. Application
    /// insertion precedes source cursor advancement; restart may repeat, never silently skip.
    pub fn read_archive_page<V: Store, O: crate::ArchiveObjects>(
        &mut self,
        vault: &mut crate::ArchiveVault<V, O>,
        reader: crate::ArchiveReadId,
    ) -> Result<DriverReport> {
        self.check_archive(vault)?;
        let items = vault.read_items(reader)?;
        let mut report = DriverReport::default();
        for item in items.into_iter().take(self.options.operations) {
            let request = self.client.archive_item_request(&item)?;
            let records = self.transport.fetch(&request)?;
            Self::account(
                &mut report,
                request.to_bytes().len(),
                records.iter().map(Vec::len).sum(),
                self.options.download_bytes,
            )?;
            if records.is_empty() {
                report.unavailable.push(request);
                return Ok(report);
            }
            let mut events = None;
            for bytes in records {
                match self.client.receive_archive_item(&item, &bytes) {
                    Ok(e) => {
                        events = Some(e);
                        break;
                    }
                    Err(Error::Crypto | Error::Malformed | Error::Unauthorized) => (),
                    Err(e) => return Err(e),
                }
            }
            report.events.extend(events.ok_or(Error::Crypto)?);
            vault.acknowledge_read(reader, &item)?;
        }
        Ok(report)
    }
}
impl<S: Store, T: Transport, A: MembershipService> Driver<S, T, A> {
    /// Start/resume source archive ciphertext collection using trusted local maintenance
    /// metadata. This sends no relay deletion protocol and does not alter membership.
    pub fn start_archive_collection<V: Store, O: crate::ArchiveObjectCollection>(
        &self,
        vault: &mut crate::ArchiveVault<V, O>,
    ) -> Result<crate::ArchiveCollectionProgress> {
        self.check_archive(vault)?;
        vault.start_collection()
    }
    /// Adopt only authenticated reachable legacy index nodes. Continue with
    /// collect_archive_step; unidentified legacy ciphertext is preserved.
    pub fn start_archive_legacy_migration<V: Store, O: crate::ArchiveObjectCollection>(
        &self,
        vault: &mut crate::ArchiveVault<V, O>,
    ) -> Result<crate::ArchiveCollectionProgress> {
        self.check_archive(vault)?;
        vault.start_legacy_migration()
    }
    /// Remove at most 1–64 already-free storage pages. WAL checkpointing is separate.
    pub fn compact_archive_step<V: Store, O: crate::ArchiveObjectCompaction>(
        &self,
        vault: &mut crate::ArchiveVault<V, O>,
        pages: usize,
    ) -> Result<crate::ArchiveCompactionProgress> {
        self.check_archive(vault)?;
        vault.compact_object_storage(pages)
    }
    /// Perform one bounded collection step. Ordinary archive writes can continue between steps;
    /// new ownership is beyond the cutoff. Forgetting a range cancels traversal first.
    pub fn collect_archive_step<V: Store, O: crate::ArchiveObjectCollection>(
        &self,
        vault: &mut crate::ArchiveVault<V, O>,
        limit: usize,
    ) -> Result<crate::ArchiveCollectionProgress> {
        self.check_archive(vault)?;
        vault.continue_collection(limit)
    }
}

impl<S: Store, T: Transport, A: MembershipService> Driver<S, T, A> {
    /// Begin a slot-compaction job. Privately forward its plan to other eligible producers
    /// if they should pre-provision their own replacement inventory before activation.
    pub fn begin_directory_compaction(
        &mut self,
        capacity: u64,
        tickets: u32,
    ) -> Result<(crate::DirectoryPlan, DriverReport)> {
        let mut report = DriverReport::default();
        self.obtain_view(&mut report, None)?;
        let plan = self.client.begin_directory_compaction(capacity, tickets)?;
        Ok((plan, report))
    }
    /// Verify a privately received directory plan and prepare this producer's role.
    pub fn accept_directory_plan(&mut self, plan: &crate::DirectoryPlan) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        self.obtain_view(&mut report, None)?;
        self.client.accept_directory_plan(plan)?;
        Ok(report)
    }
    /// Forward at most 64 durable signed instructions through the application's private
    /// enrollment exchange. Recipients process them with execute_inventory_work.
    pub fn dispatch_directory_compaction(
        &mut self,
        exchange: &mut impl crate::EnrollmentExchange,
        limit: usize,
    ) -> Result<crate::DirectoryProgress> {
        if limit == 0 || limit > 64 {
            return Err(Error::Limit);
        }
        for _ in 0..limit {
            let Some(work) = self.client.directory_work()? else {
                break;
            };
            exchange.deliver_work(&work)?;
            self.client.acknowledge_directory_work(work.id())?;
        }
        self.client.directory_compaction_progress()
    }
    /// Publish a prepared directory transition only after fresh receiving scopes are ready.
    /// Old unread sessions remain independent. Independent owner policy approves the reset.
    pub fn finish_directory_compaction(&mut self) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        if self.client.directory_compaction_progress()?.installed {
            return Ok(report);
        }
        if self.client.directory_transition_pending()? {
            self.flush_into(&mut report)?;
            let events = self.sync_into(&mut report)?;
            self.resolve(events, &mut report, true)?;
            if self.client.directory_compaction_progress()?.installed {
                return Ok(report);
            }
        }
        let request = self.client.prepare_directory_transition()?;
        let certificate = self.authority.finalize(&request)?;
        self.client.complete_era(certificate)?;
        self.flush_into(&mut report)?;
        let events = self.sync_into(&mut report)?;
        self.resolve(events, &mut report, true)?;
        self.flush_into(&mut report)?;
        self.register_current(&mut report, request.checkpoint())?;
        Ok(report)
    }
}

impl<S: Store, T: Transport, A: MembershipService> Driver<S, T, A> {
    /// Publish a current-owner-authorized handoff and switch sealed governance routing.
    /// The successor must already have activated the encrypted transfer.
    pub fn publish_owner_transition(
        &mut self,
        transition: &crate::OwnerTransition,
    ) -> Result<DriverReport> {
        let mut report = DriverReport::default();
        if let Some(out) = self.client.publish_owner_transition(transition)? {
            self.flush_into(&mut report)?;
            let events = self.client.receive(&out.bytes)?;
            self.resolve(events, &mut report, false)?;
        }
        Ok(report)
    }
}
