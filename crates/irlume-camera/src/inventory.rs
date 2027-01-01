// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Supervisor-owned normalized camera inventory.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "inventory, lifecycle, and supervisor tests consume fixture accessors and event helpers"
    )
)]

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use irlume_common::live_camera::{
    CameraCandidate, CameraInventoryReason, CameraInventorySnapshot, CameraInventoryState,
    MAX_CAMERA_CANDIDATES, MAX_CAMERA_ENDPOINTS, MAX_CAMERA_ENDPOINT_BYTES,
};

use crate::connected::{self, ConnectedPairs, Pairing, PairingInput, ResolvedConnectedPairs};
use crate::contracts::{
    BackendKind, CameraCapabilities, CameraDescriptor, CameraGeneration, CameraInstanceId,
    PhysicalCameraId,
};
use crate::Role;

const MAX_INSTANCE_ID_ATTEMPTS: usize = 64;
type InstanceIdSource = Box<dyn FnMut() -> CameraInstanceId + Send>;

/// Descriptor facts of the USB device behind one observation, read from
/// sysfs in the same census as its endpoints and serial, so the connection
/// generation vouches for them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UsbDeviceFacts {
    vid_pid: String,
    fixed: bool,
    location: Option<crate::UsbLocation>,
}

impl UsbDeviceFacts {
    pub(crate) fn new(vid_pid: String, fixed: bool) -> Self {
        Self {
            vid_pid,
            fixed,
            location: None,
        }
    }

    pub(crate) fn with_location(mut self, location: Option<crate::UsbLocation>) -> Self {
        self.location = location;
        self
    }

    pub(crate) fn vid_pid(&self) -> &str {
        &self.vid_pid
    }

    pub(crate) const fn fixed(&self) -> bool {
        self.fixed
    }
}

/// One backend observation before the supervisor assigns lifecycle identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CameraObservation {
    backend: BackendKind,
    physical_id: PhysicalCameraId,
    capabilities: CameraCapabilities,
    lifecycle_evidence: Vec<String>,
    endpoint_paths: Vec<String>,
    /// Endpoints the media graph placed as metadata nodes at census time:
    /// neither RGB nor IR, known without opening them (ADR-0029 §1). A
    /// sorted subset of `endpoint_paths`.
    metadata_endpoints: Vec<String>,
    /// `None` for a node without USB descriptors (a test loopback camera),
    /// which is never paired, exactly as the pair listing never pairs one.
    usb_device: Option<UsbDeviceFacts>,
}

impl CameraObservation {
    pub(crate) fn new(
        backend: BackendKind,
        physical_id: PhysicalCameraId,
        capabilities: CameraCapabilities,
    ) -> Self {
        Self {
            backend,
            physical_id,
            capabilities,
            lifecycle_evidence: Vec::new(),
            endpoint_paths: Vec::new(),
            metadata_endpoints: Vec::new(),
            usb_device: None,
        }
    }

    pub(crate) fn with_lifecycle_evidence(
        backend: BackendKind,
        physical_id: PhysicalCameraId,
        capabilities: CameraCapabilities,
        lifecycle_evidence: Vec<String>,
    ) -> Self {
        Self::with_lifecycle_evidence_and_endpoints(
            backend,
            physical_id,
            capabilities,
            lifecycle_evidence,
            Vec::new(),
        )
    }

    pub(crate) fn with_lifecycle_evidence_and_endpoints(
        backend: BackendKind,
        physical_id: PhysicalCameraId,
        capabilities: CameraCapabilities,
        mut lifecycle_evidence: Vec<String>,
        mut endpoint_paths: Vec<String>,
    ) -> Self {
        lifecycle_evidence.sort();
        lifecycle_evidence.dedup();
        endpoint_paths.sort();
        endpoint_paths.dedup();
        Self {
            backend,
            physical_id,
            capabilities,
            lifecycle_evidence,
            endpoint_paths,
            metadata_endpoints: Vec::new(),
            usb_device: None,
        }
    }

    /// Mark the endpoints the media graph placed as metadata nodes. A path
    /// that is not one of this observation's endpoints is ignored.
    pub(crate) fn with_metadata_endpoints(mut self, mut metadata: Vec<String>) -> Self {
        metadata.retain(|path| self.endpoint_paths.contains(path));
        metadata.sort();
        metadata.dedup();
        self.metadata_endpoints = metadata;
        self
    }

    pub(crate) fn with_usb_device(mut self, usb_device: Option<UsbDeviceFacts>) -> Self {
        self.usb_device = usb_device;
        self
    }

    pub(crate) fn physical_id(&self) -> &PhysicalCameraId {
        &self.physical_id
    }

    pub(crate) fn lifecycle_evidence(&self) -> &[String] {
        &self.lifecycle_evidence
    }

    pub(crate) fn metadata_endpoints(&self) -> &[String] {
        &self.metadata_endpoints
    }

    pub(crate) fn usb_device(&self) -> Option<&UsbDeviceFacts> {
        self.usb_device.as_ref()
    }

    fn descriptor(
        &self,
        instance_id: &CameraInstanceId,
        generation: CameraGeneration,
    ) -> CameraDescriptor {
        CameraDescriptor::new(
            self.backend,
            self.physical_id.clone(),
            instance_id.clone(),
            generation,
            self.capabilities.clone(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InventoryEntry {
    observation: CameraObservation,
    descriptor: CameraDescriptor,
}

/// One deterministic inventory transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CameraInventoryEvent {
    Added(CameraDescriptor),
    Changed {
        previous: CameraDescriptor,
        current: CameraDescriptor,
    },
    Removed(CameraDescriptor),
}

impl CameraInventoryEvent {
    pub(crate) fn descriptor(&self) -> &CameraDescriptor {
        match self {
            Self::Added(descriptor) | Self::Removed(descriptor) => descriptor,
            Self::Changed { current, .. } => current,
        }
    }

    pub(crate) fn topology_path(&self) -> &str {
        self.descriptor().physical_id().topology_path()
    }

    pub(crate) const fn is_added(&self) -> bool {
        matches!(self, Self::Added(_))
    }

    pub(crate) const fn is_changed(&self) -> bool {
        matches!(self, Self::Changed { .. })
    }

    pub(crate) const fn is_removed(&self) -> bool {
        matches!(self, Self::Removed(_))
    }

    const fn phase_rank(&self) -> u8 {
        match self {
            Self::Removed(_) => 0,
            Self::Changed { .. } => 1,
            Self::Added(_) => 2,
        }
    }
}

/// Fail-closed inventory reconciliation or descriptor validation error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CameraInventoryError {
    DuplicateObservation(String),
    ForeignInstance,
    UnknownCamera,
    /// No one camera holds every requested endpoint, but each endpoint
    /// belongs to one live camera and together they span `cameras` of them:
    /// the RGB and IR nodes are on different USB devices (#887). Kept apart
    /// from `UnknownCamera` so the refusal names that cause, with a count
    /// and no paths (ADR-0030 §4).
    SpansPhysicalCameras {
        cameras: usize,
    },
    Removed,
    StaleGeneration,
    ContinuityLost,
    DescriptorMismatch,
    InstanceIdExhausted,
    Poisoned,
}

/// Descriptor-bound handle for a currently observed backend object.
///
/// Endpoint evidence remains private: callers must validate the whole token
/// rather than treating a `/dev/videoN` path as proof of freshness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CameraInventoryRef {
    descriptor: CameraDescriptor,
    lifecycle_evidence: Vec<String>,
    endpoint_paths: Vec<String>,
}

impl CameraInventoryRef {
    pub(crate) fn descriptor(&self) -> &CameraDescriptor {
        &self.descriptor
    }

    pub(crate) fn endpoint_paths(&self) -> &[String] {
        &self.endpoint_paths
    }
}

/// Where one endpoint sits in the published inventory right now: the
/// connection generation a classification of it is bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EndpointGeneration {
    supervisor_id: CameraInstanceId,
    instance_id: CameraInstanceId,
    generation: CameraGeneration,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RoleKey {
    supervisor_id: CameraInstanceId,
    instance_id: CameraInstanceId,
    generation: CameraGeneration,
    endpoint: String,
}

/// One classified endpoint from the published inventory: the role discovery
/// answered, bound to the instance and generation it answered for
/// (ADR-0029 §1). The split mutation boundary validates its guard's sides
/// against these facts (ADR-0032 §4); no role is ever inferred at mutation
/// time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifiedEndpoint {
    /// The inventory instance id for the camera behind this endpoint.
    pub instance_id: String,
    /// The connection generation the role was answered under.
    pub generation: u64,
    /// The capture endpoint path.
    pub endpoint: String,
    /// The role discovery answered.
    pub role: crate::Role,
    /// The binding identity (`vid:pid[:serial]`), empty when the device
    /// carries no descriptors and can never be a pin side.
    pub identity: String,
    /// The controller identity (PCI address) of the publication-captured
    /// location; the endpoint is omitted from this view entirely when no
    /// location was captured (ADR-0032 §2: a missing component is never a
    /// wildcard).
    pub controller: String,
    /// The root-hub domain in the schema's canonical text (`usb2` or
    /// `superspeed`).
    pub domain: String,
    /// The relative port chain of the captured location.
    pub ports: Vec<u8>,
}

/// Process-scoped physical-camera lifecycle state.
///
/// Reconciliation is transactional: malformed snapshots and instance-ID
/// exhaustion leave active entries, tombstones, and retired IDs unchanged.
pub(crate) struct CameraInventory {
    active: BTreeMap<String, InventoryEntry>,
    tombstones: BTreeSet<String>,
    retired_instance_ids: BTreeSet<CameraInstanceId>,
    invalidated_instance_ids: BTreeSet<CameraInstanceId>,
    instance_id_source: InstanceIdSource,
    supervisor_id: CameraInstanceId,
    revision: u64,
    publication_state: CameraInventoryState,
    publication_reason: Option<CameraInventoryReason>,
    observed_at: Option<Instant>,
    /// Roles discovery answered, bound to the generation it ran under and
    /// pruned with every mutation (ADR-0029 §1).
    roles: BTreeMap<RoleKey, Role>,
}

impl CameraInventory {
    pub(crate) fn new() -> Self {
        Self::with_instance_id_source(Box::new(CameraInstanceId::generate))
    }

    fn with_instance_id_source(instance_id_source: InstanceIdSource) -> Self {
        Self {
            active: BTreeMap::new(),
            tombstones: BTreeSet::new(),
            retired_instance_ids: BTreeSet::new(),
            invalidated_instance_ids: BTreeSet::new(),
            instance_id_source,
            supervisor_id: CameraInstanceId::generate(),
            revision: 0,
            publication_state: CameraInventoryState::Uninitialized,
            publication_reason: None,
            observed_at: None,
            roles: BTreeMap::new(),
        }
    }

    fn advance_revision(&mut self) {
        if let Some(next) = self.revision.checked_add(1) {
            self.revision = next;
        } else {
            // A revision must never alias one published earlier by this producer.
            self.supervisor_id = CameraInstanceId::generate();
            self.revision = 1;
        }
    }

    fn mark_refreshing(&mut self) {
        if self.publication_state != CameraInventoryState::Refreshing {
            self.advance_revision();
        }
        self.publication_state = CameraInventoryState::Refreshing;
        self.publication_reason = None;
    }

    pub(crate) fn mark_unavailable(&mut self, reason: CameraInventoryReason) {
        let affected_endpoints: Vec<String> = self
            .active
            .values()
            .flat_map(|entry| entry.observation.endpoint_paths.iter().cloned())
            .collect();
        self.invalidated_instance_ids.extend(
            self.active
                .values()
                .map(|entry| entry.descriptor.camera_instance_id().clone()),
        );
        if self.publication_state != CameraInventoryState::Unavailable
            || self.publication_reason != Some(reason)
        {
            self.advance_revision();
        }
        self.publication_state = CameraInventoryState::Unavailable;
        self.publication_reason = Some(reason);
        self.prune_roles();
        crate::rate_amortization::invalidate_endpoints(&affected_endpoints);
    }

    pub(crate) fn retire_unavailable(&mut self, reason: CameraInventoryReason) {
        // A failed census is not a new successful empty observation. Retire
        // identities without resetting the age of the last complete census.
        let topologies = self.active.keys().cloned().collect();
        self.retire_topologies(&topologies);
        self.mark_unavailable(reason);
    }

    /// Copy a bounded view while holding the inventory lock. No lease, backend,
    /// filesystem or monitor operation is reachable from this projection.
    pub(crate) fn snapshot(&self) -> CameraInventorySnapshot {
        if self.publication_state == CameraInventoryState::Uninitialized {
            return CameraInventorySnapshot::default();
        }
        let mut result = CameraInventorySnapshot {
            state: self.publication_state,
            supervisor_id: Some(self.supervisor_id.as_str().to_owned()),
            revision: self.revision,
            observed_ago_ms: self
                .observed_at
                .map(|at| at.elapsed().as_millis().min(u128::from(u64::MAX)) as u64),
            reason: self.publication_reason,
            candidates: Vec::new(),
        };
        if result.state != CameraInventoryState::Unavailable {
            for entry in self.active.values().filter(|entry| {
                !self
                    .invalidated_instance_ids
                    .contains(entry.descriptor.camera_instance_id())
            }) {
                if result.candidates.len() == MAX_CAMERA_CANDIDATES
                    || entry.observation.endpoint_paths.len() > MAX_CAMERA_ENDPOINTS
                    || entry
                        .observation
                        .endpoint_paths
                        .iter()
                        .any(|path| path.len() > MAX_CAMERA_ENDPOINT_BYTES)
                {
                    result.state = CameraInventoryState::Unavailable;
                    result.reason = Some(CameraInventoryReason::Bounds);
                    result.candidates.clear();
                    break;
                }
                let candidate = CameraCandidate {
                    instance_id: entry.descriptor.camera_instance_id().as_str().to_owned(),
                    generation: entry.descriptor.generation().get(),
                    endpoint_paths: entry.observation.endpoint_paths.clone(),
                };
                if candidate.validate().is_err() {
                    result.state = CameraInventoryState::Unavailable;
                    result.reason = Some(CameraInventoryReason::Bounds);
                    result.candidates.clear();
                    break;
                }
                result.candidates.push(candidate);
            }
        }
        if result.validate().is_err() {
            result.state = CameraInventoryState::Unavailable;
            result.reason = Some(CameraInventoryReason::Bounds);
            result.candidates.clear();
        }
        result
    }

    /// Entries a snapshot would publish: the non-invalidated cameras while
    /// the state is current or refreshing.
    fn published_entries(&self) -> impl Iterator<Item = &InventoryEntry> + '_ {
        let visible = matches!(
            self.publication_state,
            CameraInventoryState::Current | CameraInventoryState::Refreshing
        );
        self.active.values().filter(move |entry| {
            visible
                && !self
                    .invalidated_instance_ids
                    .contains(entry.descriptor.camera_instance_id())
        })
    }

    /// Every endpoint of a published camera with the connection generation
    /// it belongs to. An endpoint two observations both claim belongs to
    /// neither, so nothing is ever recorded for it.
    /// Every role discovery answered under the current publication's
    /// supervisor, bound to its instance, generation and endpoint. The
    /// closed `CameraInventorySnapshot` stays role-free (ADR-0032 §6):
    /// this is the only role-bearing view, and it never opens a node.
    pub(crate) fn classified_endpoints(&self) -> Vec<ClassifiedEndpoint> {
        if self.publication_state == CameraInventoryState::Uninitialized {
            return Vec::new();
        }
        let domain_text = |domain: crate::RootHubDomain| match domain {
            crate::RootHubDomain::Usb2 => "usb2",
            crate::RootHubDomain::SuperSpeed => "superspeed",
        };
        let mut out = Vec::new();
        for entry in self.published_entries() {
            let instance_id = entry.descriptor.camera_instance_id();
            let generation = entry.descriptor.generation();
            let identity = entry
                .observation
                .usb_device
                .as_ref()
                .map(|usb| {
                    crate::binding_identity(usb.vid_pid(), entry.observation.physical_id.serial())
                })
                .unwrap_or_default();
            // A publication-captured location only; a missing one is never
            // refreshed here and never a wildcard (ADR-0032 §2).
            let Some(location) = entry
                .observation
                .usb_device
                .as_ref()
                .and_then(|usb| usb.location.as_ref())
            else {
                continue;
            };
            let captures: Vec<_> = entry
                .observation
                .endpoint_paths
                .iter()
                .filter(|path| !entry.observation.metadata_endpoints.contains(path))
                .collect();
            // An unclassified capture endpoint could be another endpoint of
            // the requested role. Do not expose a partially classified unit.
            let role_of = |endpoint: &String| {
                self.roles
                    .get(&RoleKey {
                        supervisor_id: self.supervisor_id.clone(),
                        instance_id: instance_id.clone(),
                        generation,
                        endpoint: endpoint.clone(),
                    })
                    .copied()
            };
            if captures.iter().any(|endpoint| role_of(endpoint).is_none()) {
                continue;
            }
            for endpoint in captures {
                let Some(role) = self
                    .roles
                    .get(&RoleKey {
                        supervisor_id: self.supervisor_id.clone(),
                        instance_id: instance_id.clone(),
                        generation,
                        endpoint: endpoint.clone(),
                    })
                    .copied()
                else {
                    continue;
                };
                out.push(ClassifiedEndpoint {
                    instance_id: instance_id.as_str().to_owned(),
                    generation: generation.get(),
                    endpoint: endpoint.clone(),
                    role,
                    identity: identity.clone(),
                    controller: location.controller.clone(),
                    domain: domain_text(location.domain).to_owned(),
                    ports: location.ports.clone(),
                });
            }
        }
        out
    }

    pub(crate) fn endpoint_generations(&self) -> BTreeMap<String, EndpointGeneration> {
        let mut generations = BTreeMap::new();
        let mut contested = BTreeSet::new();
        for entry in self.published_entries() {
            let generation = EndpointGeneration {
                supervisor_id: self.supervisor_id.clone(),
                instance_id: entry.descriptor.camera_instance_id().clone(),
                generation: entry.descriptor.generation(),
            };
            for endpoint in &entry.observation.endpoint_paths {
                if generations
                    .insert(endpoint.clone(), generation.clone())
                    .is_some()
                {
                    contested.insert(endpoint.clone());
                }
            }
        }
        for endpoint in &contested {
            generations.remove(endpoint);
        }
        generations
    }

    /// Record what a classification that already ran answered (ADR-0029
    /// §1). `before` is `endpoint_generations()` read before the
    /// classification started; a role is kept only for an endpoint whose
    /// generation is the same now, so a node renumbered, replaced or
    /// invalidated meanwhile is never given the answer. A second, different
    /// answer in the same generation clears the endpoint instead of choosing;
    /// the answer after that is recorded afresh.
    pub(crate) fn record_roles<'a>(
        &mut self,
        before: &BTreeMap<String, EndpointGeneration>,
        classified: impl IntoIterator<Item = (&'a str, Role)>,
    ) {
        let after = self.endpoint_generations();
        for (endpoint, role) in classified {
            let (Some(was), Some(now)) = (before.get(endpoint), after.get(endpoint)) else {
                continue;
            };
            if was != now {
                continue;
            }
            let key = RoleKey {
                supervisor_id: now.supervisor_id.clone(),
                instance_id: now.instance_id.clone(),
                generation: now.generation,
                endpoint: endpoint.to_owned(),
            };
            match self.roles.entry(key) {
                Entry::Vacant(vacant) => {
                    vacant.insert(role);
                }
                Entry::Occupied(recorded) => {
                    if *recorded.get() != role {
                        recorded.remove();
                    }
                }
            }
        }
    }

    /// Drop every role whose connection generation is no longer published:
    /// a changed, invalidated or removed camera, or an earlier supervisor
    /// incarnation. Runs inside every mutation, under the same lock.
    fn prune_roles(&mut self) {
        let live = self.endpoint_generations();
        self.roles.retain(|key, _| {
            live.get(&key.endpoint).is_some_and(|current| {
                current.supervisor_id == key.supervisor_id
                    && current.instance_id == key.instance_id
                    && current.generation == key.generation
            })
        });
    }

    /// The camera-free pairing view of ADR-0029 §1 over the published
    /// inventory and the roles recorded for each camera's current
    /// generation. No lease, backend, filesystem or monitor operation is
    /// reachable from it. The live snapshot's wire bounds do not apply here.
    pub(crate) fn connected_pairs(&self) -> ConnectedPairs {
        if self.publication_state == CameraInventoryState::Uninitialized {
            return ConnectedPairs::default();
        }
        let mut view = ConnectedPairs {
            state: self.publication_state,
            reason: self.publication_reason,
            supervisor_id: Some(self.supervisor_id.as_str().to_owned()),
            revision: self.revision,
            pairs: Vec::new(),
            unclassified: Vec::new(),
        };
        for entry in self.published_entries() {
            let instance_id = entry.descriptor.camera_instance_id();
            let generation = entry.descriptor.generation();
            let input = PairingInput {
                topology_path: entry.observation.physical_id.topology_path(),
                serial: entry.observation.physical_id.serial(),
                usb_device: entry.observation.usb_device.as_ref(),
                endpoints: &entry.observation.endpoint_paths,
                metadata_endpoints: &entry.observation.metadata_endpoints,
                instance_id: instance_id.as_str(),
                generation: generation.get(),
            };
            // Only the current generation's roles are ever looked up.
            let role_of = |endpoint: &str| {
                self.roles
                    .get(&RoleKey {
                        supervisor_id: self.supervisor_id.clone(),
                        instance_id: instance_id.clone(),
                        generation,
                        endpoint: endpoint.to_owned(),
                    })
                    .copied()
            };
            match connected::pair_camera(&input, role_of) {
                Pairing::Pair(pair) => view.pairs.push(pair),
                Pairing::Unclassified(camera) => view.unclassified.push(camera),
                Pairing::NotAPair => {}
            }
        }
        view
    }

    /// Resolve daemon-supplied coherent records from this frozen inventory.
    /// The supervisor holds one lock for this complete operation. A nonCurrent
    /// or unhealthy bounded publication supplies no usable pairs.
    pub(crate) fn connected_pairs_with_split(
        &self,
        records: &[irlume_common::split_schema::AuthorizationRecord],
    ) -> ResolvedConnectedPairs {
        let mut view = ResolvedConnectedPairs {
            ordinary: self.connected_pairs(),
            ..Default::default()
        };
        let snapshot = self.snapshot();
        if snapshot.state != CameraInventoryState::Current {
            view.ordinary = ConnectedPairs {
                state: snapshot.state,
                reason: snapshot.reason,
                supervisor_id: snapshot.supervisor_id,
                revision: snapshot.revision,
                ..Default::default()
            };
            return view.refuse_split_records(records.len());
        }
        let entries: Vec<_> = self.published_entries().collect();
        let inputs: Vec<_> = entries
            .iter()
            .map(|entry| PairingInput {
                topology_path: entry.observation.physical_id.topology_path(),
                serial: entry.observation.physical_id.serial(),
                usb_device: entry.observation.usb_device.as_ref(),
                endpoints: &entry.observation.endpoint_paths,
                metadata_endpoints: &entry.observation.metadata_endpoints,
                instance_id: entry.descriptor.camera_instance_id().as_str(),
                generation: entry.descriptor.generation().get(),
            })
            .collect();
        let candidates: Vec<_> = entries
            .iter()
            .zip(&inputs)
            .filter_map(|(entry, input)| {
                connected::SplitCandidate::classified(
                    input,
                    self.supervisor_id.as_str(),
                    self.revision,
                    entry
                        .observation
                        .usb_device
                        .as_ref()
                        .and_then(|usb| usb.location.clone()),
                    |endpoint| {
                        self.roles
                            .get(&RoleKey {
                                supervisor_id: self.supervisor_id.clone(),
                                instance_id: entry.descriptor.camera_instance_id().clone(),
                                generation: entry.descriptor.generation(),
                                endpoint: endpoint.to_owned(),
                            })
                            .copied()
                    },
                )
            })
            .collect();
        let pins: Vec<_> = records.iter().map(connected::SplitPin::from).collect();
        for (record_index, outcome) in connected::pinned_split_pairs(&candidates, &pins)
            .into_iter()
            .enumerate()
        {
            if let Some(pair) = outcome.paired() {
                view.split_pairs.push(pair.clone());
            } else if let connected::PinOutcome::Refused(reason) = outcome {
                view.split_refusals.push(connected::SplitRefusal {
                    record_index,
                    reason,
                });
            }
        }
        view
    }

    fn mint_unique_instance_id(
        &mut self,
        active: &BTreeMap<String, InventoryEntry>,
        retired_instance_ids: &BTreeSet<CameraInstanceId>,
    ) -> Result<CameraInstanceId, CameraInventoryError> {
        for _ in 0..MAX_INSTANCE_ID_ATTEMPTS {
            let candidate = (self.instance_id_source)();
            let active_collision = active
                .values()
                .any(|entry| entry.descriptor.camera_instance_id() == &candidate);
            if !active_collision && !retired_instance_ids.contains(&candidate) {
                return Ok(candidate);
            }
        }
        Err(CameraInventoryError::InstanceIdExhausted)
    }

    pub(crate) fn reconcile(
        &mut self,
        observations: Vec<CameraObservation>,
    ) -> Result<Vec<CameraInventoryEvent>, CameraInventoryError> {
        let (events, committed) = self.reconcile_guarded(observations, || true)?;
        debug_assert!(committed);
        Ok(events)
    }

    pub(crate) fn reconcile_guarded<F>(
        &mut self,
        observations: Vec<CameraObservation>,
        quiet: F,
    ) -> Result<(Vec<CameraInventoryEvent>, bool), CameraInventoryError>
    where
        F: FnOnce() -> bool,
    {
        let mut incoming = BTreeMap::new();
        for observation in observations {
            let key = observation.physical_id().topology_path().to_owned();
            if incoming.insert(key.clone(), observation).is_some() {
                return Err(CameraInventoryError::DuplicateObservation(key));
            }
        }

        let mut next_active = self.active.clone();
        let mut next_tombstones = self.tombstones.clone();
        let mut next_retired_instance_ids = self.retired_instance_ids.clone();
        let keys: BTreeSet<_> = next_active.keys().chain(incoming.keys()).cloned().collect();
        let mut events = Vec::new();
        let mut invalidated_endpoints = Vec::new();

        for key in keys {
            match (next_active.get(&key).cloned(), incoming.remove(&key)) {
                (Some(previous), None) => {
                    invalidated_endpoints
                        .extend(previous.observation.endpoint_paths.iter().cloned());
                    next_active.remove(&key);
                    next_tombstones.insert(key);
                    next_retired_instance_ids
                        .insert(previous.descriptor.camera_instance_id().clone());
                    events.push(CameraInventoryEvent::Removed(previous.descriptor));
                }
                (None, Some(observation)) => {
                    invalidated_endpoints.extend(observation.endpoint_paths.iter().cloned());
                    next_tombstones.remove(&key);
                    let instance_id =
                        self.mint_unique_instance_id(&next_active, &next_retired_instance_ids)?;
                    let generation = CameraGeneration::INITIAL;
                    let descriptor = observation.descriptor(&instance_id, generation);
                    next_active.insert(
                        key,
                        InventoryEntry {
                            observation,
                            descriptor: descriptor.clone(),
                        },
                    );
                    events.push(CameraInventoryEvent::Added(descriptor));
                }
                (Some(previous), Some(observation))
                    if previous.observation == observation
                        && !self
                            .invalidated_instance_ids
                            .contains(previous.descriptor.camera_instance_id()) => {}
                (Some(previous), Some(observation)) => {
                    invalidated_endpoints
                        .extend(previous.observation.endpoint_paths.iter().cloned());
                    invalidated_endpoints.extend(observation.endpoint_paths.iter().cloned());
                    let (instance_id, generation) = match previous.descriptor.generation().next() {
                        Ok(generation) => {
                            (previous.descriptor.camera_instance_id().clone(), generation)
                        }
                        Err(_) => {
                            next_retired_instance_ids
                                .insert(previous.descriptor.camera_instance_id().clone());
                            (
                                self.mint_unique_instance_id(
                                    &next_active,
                                    &next_retired_instance_ids,
                                )?,
                                CameraGeneration::INITIAL,
                            )
                        }
                    };
                    let descriptor = observation.descriptor(&instance_id, generation);
                    next_active.insert(
                        key,
                        InventoryEntry {
                            observation,
                            descriptor: descriptor.clone(),
                        },
                    );
                    events.push(CameraInventoryEvent::Changed {
                        previous: previous.descriptor,
                        current: descriptor,
                    });
                }
                (None, None) => unreachable!("key came from the active or incoming inventory"),
            }
        }

        events.sort_by(|left, right| {
            left.phase_rank()
                .cmp(&right.phase_rank())
                .then_with(|| left.topology_path().cmp(right.topology_path()))
        });

        if !quiet() {
            return Ok((Vec::new(), false));
        }

        self.active = next_active;
        self.tombstones = next_tombstones;
        self.retired_instance_ids = next_retired_instance_ids;
        self.invalidated_instance_ids.clear();
        if self.publication_state != CameraInventoryState::Current || !events.is_empty() {
            self.advance_revision();
        }
        self.publication_state = CameraInventoryState::Current;
        self.publication_reason = None;
        self.observed_at = Some(Instant::now());
        self.prune_roles();
        crate::rate_amortization::invalidate_endpoints(&invalidated_endpoints);
        Ok((events, true))
    }

    pub(crate) fn invalidate_all(&mut self) {
        let affected_endpoints: Vec<String> = self
            .active
            .values()
            .flat_map(|entry| entry.observation.endpoint_paths.iter().cloned())
            .collect();
        self.mark_refreshing();
        self.invalidated_instance_ids = self
            .active
            .values()
            .map(|entry| entry.descriptor.camera_instance_id().clone())
            .collect();
        self.prune_roles();
        crate::rate_amortization::invalidate_endpoints(&affected_endpoints);
    }

    pub(crate) fn invalidate_topologies(&mut self, topologies: &BTreeSet<String>) {
        let affected_endpoints: Vec<String> = topologies
            .iter()
            .filter_map(|topology| self.active.get(topology))
            .flat_map(|entry| entry.observation.endpoint_paths.iter().cloned())
            .collect();
        // Even an empty affected set may describe a newly added camera.
        self.mark_refreshing();
        self.invalidated_instance_ids.extend(
            topologies
                .iter()
                .filter_map(|topology| self.active.get(topology))
                .map(|entry| entry.descriptor.camera_instance_id().clone()),
        );
        self.prune_roles();
        crate::rate_amortization::invalidate_endpoints(&affected_endpoints);
    }

    pub(crate) fn retire_topologies(
        &mut self,
        topologies: &BTreeSet<String>,
    ) -> Vec<CameraInventoryEvent> {
        if topologies
            .iter()
            .any(|topology| self.active.contains_key(topology))
        {
            self.mark_refreshing();
        }
        let mut events = Vec::new();
        let mut retired_endpoints = Vec::new();
        for topology in topologies {
            let Some(entry) = self.active.remove(topology) else {
                continue;
            };
            retired_endpoints.extend(entry.observation.endpoint_paths.iter().cloned());
            self.invalidated_instance_ids
                .remove(entry.descriptor.camera_instance_id());
            self.retired_instance_ids
                .insert(entry.descriptor.camera_instance_id().clone());
            self.tombstones.insert(topology.clone());
            events.push(CameraInventoryEvent::Removed(entry.descriptor));
        }
        self.prune_roles();
        crate::rate_amortization::invalidate_endpoints(&retired_endpoints);
        events
    }

    pub(crate) fn active_descriptors(&self) -> Vec<CameraDescriptor> {
        self.active
            .values()
            .map(|entry| entry.descriptor.clone())
            .collect()
    }

    pub(crate) fn active_references(&self) -> Vec<CameraInventoryRef> {
        self.active
            .values()
            .filter(|entry| {
                !self
                    .invalidated_instance_ids
                    .contains(entry.descriptor.camera_instance_id())
            })
            .map(|entry| CameraInventoryRef {
                descriptor: entry.descriptor.clone(),
                lifecycle_evidence: entry.observation.lifecycle_evidence.clone(),
                endpoint_paths: entry.observation.endpoint_paths.clone(),
            })
            .collect()
    }

    pub(crate) fn reference_for_endpoints(
        &self,
        endpoint_paths: &[&str],
    ) -> Result<CameraInventoryRef, CameraInventoryError> {
        if endpoint_paths.is_empty() {
            return Err(CameraInventoryError::UnknownCamera);
        }
        let requested: BTreeSet<_> = endpoint_paths.iter().copied().collect();
        let mut matches = self.active.values().filter(|entry| {
            requested.iter().all(|path| {
                entry
                    .observation
                    .endpoint_paths
                    .iter()
                    .any(|known| known == path)
            })
        });
        let Some(entry) = matches.next() else {
            return Err(self.uncovered_endpoints_error(&requested));
        };
        if matches.next().is_some() {
            return Err(CameraInventoryError::DescriptorMismatch);
        }
        if self
            .invalidated_instance_ids
            .contains(entry.descriptor.camera_instance_id())
        {
            return Err(CameraInventoryError::ContinuityLost);
        }
        Ok(CameraInventoryRef {
            descriptor: entry.descriptor.clone(),
            lifecycle_evidence: entry.observation.lifecycle_evidence.clone(),
            endpoint_paths: entry.observation.endpoint_paths.clone(),
        })
    }

    /// Why no single live camera holds every requested endpoint.
    ///
    /// Pairing, the lease and capture qualification all treat one USB device
    /// as one camera (ADR-0029 §1, ADR-0031 §3). When every endpoint belongs
    /// to exactly one live camera and they span several, the request names
    /// nodes that exist but cannot be leased together, which is a different
    /// answer from an endpoint nobody knows: the ThinkPad T480's RGB and IR
    /// cameras are two USB devices, and "not in the supervisor inventory"
    /// sent its reporter looking for a missing camera. Anything else stays
    /// `UnknownCamera`.
    fn uncovered_endpoints_error(&self, requested: &BTreeSet<&str>) -> CameraInventoryError {
        let mut cameras = BTreeSet::new();
        for path in requested {
            let mut holders = self.active.values().filter(|entry| {
                entry
                    .observation
                    .endpoint_paths
                    .iter()
                    .any(|known| known == path)
            });
            match (holders.next(), holders.next()) {
                (Some(entry), None) => {
                    if self
                        .invalidated_instance_ids
                        .contains(entry.descriptor.camera_instance_id())
                    {
                        return CameraInventoryError::ContinuityLost;
                    }
                    cameras.insert(entry.descriptor.camera_instance_id().clone());
                }
                _ => return CameraInventoryError::UnknownCamera,
            }
        }
        if cameras.len() > 1 {
            CameraInventoryError::SpansPhysicalCameras {
                cameras: cameras.len(),
            }
        } else {
            CameraInventoryError::UnknownCamera
        }
    }

    pub(crate) fn validate_reference(
        &self,
        reference: &CameraInventoryRef,
    ) -> Result<(), CameraInventoryError> {
        self.validate(reference.descriptor())?;
        let active = self
            .active
            .get(reference.descriptor().physical_id().topology_path())
            .ok_or(CameraInventoryError::UnknownCamera)?;
        if active.observation.lifecycle_evidence != reference.lifecycle_evidence {
            return Err(CameraInventoryError::DescriptorMismatch);
        }
        if active.observation.endpoint_paths != reference.endpoint_paths {
            return Err(CameraInventoryError::DescriptorMismatch);
        }
        Ok(())
    }

    pub(crate) fn validate(
        &self,
        descriptor: &CameraDescriptor,
    ) -> Result<(), CameraInventoryError> {
        let key = descriptor.physical_id().topology_path();
        let Some(active) = self.active.get(key) else {
            return if self.tombstones.contains(key) {
                Err(CameraInventoryError::Removed)
            } else {
                Err(CameraInventoryError::UnknownCamera)
            };
        };
        if descriptor.camera_instance_id() != active.descriptor.camera_instance_id() {
            return Err(CameraInventoryError::ForeignInstance);
        }
        if self
            .invalidated_instance_ids
            .contains(descriptor.camera_instance_id())
        {
            return Err(CameraInventoryError::ContinuityLost);
        }
        if descriptor.generation() != active.descriptor.generation() {
            return Err(CameraInventoryError::StaleGeneration);
        }
        if descriptor != &active.descriptor {
            return Err(CameraInventoryError::DescriptorMismatch);
        }
        Ok(())
    }

    #[cfg(test)]
    fn with_active_for_test(
        observation: CameraObservation,
        instance_id: CameraInstanceId,
        generation: CameraGeneration,
        replacement_id: CameraInstanceId,
    ) -> Self {
        let key = observation.physical_id().topology_path().to_owned();
        let descriptor = observation.descriptor(&instance_id, generation);
        Self {
            active: BTreeMap::from([(
                key,
                InventoryEntry {
                    observation,
                    descriptor,
                },
            )]),
            ..Self::with_instance_id_source(Box::new(move || replacement_id.clone()))
        }
    }

    #[cfg(test)]
    pub(crate) fn recorded_role_count(&self) -> usize {
        self.roles.len()
    }

    #[cfg(test)]
    pub(crate) fn with_instance_ids_for_test(ids: Vec<CameraInstanceId>) -> Self {
        let fallback = ids.last().cloned().expect("at least one fixture ID");
        let mut ids = ids.into_iter();
        Self::with_instance_id_source(Box::new(move || {
            ids.next().unwrap_or_else(|| fallback.clone())
        }))
    }
}

/// Census-shaped observations for tests across the crate.
#[cfg(test)]
pub(crate) mod fixtures {
    use super::{CameraObservation, UsbDeviceFacts};
    use crate::contracts::{BackendKind, CameraCapabilities, PhysicalCameraId};

    pub(crate) struct ObservationFixture {
        topology: String,
        serial: Option<String>,
        usb_device: Option<UsbDeviceFacts>,
        capture: Vec<String>,
        metadata: Vec<String>,
        evidence_tag: String,
    }

    impl ObservationFixture {
        /// An external USB camera at `topology` (a canonical `/devices/...`
        /// path), no serial, no nodes.
        pub(crate) fn usb(topology: &str, vid_pid: &str) -> Self {
            Self {
                topology: topology.to_owned(),
                serial: None,
                usb_device: Some(UsbDeviceFacts::new(vid_pid.to_owned(), false)),
                capture: Vec::new(),
                metadata: Vec::new(),
                evidence_tag: String::new(),
            }
        }

        pub(crate) fn serial(mut self, serial: &str) -> Self {
            self.serial = Some(serial.to_owned());
            self
        }

        pub(crate) fn fixed(mut self) -> Self {
            if let Some(usb_device) = &mut self.usb_device {
                usb_device.fixed = true;
            }
            self
        }

        pub(crate) fn capture(mut self, endpoint: &str) -> Self {
            self.capture.push(endpoint.to_owned());
            self
        }

        pub(crate) fn metadata(mut self, endpoint: &str) -> Self {
            self.metadata.push(endpoint.to_owned());
            self
        }

        /// The layout the BRIO, the NexiGo N930W and the ASUS/Shinetech
        /// module share: capture, metadata, capture, metadata at
        /// `/dev/video{first}` to `/dev/video{first + 3}`.
        pub(crate) fn four_node(self, first: u32) -> Self {
            self.capture(&format!("/dev/video{first}"))
                .metadata(&format!("/dev/video{}", first + 1))
                .capture(&format!("/dev/video{}", first + 2))
                .metadata(&format!("/dev/video{}", first + 3))
        }

        pub(crate) fn without_usb_descriptor(mut self) -> Self {
            self.usb_device = None;
            self
        }

        /// Different lifecycle evidence and nothing else, so a reconcile
        /// reads a changed observation.
        pub(crate) fn evidence(mut self, tag: &str) -> Self {
            self.evidence_tag = tag.to_owned();
            self
        }

        pub(crate) fn build(self) -> CameraObservation {
            let topology = &self.topology;
            let tag = &self.evidence_tag;
            let evidence = self
                .capture
                .iter()
                .map(|endpoint| (endpoint, "capture"))
                .chain(self.metadata.iter().map(|endpoint| (endpoint, "metadata")))
                .map(|(endpoint, kind)| {
                    let node = endpoint.rsplit('/').next().unwrap_or(endpoint);
                    format!("{topology}/{node}|{endpoint}||{kind}{tag}")
                })
                .collect();
            let endpoints = self.capture.iter().chain(&self.metadata).cloned().collect();
            CameraObservation::with_lifecycle_evidence_and_endpoints(
                BackendKind::UvcV4l2,
                PhysicalCameraId::new(self.topology, self.serial)
                    .expect("fixture topology and serial are valid"),
                CameraCapabilities::default(),
                evidence,
                endpoints,
            )
            .with_metadata_endpoints(self.metadata)
            .with_usb_device(self.usb_device)
        }
    }
}

#[cfg(test)]
mod split_publication_tests {
    use irlume_common::split_key::{KeyError, SplitDomain, SplitPairKey};
    use irlume_common::split_schema::{AuthorizationRecord, SideFields};

    use super::fixtures::ObservationFixture;
    use super::*;
    use crate::connected::{PinRefusal, SideRefusal, SplitRefusal};

    const KEY: &str = "split1;5986:2113|0000:00:14.0|usb2|8;5986:1141|0000:00:14.0|usb2|5";
    const OTHER_KEY: &str = "split1;1234:0001|0000:00:14.0|usb2|10;1234:0002|0000:00:14.0|usb2|6";
    const ROLES: [(&str, Role); 4] = [
        ("/dev/video0", Role::Rgb),
        ("/dev/video2", Role::Ir),
        ("/dev/video4", Role::Rgb),
        ("/dev/video6", Role::Ir),
    ];

    fn record(identity: &str, path: &str, port: u8) -> SideFields {
        SideFields {
            identity: identity.into(),
            path: path.into(),
            controller: "0000:00:14.0".into(),
            domain: SplitDomain::Usb2,
            ports: vec![port],
        }
    }

    fn records() -> Vec<AuthorizationRecord> {
        vec![
            AuthorizationRecord {
                rgb: record("5986:2113", "/dev/video0", 8),
                ir: record("5986:1141", "/dev/video2", 5),
            },
            AuthorizationRecord {
                rgb: record("1234:0001", "/dev/video4", 10),
                ir: record("1234:0002", "/dev/video6", 6),
            },
        ]
    }

    fn observed(topology: &str, fields: &SideFields) -> CameraObservation {
        let metadata = match fields.path.as_str() {
            "/dev/video0" => "/dev/video1",
            "/dev/video2" => "/dev/video3",
            "/dev/video4" => "/dev/video5",
            "/dev/video6" => "/dev/video7",
            _ => panic!("fixture path needs a metadata endpoint"),
        };
        ObservationFixture::usb(topology, &fields.identity)
            .capture(&fields.path)
            .metadata(metadata)
            .build()
            .with_usb_device(Some(
                UsbDeviceFacts::new(fields.identity.clone(), false).with_location(Some(
                    crate::UsbLocation {
                        controller: fields.controller.clone(),
                        domain: crate::RootHubDomain::Usb2,
                        ports: fields.ports.clone(),
                    },
                )),
            ))
    }

    fn observations() -> Vec<CameraObservation> {
        let records = records();
        vec![
            observed("/devices/synthetic/a", &records[0].rgb),
            observed("/devices/synthetic/b", &records[0].ir),
            observed("/devices/synthetic/c", &records[1].rgb),
            observed("/devices/synthetic/d", &records[1].ir),
        ]
    }

    fn inventory(observations: Vec<CameraObservation>, roles: &[(&str, Role)]) -> CameraInventory {
        let mut inventory = CameraInventory::with_instance_ids_for_test(
            ['1', '2', '3', '4', '5', '6']
                .map(|c| CameraInstanceId::new(c.to_string().repeat(32)).unwrap())
                .to_vec(),
        );
        inventory.supervisor_id = CameraInstanceId::new("a".repeat(32)).unwrap();
        inventory.reconcile(observations).unwrap();
        classify(&mut inventory, roles);
        inventory
    }

    fn classify(inventory: &mut CameraInventory, roles: &[(&str, Role)]) {
        let before = inventory.endpoint_generations();
        inventory.record_roles(&before, roles.iter().copied());
    }

    fn keys(view: &ResolvedConnectedPairs) -> Vec<String> {
        view.split_pairs
            .iter()
            .map(|pair| pair.pair_key().unwrap().format_canonical().unwrap())
            .collect()
    }

    fn refusal(record_index: usize, reason: PinRefusal) -> SplitRefusal {
        SplitRefusal {
            record_index,
            reason,
        }
    }

    #[test]
    fn split_publication_resolves_records_with_both_incarnation_proofs_and_lease_facts() {
        let inventory = inventory(observations(), &ROLES);
        let ordinary = inventory.connected_pairs();
        assert!(ordinary.pairs.is_empty());

        let view = inventory.connected_pairs_with_split(&records());
        assert_eq!(view.ordinary, ordinary);
        assert_eq!(view.ordinary.state, CameraInventoryState::Current);
        assert_eq!(keys(&view), [KEY, OTHER_KEY]);
        assert!(view.split_refusals.is_empty());
        let pair = &view.split_pairs[0];
        assert_eq!(pair.supervisor_id, "a".repeat(32));
        assert_eq!(pair.revision, 1);
        assert_eq!(pair.rgb.instance_id, "1".repeat(32));
        assert_eq!(pair.ir.instance_id, "2".repeat(32));
        assert_eq!((pair.rgb.generation, pair.ir.generation), (1, 1));
        assert_eq!(
            SplitPairKey::try_from(pair)
                .unwrap()
                .format_canonical()
                .unwrap(),
            KEY
        );
        let lease = pair.lease_request();
        assert_eq!(lease.supervisor_id, "a".repeat(32));
        assert_eq!(lease.revision, 1);
        assert_eq!(lease.rgb.endpoint, "/dev/video0");
        assert_eq!(lease.ir.endpoint, "/dev/video2");
        assert_eq!(lease.rgb.identity, "5986:2113");
        assert_eq!(lease.ir.identity, "5986:1141");
        assert_eq!(lease.rgb.controller, "0000:00:14.0");
        assert_eq!(lease.rgb.domain, "usb2");
        assert_eq!(lease.rgb.ports, [8]);
        assert_eq!(lease.ir.ports, [5]);
        assert_eq!(lease.rgb.instance_id, "1".repeat(32));
        assert_eq!(lease.ir.instance_id, "2".repeat(32));
        assert_eq!(
            crate::revalidate_against(
                &lease.rgb,
                &lease.ir,
                &(inventory.snapshot(), inventory.classified_endpoints())
            ),
            Ok(())
        );
    }

    #[test]
    fn split_publication_empty_authorizations_preserve_the_ordinary_view() {
        let mut observations = observations();
        observations.extend([
            ObservationFixture::usb("/devices/synthetic/e", "046d:085e")
                .four_node(8)
                .build(),
            ObservationFixture::usb("/devices/synthetic/f", "1111:2222")
                .four_node(12)
                .build(),
        ]);
        let mut roles = ROLES.to_vec();
        roles.extend([("/dev/video8", Role::Rgb), ("/dev/video10", Role::Ir)]);
        let inventory = inventory(observations, &roles);
        let ordinary = inventory.connected_pairs();
        assert_eq!(ordinary.pairs.len(), 1);
        assert_eq!(ordinary.unclassified.len(), 1);

        let view = inventory.connected_pairs_with_split(&[]);
        assert_eq!(view.ordinary, ordinary);
        assert!(view.split_pairs.is_empty());
        assert!(view.split_refusals.is_empty());
    }

    #[test]
    fn split_publication_refuses_every_record_until_the_whole_publication_is_current() {
        let mut inventory = inventory(observations(), &ROLES);
        inventory.mark_refreshing();
        // Ordinary-only callers retain their existing partial refreshing view.
        let refreshing = inventory.connected_pairs_with_split(&records());
        assert_eq!(refreshing.ordinary.state, CameraInventoryState::Refreshing);
        assert!(refreshing.ordinary.pairs.is_empty());
        assert!(refreshing.split_pairs.is_empty());
        assert_eq!(
            refreshing.split_refusals,
            [
                refusal(0, PinRefusal::PublicationUnavailable),
                refusal(1, PinRefusal::PublicationUnavailable),
            ]
        );
        inventory.mark_unavailable(CameraInventoryReason::Monitor);
        let unavailable = inventory.connected_pairs_with_split(&records());
        assert_eq!(
            unavailable.ordinary.reason,
            Some(CameraInventoryReason::Monitor)
        );
        assert_eq!(unavailable.split_refusals, refreshing.split_refusals);
        assert!(unavailable.ordinary.pairs.is_empty());
        assert!(unavailable.split_pairs.is_empty());
        let uninitialized = CameraInventory::new().connected_pairs_with_split(&records());
        assert_eq!(
            uninitialized.ordinary.state,
            CameraInventoryState::Uninitialized
        );
        assert_eq!(uninitialized.split_refusals, refreshing.split_refusals);
        inventory.reconcile(observations()).unwrap();
        classify(&mut inventory, &ROLES);
        assert_eq!(
            keys(&inventory.connected_pairs_with_split(&records())),
            [KEY, OTHER_KEY]
        );
    }

    #[test]
    fn split_publication_refuses_snapshot_bounds_without_exposing_usable_pairs() {
        let mut observations = observations();
        observations[0]
            .endpoint_paths
            .extend((20..40).map(|n| format!("/dev/video{n}")));
        let inventory = inventory(observations, &ROLES);
        let view = inventory.connected_pairs_with_split(&records());
        assert_eq!(view.ordinary.state, CameraInventoryState::Unavailable);
        assert_eq!(view.ordinary.reason, Some(CameraInventoryReason::Bounds));
        assert!(view.ordinary.pairs.is_empty());
        assert!(view.split_pairs.is_empty());
        assert_eq!(
            view.split_refusals,
            [
                refusal(0, PinRefusal::PublicationUnavailable),
                refusal(1, PinRefusal::PublicationUnavailable),
            ]
        );
    }

    #[test]
    fn split_publication_failure_indices_preserve_independent_record_availability() {
        let inventory = inventory(observations(), &ROLES);
        let mut records = records();
        records[0].rgb.path = "/dev/video99".into();
        assert_eq!(
            keys(&inventory.connected_pairs_with_split(&records)),
            [OTHER_KEY]
        );
        assert_eq!(
            inventory
                .connected_pairs_with_split(&records)
                .split_refusals,
            [refusal(0, PinRefusal::RgbSide(SideRefusal::PathMismatch))]
        );
        records[0].rgb.path = "/dev/video0".into();
        records[1].ir.ports = vec![7];
        let view = inventory.connected_pairs_with_split(&records);
        assert_eq!(keys(&view), [KEY]);
        assert_eq!(
            view.split_refusals,
            [refusal(
                1,
                PinRefusal::IrSide(SideRefusal::LocationMismatch)
            )]
        );
    }

    #[test]
    fn split_publication_ordinary_claims_precede_ordered_split_claims() {
        let mut observations = observations();
        observations[0].endpoint_paths.push("/dev/video8".into());
        let mut roles = ROLES.to_vec();
        roles.push(("/dev/video8", Role::Ir));
        let ordinary_inventory = inventory(observations, &roles);
        let view = ordinary_inventory.connected_pairs_with_split(&records());
        assert_eq!(view.ordinary.pairs.len(), 1);
        assert_eq!(view.ordinary.pairs[0].identity, "5986:2113");
        assert_eq!(
            view.ordinary.pairs,
            ordinary_inventory.connected_pairs().pairs
        );
        assert_eq!(keys(&view), [OTHER_KEY]);
        assert_eq!(
            view.split_refusals,
            [refusal(0, PinRefusal::RgbSide(SideRefusal::OrdinaryPair))]
        );

        let inventory = inventory(self::observations(), &ROLES);
        let mut records = records();
        let overlap = AuthorizationRecord {
            rgb: records[0].rgb.clone(),
            ir: records[1].ir.clone(),
        };
        records.insert(1, overlap.clone());
        let first = inventory.connected_pairs_with_split(&records);
        assert_eq!(keys(&first), [KEY, OTHER_KEY]);
        assert_eq!(
            first.split_refusals,
            [refusal(1, PinRefusal::SideAlreadyClaimed)]
        );
        records.swap(0, 1);
        let reversed = inventory.connected_pairs_with_split(&records);
        assert_eq!(
            keys(&reversed),
            ["split1;5986:2113|0000:00:14.0|usb2|8;1234:0002|0000:00:14.0|usb2|6"]
        );
        assert_eq!(
            reversed.split_refusals,
            [
                refusal(1, PinRefusal::SideAlreadyClaimed),
                refusal(2, PinRefusal::SideAlreadyClaimed),
            ]
        );
    }

    #[test]
    fn split_publication_pin_cannot_classify_unknown_metadata_or_wrong_role_nodes() {
        let observations = observations();
        let cases = [
            (
                vec![ROLES[1], ROLES[2], ROLES[3]],
                SideRefusal::NoCandidateWithIdentity,
            ),
            (
                vec![("/dev/video0", Role::Other), ROLES[1], ROLES[2], ROLES[3]],
                SideRefusal::RoleAmbiguous,
            ),
        ];
        for (roles, expected) in cases {
            let inventory = inventory(observations.clone(), &roles);
            let view = inventory.connected_pairs_with_split(&records());
            assert_eq!(keys(&view), [OTHER_KEY]);
            assert_eq!(
                view.split_refusals,
                [refusal(0, PinRefusal::RgbSide(expected))]
            );
        }
        let inventory = inventory(observations, &ROLES);
        let mut records = records();
        records[0].rgb.path = "/dev/video1".into();
        assert_eq!(
            inventory
                .connected_pairs_with_split(&records)
                .split_refusals,
            [refusal(0, PinRefusal::RgbSide(SideRefusal::PathMismatch))]
        );
    }

    #[test]
    fn split_publication_uses_only_current_generation_and_supervisor_roles() {
        for stale_supervisor in [false, true] {
            let mut inventory = inventory(observations(), &ROLES);
            let key = inventory
                .roles
                .keys()
                .find(|key| key.endpoint == "/dev/video0")
                .unwrap()
                .clone();
            let role = inventory.roles.remove(&key).unwrap();
            let mut stale = key;
            if stale_supervisor {
                stale.supervisor_id = CameraInstanceId::new("b".repeat(32)).unwrap();
            } else {
                stale.generation = CameraGeneration::new(9).unwrap();
            }
            inventory.roles.insert(stale, role);
            let view = inventory.connected_pairs_with_split(&records());
            assert_eq!(keys(&view), [OTHER_KEY]);
            assert_eq!(
                view.split_refusals,
                [refusal(
                    0,
                    PinRefusal::RgbSide(SideRefusal::NoCandidateWithIdentity)
                )]
            );
        }
    }

    #[test]
    fn split_publication_permutations_keep_frozen_keys_and_physical_proofs() {
        let mut observations = observations();
        let first = inventory(observations.clone(), &ROLES).connected_pairs_with_split(&records());
        observations.reverse();
        let inventory = inventory(observations, &ROLES);
        let mut records = records();
        records.reverse();
        let permuted = inventory.connected_pairs_with_split(&records);
        assert_eq!(keys(&permuted), [OTHER_KEY, KEY]);
        assert_eq!(permuted.split_pairs[1], first.split_pairs[0]);
        assert_eq!(permuted.split_pairs[0], first.split_pairs[1]);
    }

    #[test]
    fn split_publication_replug_requires_new_live_proof_but_preserves_durable_key() {
        for replugged in [0, 1] {
            let observed = observations();
            let mut inventory = inventory(observed.clone(), &ROLES);
            let before = inventory
                .connected_pairs_with_split(&records())
                .split_pairs
                .remove(0);
            let before_lease = before.lease_request();
            let mut disconnected = observed.clone();
            disconnected.remove(replugged);
            inventory.reconcile(disconnected).unwrap();
            assert_eq!(
                keys(&inventory.connected_pairs_with_split(&records())),
                [OTHER_KEY]
            );
            inventory.reconcile(observed).unwrap();
            assert_eq!(
                keys(&inventory.connected_pairs_with_split(&records())),
                [OTHER_KEY]
            );
            classify(&mut inventory, &ROLES);
            let after = inventory
                .connected_pairs_with_split(&records())
                .split_pairs
                .remove(0);
            assert_eq!(after.pair_key().unwrap().format_canonical().unwrap(), KEY);
            assert_ne!(before.revision, after.revision);
            let (old, new, unchanged_old, unchanged_new) = if replugged == 0 {
                (&before.rgb, &after.rgb, &before.ir, &after.ir)
            } else {
                (&before.ir, &after.ir, &before.rgb, &after.rgb)
            };
            assert_ne!(old.instance_id, new.instance_id);
            assert_eq!(unchanged_old, unchanged_new);
            assert_eq!(
                crate::revalidate_against(
                    &before_lease.rgb,
                    &before_lease.ir,
                    &(inventory.snapshot(), inventory.classified_endpoints())
                ),
                Err(crate::SplitRevalidationRefusal::SideMissing)
            );
        }
    }

    #[test]
    fn split_publication_typed_keys_exclude_runtime_facts_and_refuse_invalid_locations() {
        let inventory = inventory(observations(), &ROLES);
        let original = inventory
            .connected_pairs_with_split(&records())
            .split_pairs
            .remove(0);
        let mut renamed = original.clone();
        renamed.rgb.path = "/dev/video98".into();
        renamed.ir.path = "/dev/video99".into();
        renamed.rgb.instance_id = "f".repeat(32);
        renamed.ir.generation = 77;
        renamed.revision = 90;
        renamed.supervisor_id = "b".repeat(32);
        assert_eq!(renamed.pair_key().unwrap().format_canonical().unwrap(), KEY);
        for rgb in [true, false] {
            for ports in [vec![0], Vec::new()] {
                let mut broken = original.clone();
                let side = if rgb { &mut broken.rgb } else { &mut broken.ir };
                side.location.ports = ports;
                assert_eq!(broken.pair_key(), Err(KeyError::BadPorts));
            }
            let mut broken = original.clone();
            let side = if rgb { &mut broken.rgb } else { &mut broken.ir };
            side.location.controller.clear();
            assert_eq!(broken.pair_key(), Err(KeyError::EmptyField));
        }
        let mut swapped = original;
        std::mem::swap(&mut swapped.rgb, &mut swapped.ir);
        assert_eq!(
            swapped.pair_key().unwrap().format_canonical().unwrap(),
            "split1;5986:1141|0000:00:14.0|usb2|5;5986:2113|0000:00:14.0|usb2|8"
        );
    }

    #[test]
    fn split_publication_keeps_the_closed_inventory_candidate_wire_shape() {
        #[derive(Debug, serde::Deserialize, PartialEq, Eq)]
        #[serde(deny_unknown_fields)]
        struct FrozenCandidate {
            instance_id: String,
            generation: u64,
            endpoint_paths: Vec<String>,
        }
        let inventory = inventory(observations(), &ROLES);
        let before = serde_json::to_value(inventory.snapshot().candidates).unwrap();
        let resolved = inventory.connected_pairs_with_split(&records());
        assert_eq!(keys(&resolved), [KEY, OTHER_KEY]);
        let after = serde_json::to_value(inventory.snapshot().candidates).unwrap();
        assert_eq!(after, before);
        let old: Vec<FrozenCandidate> = serde_json::from_value(after).unwrap();
        assert_eq!(
            old[0],
            FrozenCandidate {
                instance_id: "1".repeat(32),
                generation: 1,
                endpoint_paths: vec!["/dev/video0".into(), "/dev/video1".into()],
            }
        );
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::ObservationFixture;
    use super::*;
    use crate::connected::UnclassifiedCamera;
    use crate::contracts::{
        BackendKind, CameraCapabilities, CameraGeneration, CameraInstanceId, PhysicalCameraId,
        StreamRole,
    };

    fn instance(hex: char) -> CameraInstanceId {
        CameraInstanceId::new(hex.to_string().repeat(32)).expect("valid instance")
    }

    #[test]
    fn generated_instance_ids_are_valid_nonzero_and_fresh() {
        let first = CameraInstanceId::generate();
        let second = CameraInstanceId::generate();

        assert!(CameraInstanceId::new(first.as_str()).is_ok());
        assert!(CameraInstanceId::new(second.as_str()).is_ok());
        assert_ne!(first, second);
    }

    fn observation(path: &str, serial: Option<&str>, roles: &[StreamRole]) -> CameraObservation {
        CameraObservation::new(
            BackendKind::UvcV4l2,
            PhysicalCameraId::new(path, serial.map(str::to_owned)).expect("valid physical id"),
            CameraCapabilities::new(roles.to_vec(), Default::default(), Vec::new())
                .expect("valid capabilities"),
        )
    }

    fn observation_with_endpoints(path: &str, endpoints: &[&str]) -> CameraObservation {
        CameraObservation::with_lifecycle_evidence_and_endpoints(
            BackendKind::UvcV4l2,
            PhysicalCameraId::new(path, None).expect("valid physical id"),
            CameraCapabilities::default(),
            endpoints
                .iter()
                .map(|endpoint| format!("evidence:{endpoint}"))
                .collect(),
            endpoints
                .iter()
                .map(|endpoint| (*endpoint).to_owned())
                .collect(),
        )
    }

    #[test]
    fn live_inventory_empty_unknown_failed_and_recovered_are_distinct() {
        let mut inventory = CameraInventory::new();
        assert_eq!(inventory.snapshot(), CameraInventorySnapshot::default());
        inventory.reconcile(vec![]).unwrap();
        let empty = inventory.snapshot();
        assert_eq!(empty.state, CameraInventoryState::Current);
        assert!(empty.candidates.is_empty());
        assert!(empty.observed_ago_ms.is_some());
        inventory.mark_unavailable(CameraInventoryReason::Monitor);
        let failed = inventory.snapshot();
        assert_eq!(failed.state, CameraInventoryState::Unavailable);
        assert!(failed.revision > empty.revision);
        inventory.invalidate_all();
        assert_eq!(inventory.snapshot().state, CameraInventoryState::Refreshing);
        inventory.reconcile(vec![]).unwrap();
        let recovered = inventory.snapshot();
        assert_eq!(recovered.state, CameraInventoryState::Current);
        assert_eq!(recovered.supervisor_id, empty.supervisor_id);
        assert!(recovered.revision > failed.revision);
    }

    #[test]
    fn live_inventory_invalidates_before_rescan_and_never_publishes_provisional_nodes() {
        let mut inventory = CameraInventory::new();
        let camera =
            observation_with_endpoints("/devices/test/camera", &["/dev/video0", "/dev/video2"]);
        inventory.reconcile(vec![camera.clone()]).unwrap();
        let old = inventory.snapshot();
        inventory.invalidate_all();
        let invalid = inventory.snapshot();
        assert_eq!(invalid.state, CameraInventoryState::Refreshing);
        assert!(invalid.candidates.is_empty());
        assert!(invalid.revision > old.revision);
        let (_, committed) = inventory
            .reconcile_guarded(vec![camera.clone()], || false)
            .unwrap();
        assert!(!committed);
        assert_eq!(inventory.snapshot().state, CameraInventoryState::Refreshing);
        assert!(inventory.snapshot().candidates.is_empty());
        inventory.reconcile(vec![camera]).unwrap();
        let new = inventory.snapshot();
        assert_eq!(new.candidates[0].instance_id, old.candidates[0].instance_id);
        assert!(new.candidates[0].generation > old.candidates[0].generation);
        assert_eq!(
            new.candidates[0].endpoint_paths,
            ["/dev/video0", "/dev/video2"]
        );
        let json = serde_json::to_value(&new.candidates[0]).unwrap();
        assert!(json.get("role").is_none());
        assert!(json.get("streaming").is_none());
    }

    #[test]
    fn live_inventory_remove_readd_and_restart_cannot_alias_selection() {
        let mut inventory = CameraInventory::new();
        let camera = observation_with_endpoints("/devices/test/camera", &["/dev/video0"]);
        inventory.reconcile(vec![camera.clone()]).unwrap();
        let old = inventory.snapshot();
        inventory.reconcile(vec![]).unwrap();
        inventory.reconcile(vec![camera.clone()]).unwrap();
        assert_ne!(
            inventory.snapshot().candidates[0].instance_id,
            old.candidates[0].instance_id
        );
        let mut restarted = CameraInventory::new();
        restarted.reconcile(vec![camera]).unwrap();
        assert_ne!(restarted.snapshot().supervisor_id, old.supervisor_id);
        inventory.revision = u64::MAX;
        let before = inventory.snapshot().supervisor_id;
        inventory.invalidate_all();
        assert_ne!(inventory.snapshot().supervisor_id, before);
        assert_eq!(inventory.snapshot().revision, 1);
    }

    #[test]
    fn live_inventory_healthy_quiet_age_is_not_failure_or_a_new_epoch() {
        let mut inventory = CameraInventory::new();
        inventory.reconcile(vec![]).unwrap();
        let original = inventory.snapshot();
        inventory.observed_at = Instant::now().checked_sub(std::time::Duration::from_secs(7200));
        let quiet = inventory.snapshot();
        assert_eq!(quiet.state, CameraInventoryState::Current);
        assert_eq!(quiet.revision, original.revision);
        assert!(quiet.observed_ago_ms.unwrap() >= 7_200_000);
        inventory.reconcile(vec![]).unwrap();
        assert_eq!(inventory.snapshot().revision, original.revision);
        assert!(inventory.snapshot().observed_ago_ms.unwrap() < 1000);
    }

    #[test]
    fn live_inventory_failed_scan_preserves_last_successful_observation_age() {
        let mut inventory = CameraInventory::new();
        inventory
            .reconcile(vec![observation_with_endpoints(
                "/devices/test/camera",
                &["/dev/video0"],
            )])
            .unwrap();
        inventory.observed_at = Instant::now().checked_sub(std::time::Duration::from_secs(60));
        inventory.retire_unavailable(CameraInventoryReason::Snapshot);
        let snapshot = inventory.snapshot();
        assert_eq!(snapshot.state, CameraInventoryState::Unavailable);
        assert!(snapshot.candidates.is_empty());
        assert!(snapshot.observed_ago_ms.unwrap() >= 60_000);
    }

    #[test]
    fn live_inventory_overflow_is_unavailable_never_truncated_current() {
        let mut inventory = CameraInventory::new();
        inventory
            .reconcile(
                (0..=MAX_CAMERA_CANDIDATES)
                    .map(|n| {
                        observation_with_endpoints(
                            &format!("/devices/test/camera{n}"),
                            &[&format!("/dev/video{n}")],
                        )
                    })
                    .collect(),
            )
            .unwrap();
        let snapshot = inventory.snapshot();
        assert_eq!(snapshot.state, CameraInventoryState::Unavailable);
        assert_eq!(snapshot.reason, Some(CameraInventoryReason::Bounds));
        assert!(snapshot.candidates.is_empty());
        assert!(snapshot.validate().is_ok());
    }

    #[test]
    fn endpoint_lookup_binds_pair_to_one_descriptor_and_rejects_invalidation() {
        let mut inventory = CameraInventory::with_instance_ids_for_test(vec![instance('1')]);
        inventory
            .reconcile(vec![observation_with_endpoints(
                "/devices/pci/usb1/camera",
                &["/dev/video0", "/dev/video2"],
            )])
            .unwrap();

        let reference = inventory
            .reference_for_endpoints(&["/dev/video2", "/dev/video0"])
            .expect("both paths belong to one live camera");
        assert_eq!(reference.endpoint_paths(), ["/dev/video0", "/dev/video2"]);
        inventory.validate_reference(&reference).unwrap();

        inventory.invalidate_all();
        assert_eq!(
            inventory.reference_for_endpoints(&["/dev/video0"]),
            Err(CameraInventoryError::ContinuityLost)
        );
        assert_eq!(
            inventory.validate_reference(&reference),
            Err(CameraInventoryError::ContinuityLost)
        );
    }

    /// #887: the ThinkPad T480's RGB camera and IR camera are two USB
    /// devices, so no one inventory entry holds both nodes. Each node is a
    /// live camera, which is a different answer from an endpoint nobody
    /// knows, and the refusal says so with a count.
    #[test]
    fn endpoints_on_two_cameras_are_refused_as_split_not_unknown() {
        let mut inventory =
            CameraInventory::with_instance_ids_for_test(vec![instance('1'), instance('2')]);
        inventory
            .reconcile(vec![
                observation_with_endpoints(
                    "/devices/pci/usb1/1-5",
                    &["/dev/video0", "/dev/video1"],
                ),
                observation_with_endpoints(
                    "/devices/pci/usb1/1-8",
                    &["/dev/video2", "/dev/video3"],
                ),
            ])
            .unwrap();

        assert_eq!(
            inventory.reference_for_endpoints(&["/dev/video2", "/dev/video0"]),
            Err(CameraInventoryError::SpansPhysicalCameras { cameras: 2 })
        );
        // Each camera on its own still leases.
        assert!(inventory
            .reference_for_endpoints(&["/dev/video0", "/dev/video1"])
            .is_ok());
        assert!(inventory.reference_for_endpoints(&["/dev/video2"]).is_ok());
        // A node no camera holds is still unknown, alone or beside a known one.
        for request in [&["/dev/video9"][..], &["/dev/video2", "/dev/video9"][..]] {
            assert_eq!(
                inventory.reference_for_endpoints(request),
                Err(CameraInventoryError::UnknownCamera),
                "{request:?}"
            );
        }
        // An old observation is not evidence of a live split during refresh.
        inventory.invalidate_topologies(&BTreeSet::from(["/devices/pci/usb1/1-8".into()]));
        assert_eq!(
            inventory.reference_for_endpoints(&["/dev/video2", "/dev/video0"]),
            Err(CameraInventoryError::ContinuityLost)
        );
        inventory.invalidate_all();
        assert_eq!(
            inventory.reference_for_endpoints(&["/dev/video2", "/dev/video0"]),
            Err(CameraInventoryError::ContinuityLost)
        );
    }

    fn generation(event: &CameraInventoryEvent) -> u64 {
        event.descriptor().generation().get()
    }

    #[test]
    fn references_are_descriptor_bound_and_hidden_while_invalidated() {
        let mut inventory = CameraInventory::new();
        let camera = CameraObservation::with_lifecycle_evidence(
            BackendKind::UvcV4l2,
            PhysicalCameraId::new("/devices/pci/a", Some("A".into())).unwrap(),
            CameraCapabilities::new(vec![StreamRole::Rgb], Default::default(), Vec::new()).unwrap(),
            vec!["/devices/pci/a/video4linux/video0".into()],
        );
        inventory.reconcile(vec![camera]).unwrap();
        let reference = inventory.active_references().pop().unwrap();
        assert_eq!(inventory.validate_reference(&reference), Ok(()));

        inventory.invalidate_all();
        assert!(inventory.active_references().is_empty());
        assert_eq!(
            inventory.validate_reference(&reference),
            Err(CameraInventoryError::ContinuityLost)
        );
    }

    #[test]
    fn invalidation_blocks_old_descriptor_across_authoritative_reconcile() {
        let mut inventory = CameraInventory::new();
        let camera = observation("/devices/pci/a", Some("A"), &[StreamRole::Rgb]);
        let descriptor = inventory.reconcile(vec![camera.clone()]).unwrap()[0]
            .descriptor()
            .clone();

        inventory.invalidate_all();
        assert_eq!(
            inventory.validate(&descriptor),
            Err(CameraInventoryError::ContinuityLost)
        );

        let refreshed = inventory.reconcile(vec![camera]).unwrap();
        assert_eq!(refreshed.len(), 1);
        assert!(refreshed[0].is_changed());
        assert_eq!(
            inventory.validate(&descriptor),
            Err(CameraInventoryError::StaleGeneration)
        );
        assert_eq!(inventory.validate(refreshed[0].descriptor()), Ok(()));
    }

    #[test]
    fn add_refresh_and_snapshot_reorder_are_deterministic() {
        let mut inventory = CameraInventory::new();
        let a = observation("/devices/pci/a", Some("A"), &[StreamRole::Rgb]);
        let b = observation("/devices/pci/b", None, &[StreamRole::Ir]);

        let first = inventory.reconcile(vec![b.clone(), a.clone()]).unwrap();
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].topology_path(), "/devices/pci/a");
        assert_eq!(first[1].topology_path(), "/devices/pci/b");
        assert!(first.iter().all(|event| event.is_added()));
        assert!(first.iter().all(|event| generation(event) == 1));
        assert_ne!(
            first[0].descriptor().camera_instance_id(),
            first[1].descriptor().camera_instance_id()
        );

        assert!(inventory.reconcile(vec![a, b]).unwrap().is_empty());
        assert_eq!(inventory.active_descriptors().len(), 2);
    }

    #[test]
    fn remove_readd_retires_instance_and_restarts_generation() {
        let original_id = instance('1');
        let replacement_id = instance('2');
        let mut inventory = CameraInventory::with_instance_ids_for_test(vec![
            original_id.clone(),
            original_id.clone(),
            replacement_id.clone(),
        ]);
        let camera = observation("/devices/pci/camera", None, &[StreamRole::Rgb]);
        let added = inventory.reconcile(vec![camera.clone()]).unwrap();
        let stale = added[0].descriptor().clone();

        let removed = inventory.reconcile(Vec::new()).unwrap();
        assert!(removed[0].is_removed());
        assert_eq!(
            inventory.validate(&stale),
            Err(CameraInventoryError::Removed)
        );

        let readded = inventory.reconcile(vec![camera]).unwrap();
        assert!(readded[0].is_added());
        assert_eq!(generation(&readded[0]), 1);
        assert!(!inventory.tombstones.contains("/devices/pci/camera"));
        assert_ne!(
            readded[0].descriptor().camera_instance_id(),
            stale.camera_instance_id()
        );
        assert_eq!(
            readded[0].descriptor().camera_instance_id(),
            &replacement_id
        );
        assert!(inventory.retired_instance_ids.contains(&original_id));
        assert_eq!(
            inventory.validate(&stale),
            Err(CameraInventoryError::ForeignInstance)
        );
        assert!(inventory.validate(readded[0].descriptor()).is_ok());
    }

    #[test]
    fn security_relevant_observation_change_advances_generation() {
        let mut inventory = CameraInventory::new();
        let old = observation("/devices/pci/camera", None, &[StreamRole::Rgb]);
        let new = observation("/devices/pci/camera", Some("SERIAL"), &[StreamRole::Rgb]);
        let old_descriptor = inventory.reconcile(vec![old]).unwrap()[0]
            .descriptor()
            .clone();

        let changed = inventory.reconcile(vec![new]).unwrap();
        assert_eq!(changed.len(), 1);
        assert!(changed[0].is_changed());
        assert_eq!(generation(&changed[0]), 2);
        assert_eq!(
            changed[0].descriptor().camera_instance_id(),
            old_descriptor.camera_instance_id()
        );
        assert_eq!(
            inventory.validate(&old_descriptor),
            Err(CameraInventoryError::StaleGeneration)
        );
    }

    #[test]
    fn topology_move_retires_old_and_adds_new_identity() {
        let mut inventory = CameraInventory::new();
        let old = observation("/devices/pci/usb1/z-old", None, &[StreamRole::Rgb]);
        let new = observation("/devices/pci/usb1/a-new", None, &[StreamRole::Rgb]);
        let stale = inventory.reconcile(vec![old]).unwrap()[0]
            .descriptor()
            .clone();
        let events = inventory.reconcile(vec![new]).unwrap();

        assert_eq!(events.len(), 2);
        assert!(events[0].is_removed());
        assert!(events[1].is_added());
        assert_eq!(generation(&events[1]), 1);
        assert_ne!(
            events[1].descriptor().camera_instance_id(),
            stale.camera_instance_id()
        );
        assert_eq!(
            inventory.validate(&stale),
            Err(CameraInventoryError::Removed)
        );
    }

    #[test]
    fn duplicate_snapshot_fails_atomically_instead_of_overwriting() {
        let mut inventory = CameraInventory::new();
        let existing = observation("/devices/pci/existing", None, &[StreamRole::Rgb]);
        inventory.reconcile(vec![existing]).unwrap();
        let before = inventory.active_descriptors();
        let duplicate = observation("/devices/pci/duplicate", None, &[StreamRole::Ir]);

        assert!(matches!(
            inventory.reconcile(vec![duplicate.clone(), duplicate]),
            Err(CameraInventoryError::DuplicateObservation(_))
        ));
        assert_eq!(inventory.active_descriptors(), before);
    }

    #[test]
    fn identical_serialless_units_remain_distinct_and_ambiguous() {
        let mut inventory = CameraInventory::new();
        let a = observation(
            "/devices/pci/usb1/1-1",
            None,
            &[StreamRole::Rgb, StreamRole::Ir],
        );
        let b = observation(
            "/devices/pci/usb1/1-2",
            None,
            &[StreamRole::Rgb, StreamRole::Ir],
        );

        let events = inventory.reconcile(vec![b, a]).unwrap();
        assert_eq!(events.len(), 2);
        assert_ne!(events[0].topology_path(), events[1].topology_path());
        assert_ne!(
            events[0].descriptor().camera_instance_id(),
            events[1].descriptor().camera_instance_id()
        );
        assert!(events.iter().all(|event| {
            event.descriptor().identity_strength() == crate::contracts::IdentityStrength::Ambiguous
        }));
    }

    #[test]
    fn validation_rejects_a_descriptor_from_another_supervisor_instance() {
        let camera = observation("/devices/pci/camera", None, &[StreamRole::Rgb]);
        let mut first = CameraInventory::new();
        let descriptor = first.reconcile(vec![camera.clone()]).unwrap()[0]
            .descriptor()
            .clone();
        let mut second = CameraInventory::new();
        second.reconcile(vec![camera]).unwrap();

        assert_eq!(
            second.validate(&descriptor),
            Err(CameraInventoryError::ForeignInstance)
        );
    }

    #[test]
    fn validation_rejects_forged_evidence_at_the_current_generation() {
        let camera = observation("/devices/pci/camera", None, &[StreamRole::Rgb]);
        let mut inventory = CameraInventory::new();
        let descriptor = inventory.reconcile(vec![camera]).unwrap()[0]
            .descriptor()
            .clone();
        let forged = CameraDescriptor::new(
            descriptor.backend(),
            descriptor.physical_id().clone(),
            descriptor.camera_instance_id().clone(),
            descriptor.generation(),
            CameraCapabilities::new(vec![StreamRole::Ir], Default::default(), Vec::new()).unwrap(),
        );

        assert_eq!(
            inventory.validate(&forged),
            Err(CameraInventoryError::DescriptorMismatch)
        );
    }

    #[test]
    fn instance_id_collisions_retry_across_active_cameras() {
        let first = instance('c');
        let second = instance('d');
        let mut inventory = CameraInventory::with_instance_ids_for_test(vec![
            first.clone(),
            first.clone(),
            second.clone(),
        ]);
        let a = observation("/devices/a", None, &[StreamRole::Rgb]);
        let b = observation("/devices/b", None, &[StreamRole::Ir]);

        let events = inventory.reconcile(vec![a, b]).unwrap();
        assert_eq!(events[0].descriptor().camera_instance_id(), &first);
        assert_eq!(events[1].descriptor().camera_instance_id(), &second);
    }

    #[test]
    fn instance_id_collisions_retry_across_retired_instances() {
        let removed_id = instance('e');
        let replacement_id = instance('f');
        let mut inventory = CameraInventory::with_instance_ids_for_test(vec![
            removed_id.clone(),
            removed_id,
            replacement_id.clone(),
        ]);
        inventory
            .reconcile(vec![observation("/devices/old", None, &[StreamRole::Rgb])])
            .unwrap();
        inventory.reconcile(Vec::new()).unwrap();

        let added = inventory
            .reconcile(vec![observation("/devices/new", None, &[StreamRole::Rgb])])
            .unwrap();
        assert_eq!(added[0].descriptor().camera_instance_id(), &replacement_id);
    }

    #[test]
    fn instance_id_exhaustion_fails_atomically() {
        let repeated = instance('c');
        let mut inventory = CameraInventory::with_instance_ids_for_test(vec![repeated]);
        let existing = observation("/devices/a", None, &[StreamRole::Rgb]);
        inventory.reconcile(vec![existing.clone()]).unwrap();
        let before = inventory.active_descriptors();
        let new = observation("/devices/b", None, &[StreamRole::Ir]);

        assert_eq!(
            inventory.reconcile(vec![existing, new]),
            Err(CameraInventoryError::InstanceIdExhausted)
        );
        assert_eq!(inventory.active_descriptors(), before);
    }

    #[test]
    fn generation_exhaustion_retires_instance_without_wrap() {
        let old = observation("/devices/pci/camera", None, &[StreamRole::Rgb]);
        let changed = observation("/devices/pci/camera", Some("SERIAL"), &[StreamRole::Rgb]);
        let original_id = instance('8');
        let replacement_id = instance('9');
        let mut inventory = CameraInventory::with_active_for_test(
            old,
            original_id.clone(),
            CameraGeneration::new(u64::MAX).unwrap(),
            replacement_id.clone(),
        );

        let events = inventory.reconcile(vec![changed]).unwrap();
        assert_eq!(events.len(), 1);
        assert!(events[0].is_changed());
        assert_eq!(events[0].descriptor().camera_instance_id(), &replacement_id);
        assert_eq!(generation(&events[0]), 1);
        assert!(inventory.retired_instance_ids.contains(&original_id));
    }

    const CAMERA_A: &str = "/devices/pci0000:00/0000:00:14.0/usb3/3-1";
    const CAMERA_B: &str = "/devices/pci0000:00/0000:00:14.0/usb3/3-2";
    const BRIO_ROLES: [(&str, Role); 2] = [("/dev/video0", Role::Rgb), ("/dev/video2", Role::Ir)];

    fn brio() -> ObservationFixture {
        ObservationFixture::usb(CAMERA_A, "046d:085e").four_node(0)
    }

    /// What `discover_nodes` does around a classification with no
    /// inventory change in between.
    fn record(inventory: &mut CameraInventory, classified: &[(&str, Role)]) {
        let before = inventory.endpoint_generations();
        inventory.record_roles(&before, classified.iter().copied());
    }

    fn recorded_brio() -> CameraInventory {
        let mut inventory = CameraInventory::new();
        inventory.reconcile(vec![brio().build()]).unwrap();
        record(&mut inventory, &BRIO_ROLES);
        assert_eq!(inventory.recorded_role_count(), 2);
        assert_eq!(inventory.connected_pairs().pairs.len(), 1);
        inventory
    }

    #[test]
    fn split_listing_uses_frozen_location_and_requires_complete_roles() {
        let mut observed = brio().build();
        // This topology need not exist in sysfs: publication reads must use
        // these already-observed facts, not perform another lookup.
        observed.usb_device.as_mut().unwrap().location = Some(crate::UsbLocation {
            controller: "0000:00:14.0".into(),
            domain: crate::RootHubDomain::Usb2,
            ports: vec![9],
        });
        let mut inventory = CameraInventory::new();
        inventory.reconcile(vec![observed.clone()]).unwrap();
        record(&mut inventory, &BRIO_ROLES[..1]);
        assert!(
            inventory.classified_endpoints().is_empty(),
            "unknown second capture role refuses the whole unit"
        );
        record(&mut inventory, &BRIO_ROLES);
        let held = inventory.classified_endpoints();
        assert_eq!(held.len(), 2, "metadata endpoints are not classified sides");
        assert!(held.iter().all(|side| side.ports == [9]));
        let old_revision = inventory.snapshot().revision;
        observed
            .usb_device
            .as_mut()
            .unwrap()
            .location
            .as_mut()
            .unwrap()
            .ports = vec![10];
        inventory.reconcile(vec![observed]).unwrap();
        assert!(inventory.snapshot().revision > old_revision);
        assert!(
            inventory.classified_endpoints().is_empty(),
            "changed location retires old roles"
        );
        assert!(held.iter().all(|side| side.ports == [9]));
    }

    fn assert_lists_nothing(view: &ConnectedPairs) {
        assert!(view.pairs.is_empty(), "{view:?}");
        assert!(view.unclassified.is_empty(), "{view:?}");
    }

    #[test]
    fn roles_are_pruned_when_a_reconcile_changes_the_generation() {
        let mut inventory = recorded_brio();
        let view = inventory.connected_pairs();
        assert_eq!(view.pairs[0].generation, 1);
        let instance_id = view.pairs[0].instance_id.clone();

        let events = inventory
            .reconcile(vec![brio().evidence("changed").build()])
            .unwrap();
        assert!(events[0].is_changed());
        assert_eq!(inventory.recorded_role_count(), 0);
        let view = inventory.connected_pairs();
        assert!(view.pairs.is_empty());
        assert_eq!(
            view.unclassified,
            [UnclassifiedCamera {
                instance_id,
                generation: 2,
                endpoints: vec!["/dev/video0".into(), "/dev/video2".into()],
                topology: CAMERA_A.into(),
            }]
        );
    }

    #[test]
    fn an_unchanged_reconcile_keeps_recorded_roles() {
        let mut inventory = recorded_brio();
        assert!(inventory
            .reconcile(vec![brio().build()])
            .unwrap()
            .is_empty());
        assert_eq!(inventory.recorded_role_count(), 2);
        let view = inventory.connected_pairs();
        assert_eq!(view.pairs.len(), 1);
        assert_eq!(view.pairs[0].generation, 1);
    }

    #[test]
    fn a_change_to_one_camera_keeps_the_other_cameras_roles() {
        let b = || ObservationFixture::usb(CAMERA_B, "1111:2222").four_node(4);
        let mut inventory = CameraInventory::new();
        inventory
            .reconcile(vec![brio().build(), b().build()])
            .unwrap();
        record(
            &mut inventory,
            &[
                ("/dev/video0", Role::Rgb),
                ("/dev/video2", Role::Ir),
                ("/dev/video4", Role::Rgb),
                ("/dev/video6", Role::Ir),
            ],
        );
        assert_eq!(inventory.connected_pairs().pairs.len(), 2);

        inventory.invalidate_topologies(&BTreeSet::from([CAMERA_A.to_owned()]));
        let view = inventory.connected_pairs();
        assert_eq!(view.state, CameraInventoryState::Refreshing);
        assert_eq!(view.pairs.len(), 1, "{view:?}");
        assert_eq!(view.pairs[0].rgb, "/dev/video4");
        assert!(
            view.unclassified.is_empty(),
            "an invalidated camera is hidden"
        );
        assert_eq!(inventory.recorded_role_count(), 2);

        inventory
            .reconcile(vec![brio().build(), b().build()])
            .unwrap();
        let view = inventory.connected_pairs();
        assert_eq!(view.pairs.len(), 1, "{view:?}");
        assert_eq!(view.pairs[0].rgb, "/dev/video4");
        assert_eq!(view.pairs[0].generation, 1);
        assert_eq!(view.unclassified.len(), 1);
        assert_eq!(view.unclassified[0].generation, 2);
        assert_eq!(
            view.unclassified[0].endpoints,
            ["/dev/video0", "/dev/video2"]
        );
        assert_eq!(inventory.recorded_role_count(), 2);
    }

    #[test]
    fn removal_invalidation_and_unavailability_prune_recorded_roles() {
        let mut removed = recorded_brio();
        removed.reconcile(Vec::new()).unwrap();
        assert_eq!(removed.recorded_role_count(), 0);
        assert_lists_nothing(&removed.connected_pairs());

        let mut invalidated = recorded_brio();
        invalidated.invalidate_all();
        assert_eq!(invalidated.recorded_role_count(), 0);
        let view = invalidated.connected_pairs();
        assert_eq!(view.state, CameraInventoryState::Refreshing);
        assert_lists_nothing(&view);

        let mut unavailable = recorded_brio();
        unavailable.mark_unavailable(CameraInventoryReason::Monitor);
        assert_eq!(unavailable.recorded_role_count(), 0);
        let view = unavailable.connected_pairs();
        assert_eq!(view.state, CameraInventoryState::Unavailable);
        assert_eq!(view.reason, Some(CameraInventoryReason::Monitor));
        assert_lists_nothing(&view);
    }

    #[test]
    fn a_role_is_recorded_only_when_the_generation_is_unchanged_across_the_classification() {
        // The observation changed while the classification ran.
        let mut inventory = CameraInventory::new();
        inventory.reconcile(vec![brio().build()]).unwrap();
        let before = inventory.endpoint_generations();
        inventory
            .reconcile(vec![brio().evidence("changed").build()])
            .unwrap();
        inventory.record_roles(&before, BRIO_ROLES);
        assert_eq!(inventory.recorded_role_count(), 0);

        // The lifecycle invalidated the camera while it ran.
        let mut inventory = CameraInventory::new();
        inventory.reconcile(vec![brio().build()]).unwrap();
        let before = inventory.endpoint_generations();
        inventory.invalidate_all();
        inventory.record_roles(&before, BRIO_ROLES);
        assert_eq!(inventory.recorded_role_count(), 0);

        // The camera was removed and came back as a new instance.
        let mut inventory = CameraInventory::new();
        inventory.reconcile(vec![brio().build()]).unwrap();
        let before = inventory.endpoint_generations();
        inventory.reconcile(Vec::new()).unwrap();
        inventory.reconcile(vec![brio().build()]).unwrap();
        inventory.record_roles(&before, BRIO_ROLES);
        assert_eq!(inventory.recorded_role_count(), 0);
        assert_eq!(inventory.connected_pairs().unclassified[0].generation, 1);

        // The camera appeared while it ran.
        let mut inventory = CameraInventory::new();
        inventory.reconcile(Vec::new()).unwrap();
        let before = inventory.endpoint_generations();
        inventory.reconcile(vec![brio().build()]).unwrap();
        inventory.record_roles(&before, BRIO_ROLES);
        assert_eq!(inventory.recorded_role_count(), 0);
    }

    #[test]
    fn a_role_from_an_older_generation_is_never_read() {
        let mut inventory = CameraInventory::new();
        inventory.reconcile(vec![brio().build()]).unwrap();
        inventory.invalidate_all();
        inventory.reconcile(vec![brio().build()]).unwrap();
        let instance_id = inventory.active_descriptors()[0]
            .camera_instance_id()
            .clone();
        // Planted without pruning, as if a mutation had missed it.
        for (endpoint, role) in BRIO_ROLES {
            inventory.roles.insert(
                RoleKey {
                    supervisor_id: inventory.supervisor_id.clone(),
                    instance_id: instance_id.clone(),
                    generation: CameraGeneration::INITIAL,
                    endpoint: endpoint.to_owned(),
                },
                role,
            );
        }
        let view = inventory.connected_pairs();
        assert!(view.pairs.is_empty());
        assert_eq!(view.unclassified.len(), 1);
        assert_eq!(view.unclassified[0].generation, 2);
        assert_eq!(
            view.unclassified[0].endpoints,
            ["/dev/video0", "/dev/video2"]
        );
    }

    #[test]
    fn a_contradicting_role_in_one_generation_clears_the_endpoint() {
        let mut inventory = recorded_brio();
        record(&mut inventory, &[("/dev/video2", Role::Rgb)]);
        assert_eq!(inventory.recorded_role_count(), 1);
        let view = inventory.connected_pairs();
        assert!(view.pairs.is_empty());
        assert_eq!(view.unclassified[0].endpoints, ["/dev/video2"]);

        // The next answer after the contradiction is recorded afresh.
        record(&mut inventory, &[("/dev/video2", Role::Ir)]);
        assert_eq!(inventory.recorded_role_count(), 2);
        let view = inventory.connected_pairs();
        assert_eq!(view.pairs.len(), 1);
        assert_eq!(view.pairs[0].ir, "/dev/video2");
    }

    #[test]
    fn a_repeated_answer_in_one_generation_keeps_the_role() {
        let mut inventory = recorded_brio();
        record(&mut inventory, &BRIO_ROLES);
        assert_eq!(inventory.recorded_role_count(), 2);
        assert_eq!(inventory.connected_pairs().pairs.len(), 1);
    }

    #[test]
    fn an_endpoint_claimed_by_two_cameras_is_never_recorded() {
        let mut inventory = CameraInventory::new();
        inventory
            .reconcile(vec![
                ObservationFixture::usb(CAMERA_A, "046d:085e")
                    .capture("/dev/video0")
                    .capture("/dev/video2")
                    .build(),
                ObservationFixture::usb(CAMERA_B, "1111:2222")
                    .capture("/dev/video0")
                    .capture("/dev/video4")
                    .build(),
            ])
            .unwrap();
        let generations = inventory.endpoint_generations();
        assert!(!generations.contains_key("/dev/video0"));
        assert!(generations.contains_key("/dev/video2"));
        assert!(generations.contains_key("/dev/video4"));

        record(
            &mut inventory,
            &[
                ("/dev/video0", Role::Rgb),
                ("/dev/video2", Role::Ir),
                ("/dev/video4", Role::Ir),
            ],
        );
        assert_eq!(inventory.recorded_role_count(), 2);
        assert!(inventory
            .roles
            .keys()
            .all(|key| key.endpoint != "/dev/video0"));
    }

    #[test]
    fn a_changed_usb_descriptor_at_the_same_topology_advances_the_generation() {
        let topology = "/devices/pci0000:00/0000:00:14.0/usb3/3-1";
        let mut inventory = CameraInventory::new();
        inventory
            .reconcile(vec![ObservationFixture::usb(topology, "046d:085e")
                .four_node(0)
                .build()])
            .unwrap();
        let events = inventory
            .reconcile(vec![ObservationFixture::usb(topology, "1111:2222")
                .four_node(0)
                .build()])
            .unwrap();
        assert_eq!(events.len(), 1);
        assert!(events[0].is_changed());
        assert_eq!(generation(&events[0]), 2);
    }

    #[test]
    fn connected_pairs_follow_the_publication_state() {
        assert_eq!(
            CameraInventory::new().connected_pairs(),
            ConnectedPairs::default()
        );
        let mut inventory = CameraInventory::new();
        inventory.reconcile(vec![brio().build()]).unwrap();
        let snapshot = inventory.snapshot();
        let view = inventory.connected_pairs();
        assert_eq!(view.state, CameraInventoryState::Current);
        assert_eq!(view.supervisor_id, snapshot.supervisor_id);
        assert_eq!(view.revision, snapshot.revision);

        record(&mut inventory, &BRIO_ROLES);
        assert_eq!(inventory.snapshot().revision, snapshot.revision);
        assert_eq!(inventory.connected_pairs().revision, snapshot.revision);
    }

    #[test]
    fn a_recorded_camera_without_usb_descriptors_stays_out_of_the_view() {
        let mut inventory = CameraInventory::new();
        inventory
            .reconcile(vec![ObservationFixture::usb(CAMERA_A, "1111:2222")
                .four_node(0)
                .without_usb_descriptor()
                .build()])
            .unwrap();
        record(&mut inventory, &BRIO_ROLES);
        assert_eq!(inventory.recorded_role_count(), 2);
        assert_lists_nothing(&inventory.connected_pairs());
    }

    #[test]
    fn topology_retirement_and_replug_invalidate_rate_amortization_for_same_node() {
        use crate::rate_amortization::{self, Key, Reuse, StreamContract};
        use crate::testenv::{env_lock, EnvGuard};

        struct ClearKeys(Vec<Key>);
        impl Drop for ClearKeys {
            fn drop(&mut self) {
                for key in &self.0 {
                    rate_amortization::invalidate(key);
                }
            }
        }

        let _guard = env_lock();
        let _amort = EnvGuard::unset("IRLUME_RATE_AMORTIZATION");

        let rgb_node = "/dev/video-hotplug-rate-rgb";
        let ir_node = "/dev/video-hotplug-rate-ir";
        let other_node = "/dev/video-hotplug-rate-other";
        let contract = StreamContract {
            fourcc: *b"MJPG",
            width: 640,
            height: 480,
            interval: (1, 30),
        };
        let rgb_key = Key::for_stream(rgb_node, StreamRole::Rgb, contract);
        let ir_key = Key::for_stream(ir_node, StreamRole::Ir, contract);
        let other_key = Key::for_stream(other_node, StreamRole::Rgb, contract);
        let _cleanup = ClearKeys(vec![rgb_key.clone(), ir_key.clone(), other_key.clone()]);

        let topology = "/devices/pci0000:00/usb3/3-4";
        let obs = || observation_with_endpoints(topology, &[rgb_node, ir_node]);
        let mut inventory = CameraInventory::new();
        inventory.reconcile(vec![obs()]).unwrap();

        // Warm completions on the active topology and on an unrelated camera.
        rate_amortization::record_completion(rgb_key.clone());
        rate_amortization::record_completion(ir_key.clone());
        rate_amortization::record_completion(other_key.clone());
        assert_eq!(Reuse::for_key(Some(&rgb_key)), Reuse::Recent);
        assert_eq!(Reuse::for_key(Some(&ir_key)), Reuse::Recent);
        assert_eq!(Reuse::for_key(Some(&other_key)), Reuse::Recent);

        // 1. Retiring the topology on USB unplug and replugging on the exact
        // same /dev/videoN nodes must not reuse prior delivered-rate evidence.
        let mut retired = BTreeSet::new();
        retired.insert(topology.to_owned());
        inventory.retire_topologies(&retired);
        assert_eq!(Reuse::for_key(Some(&rgb_key)), Reuse::Unrecorded);
        assert_eq!(Reuse::for_key(Some(&ir_key)), Reuse::Unrecorded);
        assert_eq!(
            Reuse::for_key(Some(&other_key)),
            Reuse::Recent,
            "unrelated node keeps its rate evidence"
        );
        inventory.reconcile(vec![obs()]).unwrap();
        assert_eq!(Reuse::for_key(Some(&rgb_key)), Reuse::Unrecorded);
        assert_eq!(Reuse::for_key(Some(&ir_key)), Reuse::Unrecorded);

        // 2. An uncommitted non-quiet reconcile_guarded leaves cache entries
        // intact, whereas a committed generation bump (Changed) evicts them.
        rate_amortization::record_completion(rgb_key.clone());
        let bumped = CameraObservation::with_lifecycle_evidence_and_endpoints(
            BackendKind::UvcV4l2,
            PhysicalCameraId::new(topology, Some("replugged-serial".into())).unwrap(),
            CameraCapabilities::default(),
            vec!["evidence:replugged".into()],
            vec![rgb_node.into(), ir_node.into()],
        );
        let (_, committed) = inventory
            .reconcile_guarded(vec![bumped.clone()], || false)
            .unwrap();
        assert!(!committed);
        assert_eq!(Reuse::for_key(Some(&rgb_key)), Reuse::Recent);

        let (events, committed) = inventory.reconcile_guarded(vec![bumped], || true).unwrap();
        assert!(committed);
        assert!(events.iter().any(CameraInventoryEvent::is_changed));
        assert_eq!(Reuse::for_key(Some(&rgb_key)), Reuse::Unrecorded);

        // 3. A committed removal via reconcile_guarded also evicts the cache.
        rate_amortization::record_completion(rgb_key.clone());
        let (_, committed) = inventory.reconcile_guarded(Vec::new(), || true).unwrap();
        assert!(committed);
        assert_eq!(Reuse::for_key(Some(&rgb_key)), Reuse::Unrecorded);
    }
}
