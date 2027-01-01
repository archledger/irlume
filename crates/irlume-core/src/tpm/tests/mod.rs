// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Shared TPM test fixtures (`WEAK_NAMES`, `StateDirs`, `PredictionFixture`, `PcrlockFixture`) and test submodules.

use super::*;

mod asn1_and_policy_tests;
mod lockout_and_pcrlock_tests;
mod srk_and_retirement_tests;

thread_local! {
    /// TPM names a test counts as carrying the ROCA fingerprint, since
    /// neither swtpm nor any TPM a test reaches generates such a key.
    pub(crate) static WEAK_NAMES: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// A real 2048-bit RSA SubjectPublicKeyInfo PEM (openssl-generated
/// fixture). The parser must extract the exact modulus and exponent the
/// old rsa-crate path produced; the TPM object builder is downstream.
const RSA_PUB_FIXTURE: &str = "-----BEGIN PUBLIC KEY-----\n\
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0Dy2Frte+nNi0s3s87c9\n\
Q2Yv0uUlU4IlQ1/SAQj6I4lavYxqJ+SQmuaMfFkbnr3Vf4AHdvAV6XNKkXSCGAZ7\n\
45srB7lPO8TDVvH6adrsp7+HNQej78c6ziCb2dMjWrT05NOAsao9Daa+ImDZypwG\n\
plgUyLAK6Wzhjp36v32/oVodM4otWAnuDETOrbOnrY/xMu2wtpAyZ+tpoNUFZjr0\n\
WoTuNvyFOHwal/HAnsZ3agxc0OsF45deIAmduBgkmIWw+Ygz40oT1B6na1fht+JK\n\
D14jcv73sDp39RHVWoW+y2rcpDZL9RQUJ3gFraMptBVpK8zlVEkQWkqH35cjKZJ1\n\
awIDAQAB\n\
-----END PUBLIC KEY-----\n";

// Hand-built ASN.1 fixtures keep malformed nesting independent of the
// decoder under test. These contain synthetic public integers only.
fn key_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(body.len()).expect("small public-key fixture");
    let mut out = vec![tag];
    if length < 128 {
        out.push(length as u8);
    } else if length <= 255 {
        out.extend_from_slice(&[0x81, length as u8]);
    } else {
        out.push(0x82);
        out.extend_from_slice(&length.to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn key_bits(fill: u8, unused: u8) -> Vec<u8> {
    let mut modulus = vec![0, 0x80];
    modulus.extend(std::iter::repeat_n(fill, 255));
    let mut key = key_tlv(2, &modulus);
    key.extend_from_slice(&[2, 3, 1, 0, 1]); // exponent = 65537
    let mut bits = vec![unused];
    bits.extend(key_tlv(0x30, &key));
    key_tlv(3, &bits)
}

fn rsa_algorithm(with_null: bool) -> Vec<u8> {
    let mut fields = vec![6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
    if with_null {
        fields.extend_from_slice(&[5, 0]);
    }
    fields
}

fn public_key_pem(bytes: &[u8]) -> String {
    der::pem::encode_string("PUBLIC KEY", der::pem::LineEnding::LF, bytes).unwrap()
}

fn pcr(pcr: u32, byte: u8) -> PcrValue {
    PcrValue {
        pcr,
        value: vec![byte; 32],
    }
}

fn hex(d: &Digest) -> String {
    d.value().iter().map(|b| format!("{b:02x}")).collect()
}

/// The TCG shared storage key template for RSA (Provisioning Guidance
/// 7.5.1, Table 1): what systemd's `tpm2_get_srk_template` builds for RSA,
/// and persists at 0x81000001 when that handle is empty and the TPM does
/// not support its ECC template (`tpm2_get_or_create_srk`).
fn tcg_shared_rsa_srk_template() -> Public {
    storage_key_template(true, PublicKeyRsa::default()).expect("template")
}

/// Child half of the crash fixture below. Mode `foreign`: a plain raw
/// context (no marker, as another raw client would be) starts an HMAC
/// session and exits without flushing. Mode `leak`: the production
/// `open_context` (which records the marker) starts a policy session and
/// loads a transient object, then exits the PROCESS
/// without flushing anything, exactly as a crash mid-unseal would. Runs
/// only when the parent asks for it by name with the guard variable set.
#[test]
#[ignore = "helper for a_raw_open_sweeps_handles_a_dead_process_left_loaded; not a test on its own"]
fn leak_raw_handles_then_exit_helper() {
    let Some(mode) = std::env::var_os("IRLUME_TEST_LEAK_RAW_HANDLES") else {
        return;
    };
    let decode = |hex: &str| -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect()
    };
    let hmac = |ctx: &mut Context| {
        ctx.start_auth_session(
            None,
            None,
            None,
            SessionType::Hmac,
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )
        .expect("hmac session");
    };
    if mode == "foreign" {
        let conf = TctiNameConf::from_str(TCTI_RAW_DEVICE).expect("tcti");
        let mut ctx = Context::new(conf).expect("raw device");
        hmac(&mut ctx);
        std::process::exit(0);
    }
    let public = std::env::var("IRLUME_TEST_LEAK_PUBLIC").expect("public");
    let private = std::env::var("IRLUME_TEST_LEAK_PRIVATE").expect("private");
    let mut ctx = open_context().expect("production open");
    let (srk, _) = load_or_create_srk(&mut ctx, SrkMode::ReadOnly).expect("srk");
    ctx.start_auth_session(
        Some(srk),
        None,
        None,
        SessionType::Policy,
        SymmetricDefinition::AES_128_CFB,
        HashingAlgorithm::Sha256,
    )
    .expect("policy session");
    // Deliberately no second session: with the foreign one already loaded
    // a third would fill a minimum chip's three session slots, and the
    // Intel PTT then refuses even a password-authorized `Load` with
    // TPM_RC_SESSION_HANDLES. One session plus one object covers both
    // handle classes the sweep handles.
    let public = Public::unmarshall(&decode(&public)).expect("public");
    let private = Private::try_from(decode(&private)).expect("private");
    ctx.execute_with_nullauth_session(|ctx| ctx.load(srk, private, public))
        .expect("load");
    // No drop, no flush, no marker removal: abandoned with the process.
    std::process::exit(0);
}

/// Puts a foreign key created from `template` at our handle. Built with
/// `create` + `load` under a transient SRK: an ordinary child key's
/// modulus comes from the TPM RNG, so even with our exact template it
/// cannot match the deterministic primary's - exactly the discriminator
/// the #757 review demanded a test for.
/// [`remove_foreign_key_at_srk_handle`] takes it away again.
fn plant_foreign_key_at_srk_handle(template: Public) {
    // The CI lane serializes many irlume tests through one swtpm, and an
    // earlier test (any seal) may already have persisted OUR SRK at the
    // handle; the fixture below must own the handle, so clear our key
    // first. Every occupant this lane can produce is irlume's own, so a
    // Foreign here means the fixture cannot run, not a product defect.
    match evict_persistent_srk().expect("pre-test handle probe") {
        SrkEviction::Evicted | SrkEviction::Absent => {}
        SrkEviction::Foreign => panic!("handle already holds a foreign key"),
    }
    let mut ctx = open_context().expect("context");
    let parent = create_srk(&mut ctx).expect("transient SRK parent");
    // Child creation and loading run under the parent's (empty) auth, the
    // same nullauth-session pattern the seal path uses.
    let foreign = ctx
        .execute_with_nullauth_session(|ctx| {
            let created = ctx.create(parent, template, None, None, None, None)?;
            ctx.load(parent, created.out_private, created.out_public)
        })
        .expect("foreign fixture");
    let persistent = persistent_srk_handle().expect("handle");
    ctx.execute_with_nullauth_session(|ctx| {
        ctx.evict_control(
            Provision::Owner,
            foreign.into(),
            Persistent::Persistent(persistent),
        )
    })
    .expect("place foreign key at irlume's handle");
    let _ = ctx.flush_context(parent.into());
    let _ = ctx.flush_context(foreign.into());
}

/// Evicts the key [`plant_foreign_key_at_srk_handle`] placed, leaving the
/// handle free.
fn remove_foreign_key_at_srk_handle() {
    let persistent = persistent_srk_handle().expect("handle");
    let mut ctx = open_context().expect("context");
    let wanted = TpmHandle::Persistent(persistent);
    let object = ctx
        .tr_from_tpm_public(wanted)
        .expect("foreign key still present");
    ctx.execute_with_nullauth_session(|ctx| {
        ctx.evict_control(
            Provision::Owner,
            ObjectHandle::from(ESYS_TR::from(object)),
            Persistent::Persistent(persistent),
        )
    })
    .expect("manual foreign cleanup");
}

/// Persists `object` at `handle` with an empty owner authorization and
/// flushes the transient copy.
fn persist_at(ctx: &mut Context, object: KeyHandle, handle: u32) {
    let persistent = PersistentTpmHandle::new(handle).expect("handle");
    ctx.execute_with_nullauth_session(|ctx| {
        ctx.evict_control(
            Provision::Owner,
            object.into(),
            Persistent::Persistent(persistent),
        )
    })
    .expect("persist the fixture key");
    let _ = ctx.flush_context(object.into());
}

/// Evicts whatever a fixture left at `handle`; a free handle is fine, and
/// is probed first so that esys logs no error for it (#601).
fn evict_fixture_at(handle: u32) {
    let mut ctx = open_context().expect("context");
    let persistent = PersistentTpmHandle::new(handle).expect("handle");
    let wanted = TpmHandle::Persistent(persistent);
    if !handle_present(&mut ctx, wanted).expect("handle probe") {
        return;
    }
    let Ok(object) = ctx.tr_from_tpm_public(wanted) else {
        return;
    };
    let _ = ctx.execute_with_nullauth_session(|ctx| {
        ctx.evict_control(
            Provision::Owner,
            ObjectHandle::from(ESYS_TR::from(object)),
            Persistent::Persistent(persistent),
        )
    });
}

/// Persists a child key of `template`, with a random modulus, at `handle`.
fn persist_child_at(template: Public, handle: u32) {
    let mut ctx = open_context().expect("context");
    let parent = create_srk(&mut ctx).expect("transient parent");
    let child = ctx
        .execute_with_nullauth_session(|ctx| {
            let created = ctx.create(parent, template, None, None, None, None)?;
            ctx.load(parent, created.out_private, created.out_public)
        })
        .expect("child key");
    let _ = ctx.flush_context(parent.into());
    persist_at(&mut ctx, child, handle);
}

/// Persists copies of one key from 0x81000100 upward until the TPM
/// answers `TPM_RC_NV_SPACE`, and returns their handles (swtpm holds 64).
fn fill_persistent_capacity() -> Vec<u32> {
    let mut ctx = open_context().expect("context");
    let key = create_srk(&mut ctx).expect("transient key");
    let mut filled = Vec::new();
    for handle in 0x8100_0100..0x8100_0200 {
        let persistent = PersistentTpmHandle::new(handle).expect("handle");
        let result = ctx.execute_with_nullauth_session(|ctx| {
            ctx.evict_control(
                Provision::Owner,
                key.into(),
                Persistent::Persistent(persistent),
            )
        });
        match result {
            Ok(_) => filled.push(handle),
            Err(error) if classify_failure(error).class == storage_key::FailureClass::NoSpace => {
                break
            }
            Err(error) => panic!("filling the TPM: {error}"),
        }
    }
    let _ = ctx.flush_context(key.into());
    filled
}

/// Sets, or with `current` clears, the owner hierarchy's authorization.
fn set_owner_auth(current: &[u8], new: &[u8]) {
    use tss_esapi::handles::AuthHandle;
    let mut ctx = open_context().expect("context");
    ctx.tr_set_auth(
        ObjectHandle::Owner,
        Auth::try_from(current.to_vec()).expect("auth"),
    )
    .expect("current owner auth");
    ctx.execute_with_nullauth_session(|ctx| {
        ctx.hierarchy_change_auth(
            AuthHandle::Owner,
            Auth::try_from(new.to_vec()).expect("auth"),
        )
    })
    .expect("change the owner auth");
}

/// The state, template-key and keyring directories pointed at a fresh
/// temporary tree until dropped. Hold `testenv::ENV_LOCK` first.
pub(crate) struct StateDirs {
    dir: String,
    previous: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl StateDirs {
    pub(crate) fn new(name: &str) -> Self {
        let dir = crate::test_tmp_dir(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(format!("{dir}/keyring")).expect("keyring dir");
        std::fs::create_dir_all(format!("{dir}/template-keys")).expect("template key dir");
        let vars = [
            ("IRLUME_STATE_DIR", dir.clone()),
            ("IRLUME_KEYRING_DIR", format!("{dir}/keyring")),
            ("IRLUME_TEMPLATE_KEY_DIR", format!("{dir}/template-keys")),
        ];
        let previous = vars
            .iter()
            .map(|(var, _)| (*var, std::env::var_os(var)))
            .collect();
        for (var, value) in &vars {
            std::env::set_var(var, value);
        }
        Self { dir, previous }
    }

    /// Writes `env` as `user`'s keyring envelope.
    pub(crate) fn store(&self, user: &str, env: &SealedEnvelope) {
        let bytes = serde_json::to_vec(env).expect("envelope json");
        std::fs::write(format!("{}/keyring/{user}.json", self.dir), bytes)
            .expect("write the envelope");
    }
}

impl Drop for StateDirs {
    fn drop(&mut self) {
        for (var, value) in self.previous.drain(..) {
            match value {
                Some(value) => std::env::set_var(var, value),
                None => std::env::remove_var(var),
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn require_swtpm() {
    assert!(
        std::env::var("IRLUME_TCTI").is_ok_and(|tcti| tcti.starts_with("swtpm:")),
        "this test writes persistent handles: run it on swtpm, never on a real TPM"
    );
}

/// `body`'s value, and the most TPM contexts this thread held at once
/// while it ran, beyond those it held already (#1320).
fn most_contexts_open_during<T>(body: impl FnOnce() -> T) -> (T, usize) {
    let before = OPEN_CONTEXTS.with(|open| {
        let (live, _, total) = open.get();
        open.set((live, live, total));
        live
    });
    let out = body();
    (out, OPEN_CONTEXTS.with(|open| open.get().1) - before)
}

/// `body`'s value, and the total number of TPM contexts opened on this thread
/// while it ran.
fn contexts_opened_during<T>(body: impl FnOnce() -> T) -> (T, usize) {
    let before = OPEN_CONTEXTS.with(|open| open.get().2);
    let out = body();
    (out, OPEN_CONTEXTS.with(|open| open.get().2) - before)
}

/// Extends PCR 16, so a policy bound to its earlier value refuses.
fn extend_pcr_16() {
    let mut ctx = open_context().expect("TPM context");
    let mut digests = tss_esapi::structures::DigestValues::new();
    digests.set(
        HashingAlgorithm::Sha256,
        Digest::try_from(vec![0x16u8; 32]).expect("digest"),
    );
    ctx.execute_with_session(Some(AuthSession::Password), |ctx| {
        ctx.pcr_extend(tss_esapi::handles::PcrHandle::Pcr16, digests)
    })
    .expect("extend PCR 16");
}

/// Puts PCR 16 back at its reset value. PCR 16 resets from any locality
/// (ADR-0035 item 5), so a test that moves it can put it back at the
/// value a fresh swtpm starts with.
fn reset_pcr_16() -> Result<()> {
    let mut ctx = open_context()?;
    ctx.execute_with_session(Some(AuthSession::Password), |ctx| {
        ctx.pcr_reset(tss_esapi::handles::PcrHandle::Pcr16)
    })
    .map_err(tpm_err)
}

/// Resets PCR 16 when made and again when dropped, also while a failed
/// assertion unwinds.
struct Pcr16Reset;

impl Pcr16Reset {
    fn new() -> Self {
        reset_pcr_16().expect("reset PCR 16");
        Self
    }
}

impl Drop for Pcr16Reset {
    fn drop(&mut self) {
        // No panic here: a second one while a failed assertion unwinds
        // aborts the test binary.
        let _ = reset_pcr_16();
    }
}

/// Fake boot IDs for the retirement tests, which need starts in more
/// than one boot.
const BOOT_A: &str = "0a1b2c3d-4e5f-6789-abcd-ef0123456789";

const BOOT_B: &str = "1a1b2c3d-4e5f-6789-abcd-ef0123456789";

const BOOT_C: &str = "2a1b2c3d-4e5f-6789-abcd-ef0123456789";

/// The TPM name of the persistent object at `handle`, if any.
fn name_at_handle(handle: u32) -> Option<Vec<u8>> {
    let mut tpm = DaExemptKeyTpm::open().expect("context");
    storage_key::KeyTpm::name_at(&mut tpm, handle).expect("read")
}

/// Rewrites the record's entry for the original key, as an offline edit
/// of the state directory would.
fn edit_original(record_path: &str, handle: u32, name: &[u8], matched: bool) {
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(record_path).expect("record")).expect("json");
    record["original"] = serde_json::json!({
        "handle": handle, "name": storage_key::hex(name), "matched": matched
    });
    std::fs::write(record_path, serde_json::to_vec(&record).unwrap()).expect("edit");
}

use tss_esapi::handles::AuthHandle;

/// Sets an owner authorization on the swtpm until dropped, through one
/// context, which ESYS keeps the new value in.
struct OwnerAuthorization(TpmContext);

impl OwnerAuthorization {
    fn set() -> Self {
        let mut ctx = open_context().expect("context");
        let auth = Auth::try_from(b"an owner authorization".to_vec()).expect("auth");
        ctx.execute_with_nullauth_session(|ctx| ctx.hierarchy_change_auth(AuthHandle::Owner, auth))
            .expect("set the owner authorization");
        Self(ctx)
    }
}

impl Drop for OwnerAuthorization {
    fn drop(&mut self) {
        let cleared = self.0.execute_with_nullauth_session(|ctx| {
            ctx.hierarchy_change_auth(AuthHandle::Owner, Auth::default())
        });
        if let Err(e) = cleared {
            // The shared swtpm would refuse every later test's seal.
            eprintln!("could not clear the swtpm's owner authorization: {e}");
            std::process::abort();
        }
    }
}

/// How often a [`Counted`] TPM was asked to prove the original key by a
/// fresh derivation of its template, and to evict it.
#[derive(Default)]
struct RetirementCalls {
    proofs: std::cell::Cell<usize>,
    evictions: std::cell::Cell<usize>,
}

impl RetirementCalls {
    /// The proofs and evictions asked for so far.
    fn get(&self) -> (usize, usize) {
        (self.proofs.get(), self.evictions.get())
    }
}

/// [`DaExemptKeyTpm`] on swtpm, every call passed through, counting the
/// proofs of the original key and its evictions in `calls`: a proof's
/// derivation is transient, so the TPM keeps nothing of it to read back.
struct Counted<'a> {
    tpm: DaExemptKeyTpm<'static>,
    calls: &'a RetirementCalls,
}

impl<'a> Counted<'a> {
    fn open(calls: &'a RetirementCalls) -> Result<Self> {
        Ok(Self {
            tpm: DaExemptKeyTpm::open()?,
            calls,
        })
    }
}

impl storage_key::KeyTpm for Counted<'_> {
    fn name_at(&mut self, handle: u32) -> Result<Option<Vec<u8>>> {
        storage_key::KeyTpm::name_at(&mut self.tpm, handle)
    }
    fn persistent_avail(&mut self) -> Result<u32> {
        storage_key::KeyTpm::persistent_avail(&mut self.tpm)
    }
    fn derive(&mut self) -> std::result::Result<Vec<u8>, storage_key::Failure> {
        storage_key::KeyTpm::derive(&mut self.tpm)
    }
    fn owner_names(&mut self) -> Result<Vec<(u32, Vec<u8>)>> {
        storage_key::KeyTpm::owner_names(&mut self.tpm)
    }
    fn persist(&mut self, handle: u32) -> std::result::Result<(), storage_key::Failure> {
        storage_key::KeyTpm::persist(&mut self.tpm, handle)
    }
    fn derives_original(&mut self, handle: u32) -> Result<Option<bool>> {
        self.calls.proofs.set(self.calls.proofs.get() + 1);
        storage_key::KeyTpm::derives_original(&mut self.tpm, handle)
    }
    fn evict(&mut self, handle: u32, name: &[u8]) -> Result<bool> {
        self.calls.evictions.set(self.calls.evictions.get() + 1);
        storage_key::KeyTpm::evict(&mut self.tpm, handle, name)
    }
    fn has_da_exempt_shape(&mut self, handle: u32, name: &[u8]) -> Result<bool> {
        storage_key::KeyTpm::has_da_exempt_shape(&mut self.tpm, handle, name)
    }
    fn holds_da_exempt_key(&mut self, handle: u32, name: &[u8]) -> Result<bool> {
        storage_key::KeyTpm::holds_da_exempt_key(&mut self.tpm, handle, name)
    }
    fn is_weak(&mut self, handle: u32) -> Result<bool> {
        storage_key::KeyTpm::is_weak(&mut self.tpm, handle)
    }
    fn derived_is_weak(&mut self) -> Result<bool> {
        storage_key::KeyTpm::derived_is_weak(&mut self.tpm)
    }
    fn firmware(&mut self) -> Result<[u32; 2]> {
        storage_key::KeyTpm::firmware(&mut self.tpm)
    }
}

/// Writes `record` as `storage_key`'s own writer, `save_record`, which is
/// private to that module, does: pretty JSON through
/// `irlume_common::write_0600_atomic` at `state_dir()/tpm-storage-key`.
/// [`RetirementDue::check`] checks that it gives the bytes that writer
/// wrote at the start in boot A.
fn write_record(record: &storage_key::Record) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(record).map_err(|e| Error::Protocol(e.to_string()))?;
    irlume_common::write_0600_atomic(&irlume_common::state_dir().join("tpm-storage-key"), &bytes)
        .map_err(|e| Error::Io(e.to_string()))
}

/// What [`retirement_due`] did, for [`RetirementDue::check`] once the
/// test has put the swtpm back.
struct RetirementDue {
    persisted: Result<(Option<storage_key::Outcome>, bool)>,
    template_moved: Result<Option<MoveGain>>,
    password_moved: Result<crate::keyring::Reseal>,
    recorded: Result<(Option<storage_key::Outcome>, bool)>,
    marked: Result<Option<storage_key::Settled>>,
    /// The record as the start in boot A wrote it.
    written: Vec<u8>,
}

/// With `alice`'s template key sealed under the original key, and her
/// login password `password` sealed under it here: the start-up step
/// persists the DA-exempt key, both move onto it at their move points
/// (irlumed's start, a login's reseal), the next start records the
/// original key's name as matching today's derivation, and a start in
/// boot A marks the key unused, so the first start in a later boot
/// retires it.
fn retirement_due(password: &[u8]) -> RetirementDue {
    crate::keyring::seal_password("alice", password).expect("arm the password");
    let persisted = storage_key::ensure_at_start_reporting();
    let template_moved = crate::template_key::move_to_stronger_policy("alice");
    let password_moved = crate::keyring::reseal_password("alice", password, None);
    let recorded = storage_key::ensure_at_start_reporting();
    let marked = storage_key::settle_at_start_in(Some(BOOT_A), false);
    let written =
        std::fs::read(irlume_common::state_dir().join("tpm-storage-key")).unwrap_or_default();
    RetirementDue {
        persisted,
        template_moved,
        password_moved,
        recorded,
        marked,
        written,
    }
}

impl RetirementDue {
    /// Asserts that each step went as [`retirement_due`] says, with the
    /// DA-exempt key persisted at `preferred`.
    fn check(self, preferred: u32) {
        assert!(
            matches!(
                self.persisted.expect("the step"),
                (Some(storage_key::Outcome::Persisted { handle }), true) if handle == preferred
            ),
            "the DA-exempt key is persisted"
        );
        assert_eq!(
            self.template_moved.expect("the move"),
            Some(MoveGain::DaExemptKey)
        );
        assert_eq!(
            self.password_moved.expect("the reseal"),
            crate::keyring::Reseal::MovedToDaExemptKey
        );
        assert!(
            matches!(
                self.recorded.expect("the step"),
                (Some(storage_key::Outcome::Present { .. }), true)
            ),
            "the start that records the original key derived it"
        );
        let marked = self.marked.expect("the step").expect("recorded");
        assert_eq!(
            marked.census,
            storage_key::Census::Unused {
                since: BOOT_A.into()
            }
        );
        assert_eq!(marked.retirement, None, "marked in boot A");
        let parsed: storage_key::Record =
            serde_json::from_slice(&self.written).expect("the record boot A wrote");
        assert!(
            serde_json::to_vec_pretty(&parsed).expect("json") == self.written,
            "write_record gives the bytes the start's own writer gave"
        );
    }
}

/// The error the save closure of the test below returns once it has
/// written a record that holds the attempt.
const RETURNED_AFTER_THE_ATTEMPT: &str = "the test's save returns here, after the attempt";

/// The error the save closure of the test below returns, writing
/// nothing, for the save that clears the attempt.
const CLEAR_REFUSED: &str = "the test's save refuses the write that clears the attempt";

/// The record on disk as JSON, or `Null` when it cannot be read or
/// parsed, so a missing or broken record fails an assertion only after
/// the test's cleanup.
fn record_value() -> serde_json::Value {
    std::fs::read(irlume_common::state_dir().join("tpm-storage-key"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// `record` with `field` set to `value`, or without it when `value` is
/// `Null`: a whole record for a test to write or to expect. A `record`
/// that is not an object is returned unchanged.
fn with_field(
    record: &serde_json::Value,
    field: &str,
    value: serde_json::Value,
) -> serde_json::Value {
    let mut next = record.clone();
    if let Some(object) = next.as_object_mut() {
        if value.is_null() {
            object.remove(field);
        } else {
            object.insert(field.to_owned(), value);
        }
    }
    next
}

/// What one start's storage-key steps returned ([`start_in`]).
struct Start {
    ensured: Result<(Option<storage_key::Outcome>, bool)>,
    repointed: Result<Vec<storage_key::Repointed>>,
    moved: Vec<Result<Option<MoveGain>>>,
    settled: Result<Option<storage_key::Settled>>,
    /// The proofs and evictions the retirement asked for.
    calls: (usize, usize),
    /// Each record the census and the retirement handed to their save,
    /// in order.
    saves: Vec<serde_json::Value>,
    /// The record after the start ([`record_value`]).
    record: serde_json::Value,
}

/// What [`Start::present`] and [`Start::settled`] hand on to a test.
struct AfterStart {
    census: storage_key::Census,
    retirement: Option<storage_key::Retirement>,
    calls: (usize, usize),
    saves: Vec<serde_json::Value>,
    record: serde_json::Value,
}

/// irlumed's storage-key steps at one start, in main.rs's order (pinned
/// there by
/// `the_startup_storage_key_steps_run_in_the_order_the_core_start_tests_follow`):
/// the start-up step, the repoint, the template-key move of each account
/// in `accounts`, then the census and the retirement in boot `boot`, told
/// whether the start-up step derived a key (a step that failed counts as
/// one that did, as in main.rs). Only the census and the retirement are
/// given `boot`: the start-up step and the moves read this boot's ID.
/// Every result is kept, as irlumed logs each and goes on. The steps are
/// called in this process, not in irlumed. Not run: the IR compatibility
/// sweep before them, the startup TPM gate and the log lines; irlumed
/// moves the template keys of the accounts `storage::list_users` lists,
/// here those named. The retirement's proofs and evictions are counted
/// through [`Counted`], and the census and the retirement write through
/// [`write_record`].
fn start_in(boot: &str, accounts: &[&str]) -> Start {
    let ensured = storage_key::ensure_at_start_reporting();
    let derived = ensured.as_ref().map_or(true, |(_, derived)| *derived);
    let repointed = storage_key::repoint_at_start();
    let moved = accounts
        .iter()
        .map(|user| crate::template_key::move_to_stronger_policy(user))
        .collect();
    let calls = RetirementCalls::default();
    let mut saves = Vec::new();
    let settled = storage_key::settle_in(
        Some(boot),
        derived,
        || Counted::open(&calls),
        |next| {
            saves.push(serde_json::to_value(next).unwrap_or_default());
            write_record(next)
        },
    );
    Start {
        ensured,
        repointed,
        moved,
        settled,
        calls: calls.get(),
        saves,
        record: record_value(),
    }
}

impl Start {
    /// Asserts that the repoint changed nothing, that the template-key
    /// moves gave `moved` and that the census ran on a recorded DA-exempt
    /// key; returns the start-up step's answer and the rest. For use
    /// after the cleanup.
    fn settled(
        self,
        moved: &[Option<MoveGain>],
    ) -> (Result<(Option<storage_key::Outcome>, bool)>, AfterStart) {
        assert_eq!(
            self.repointed.expect("the repoint"),
            Vec::new(),
            "nothing to repoint"
        );
        let got: Vec<_> = self
            .moved
            .into_iter()
            .map(|result| result.expect("the move"))
            .collect();
        assert_eq!(got, moved, "the template-key moves");
        let settled = self
            .settled
            .expect("the census")
            .expect("a DA-exempt key is recorded");
        let after = AfterStart {
            census: settled.census,
            retirement: settled.retirement,
            calls: self.calls,
            saves: self.saves,
            record: self.record,
        };
        (self.ensured, after)
    }

    /// [`Start::settled`], asserting also that the start-up step found
    /// the DA-exempt key at `preferred` and derived nothing.
    fn present(self, preferred: u32, moved: &[Option<MoveGain>]) -> AfterStart {
        let (ensured, after) = self.settled(moved);
        assert!(
            matches!(
                ensured.expect("the start-up step"),
                (Some(storage_key::Outcome::Present { handle }), false) if handle == preferred
            ),
            "the start-up step finds the DA-exempt key and derives nothing"
        );
        after
    }
}

/// The PID in the names of the temporary files [`temp_beside`] writes:
/// above the largest PID the kernel allocates (`pid_max`, one more than
/// the largest PID, is at most 2^22; proc_sys_kernel(5)), so no writer
/// of this run creates or removes one of them.
const OTHER_PID: u32 = 4_194_304;

/// Writes `bytes` at mode 0600 under the name `irlume_common`'s atomic
/// writer gives the temporary file of a write to `path`
/// (`.<name>.tmp.<pid>.<seq>`), for [`OTHER_PID`] and sequence number 0:
/// the file a write that stopped before its rename leaves. Returns its
/// path.
fn temp_beside(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<std::path::PathBuf> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let temp = path.with_file_name(format!(".{name}.tmp.{OTHER_PID}.0"));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?
        .write_all(bytes)?;
    Ok(temp)
}

/// Fails where this process opens a directory held at mode 0300 (root,
/// CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH): there a write whose directory
/// sync a test means to refuse is durable, so the test cannot build its
/// state. Call it before any TPM work, so that its failure leaves the
/// TPM as it was.
fn require_read_permission_to_bind(dir: &std::path::Path) {
    drop(crate::testenv::WithoutReadPermission::set(dir));
}

/// Fails the authorization of a DA-protected object (no noDA, an
/// authValue) under `parent` until the TPM answers `TPM_RC_LOCKOUT`.
/// swtpm starts with maxTries 3 (ADR-0034's swtpm experiments).
pub(crate) fn fail_until_lockout(ctx: &mut Context, parent: KeyHandle) {
    use tss_esapi::constants::response_code::Tss2ResponseCodeKind;
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_user_with_auth(true)
        .build()
        .expect("attributes");
    let template = PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
        .expect("template");
    let right = Auth::try_from(b"right".to_vec()).expect("auth");
    let object = ctx
        .execute_with_nullauth_session(|ctx| {
            let created = ctx.create(
                parent,
                template,
                Some(right),
                Some(SensitiveData::try_from(b"x".to_vec())?),
                None,
                None,
            )?;
            ctx.load(parent, created.out_private, created.out_public)
        })
        .expect("a DA-protected object");
    ctx.tr_set_auth(
        object.into(),
        Auth::try_from(b"wrong".to_vec()).expect("auth"),
    )
    .expect("set the wrong auth");
    let mut locked = false;
    for _ in 0..16 {
        match ctx.execute_with_nullauth_session(|ctx| ctx.unseal(object.into())) {
            Ok(_) => panic!("a wrong authValue unsealed"),
            Err(tss_esapi::Error::Tss2Error(code))
                if code.kind() == Some(Tss2ResponseCodeKind::Lockout) =>
            {
                locked = true;
                break;
            }
            Err(_) => {}
        }
    }
    let _ = ctx.flush_context(object.into());
    assert!(locked, "the TPM reached lockout");
}

/// Our SRK template with a non-empty authPolicy, as another stack's
/// storage keys (clevis, systemd-cryptenroll) carry: a key irlume never
/// takes for its own SRK.
fn policy_bound_srk_template() -> Public {
    let Public::Rsa {
        object_attributes,
        parameters,
        ..
    } = srk_template().expect("template")
    else {
        unreachable!("the SRK template is RSA")
    };
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Rsa)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(object_attributes)
        .with_auth_policy(Digest::try_from(vec![0x5a; 32]).expect("policy digest"))
        .with_rsa_parameters(parameters)
        .with_rsa_unique_identifier(PublicKeyRsa::default())
        .build()
        .expect("policy-bound template")
}

/// Prediction files only; no NV space or TPM operation. Hold ENV_LOCK.
pub(crate) struct PredictionFixture {
    pub(crate) path: std::path::PathBuf,
    previous: Option<std::ffi::OsString>,
    previous_pcrs: Option<std::ffi::OsString>,
}

impl PredictionFixture {
    pub(crate) const NV: u32 = 0x0181_C859;

    pub(crate) fn new() -> Self {
        let path = std::path::PathBuf::from(crate::test_tmp_dir("prediction-859"));
        let previous = std::env::var_os("IRLUME_PCRLOCK_JSON");
        let previous_pcrs = std::env::var_os("IRLUME_PCRS");
        std::env::set_var("IRLUME_PCRLOCK_JSON", &path);
        std::env::set_var("IRLUME_PCRS", "7");
        Self {
            path,
            previous,
            previous_pcrs,
        }
    }

    pub(crate) fn write(&self, pcrs: &[u32]) {
        let entries: Vec<_> = pcrs
            .iter()
            .map(|pcr| serde_json::json!({"pcr": pcr, "values": ["ab".repeat(32)]}))
            .collect();
        std::fs::write(
            &self.path,
            serde_json::to_vec(&serde_json::json!({
                "pcrBank": "sha256", "pcrValues": entries, "nvIndex": Self::NV
            }))
            .unwrap(),
        )
        .unwrap();
    }

    pub(crate) fn envelope(pcrs: &[u32]) -> SealedEnvelope {
        serde_json::from_value(serde_json::json!({
            "version": 1, "policy": {"kind": "PcrlockNv", "nv_index": Self::NV},
            "pcrs": pcrs, "public": "", "private": ""
        }))
        .unwrap()
    }
}

impl Drop for PredictionFixture {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var("IRLUME_PCRLOCK_JSON", value),
            None => std::env::remove_var("IRLUME_PCRLOCK_JSON"),
        }
        match &self.previous_pcrs {
            Some(value) => std::env::set_var("IRLUME_PCRS", value),
            None => std::env::remove_var("IRLUME_PCRS"),
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A synthetic systemd-pcrlock policy, provisioned for the guard's lifetime.
///
/// Extracted from `seal_unseal_pcrlock_roundtrip_provisioned_nv`, which built
/// this inline, so the tier-climb tests can establish the precondition they
/// were missing: `stronger_tier_available_than(PcrLiteral)` needs
/// `pcrlock_provisioned()`, and on a bare swtpm that does not hold, so
/// those tests asserted a climb that could not happen (#361).
///
/// What this IS: a real owner-hierarchy NV space holding the alg-tagged
/// policy digest of the live PCR state, laid out the way
/// `systemd-pcrlock make-policy` writes it, plus a matching prediction JSON.
/// A seal against it runs a genuine `PolicyAuthorizeNV` session and a real
/// TPM round trip.
///
/// What it is NOT: real systemd provisioning. It does not exercise
/// `make-policy`, protected NV updates, event-log prediction, real firmware
/// PCR movement, or Tier-1 signed-PCR behaviour. Those stay hardware work.
///
/// Drop undefines the NV space and clears the override, so an assertion
/// failure mid-test does not leave the index or the env var behind for the
/// next one.
pub(crate) struct PcrlockFixture {
    nv_index: u32,
    dir: std::path::PathBuf,
}

impl PcrlockFixture {
    /// Provision `nv_index` against the live PCR 7. The caller must hold
    /// `ENV_LOCK`: this sets a process-global override.
    pub(crate) fn provision(nv_index: u32) -> Self {
        use tss_esapi::attributes::NvIndexAttributes;
        use tss_esapi::structures::{MaxNvBuffer, NvPublic};

        let mut ctx = open_context().expect("tpm context");
        let pcr7 = read_pcr_values(&mut ctx, &[7])
            .expect("read pcr7")
            .remove(0);
        assert_eq!(pcr7.value.len(), 32, "sha256 bank expected");
        let hex: String = pcr7.value.iter().map(|b| format!("{b:02x}")).collect();

        let dir = std::env::temp_dir().join(format!(
            "irlume-pcrlock-{}-{nv_index:08x}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let json_path = dir.join("pcrlock.json");
        std::fs::write(
            &json_path,
            format!(
                r#"{{"pcrBank":"sha256","pcrValues":[{{"pcr":7,"values":["{hex}"]}}],"nvIndex":{nv_index}}}"#
            ),
        )
        .unwrap();
        std::env::set_var("IRLUME_PCRLOCK_JSON", &json_path);

        // A leftover index from an aborted run has a different name lineage;
        // drop it before defining ours.
        let nv_handle_t = NvIndexTpmHandle::new(nv_index).unwrap();
        if let Ok(obj) = ctx.tr_from_tpm_public(TpmHandle::NvIndex(nv_handle_t)) {
            let _ = ctx.execute_with_nullauth_session(|ctx| {
                ctx.nv_undefine_space(Provision::Owner, NvIndexHandle::from(obj))
            });
        }

        // Owner-hierarchy NV space, owner read/write, 34 bytes: a 2-byte
        // hash alg id plus the sha256 policy digest, systemd-pcrlock's
        // layout.
        let attrs = NvIndexAttributes::builder()
            .with_owner_write(true)
            .with_owner_read(true)
            .build()
            .unwrap();
        let public = NvPublic::builder()
            .with_nv_index(nv_handle_t)
            .with_index_name_algorithm(HashingAlgorithm::Sha256)
            .with_index_attributes(attrs)
            .with_data_area_size(34)
            .build()
            .unwrap();
        let nv = ctx
            .execute_with_nullauth_session(|ctx| {
                ctx.nv_define_space(Provision::Owner, None, public)
            })
            .expect("nv define");

        // The digest a session holds after PolicyPCR(sel=[7], composite):
        // what the live unseal session presents when PolicyAuthorizeNV
        // compares it against the NV content.
        let composite: [u8; 32] = Sha256::digest(&pcr7.value).into();
        let policy_digest = with_session(&mut ctx, None, SessionType::Trial, |ctx, session| {
            let policy = PolicySession::try_from(session).map_err(tpm_err)?;
            ctx.policy_pcr(
                policy,
                Digest::try_from(composite.to_vec()).map_err(tpm_err)?,
                pcr_selection(&[7])?,
            )
            .map_err(tpm_err)?;
            ctx.policy_get_digest(policy).map_err(tpm_err)
        })
        .expect("trial policy digest");

        let mut content = vec![0x00u8, 0x0B]; // TPM2_ALG_SHA256, big-endian
        content.extend_from_slice(policy_digest.value());
        ctx.execute_with_nullauth_session(|ctx| {
            ctx.nv_write(
                NvAuth::Owner,
                nv,
                MaxNvBuffer::try_from(content).unwrap(),
                0,
            )
        })
        .expect("nv write");

        Self { nv_index, dir }
    }

    /// Rewrite this fixture's existing NV index without changing its Name,
    /// then publish the matching prediction, as make-policy does. Test-only
    /// owner writes; this does not simulate systemd's protected NV update.
    pub(crate) fn reprovision(&self, pcrs: &[u32]) {
        use tss_esapi::structures::MaxNvBuffer;
        let mut ctx = open_context().unwrap();
        let values = read_pcr_values(&mut ctx, pcrs).unwrap();
        let digest = literal_auth_policy(&values).unwrap();
        let nv = nv_index_handle(&mut ctx, self.nv_index).unwrap();
        let mut content = vec![0x00, 0x0b];
        content.extend_from_slice(digest.value());
        ctx.execute_with_nullauth_session(|ctx| {
            ctx.nv_write(
                NvAuth::Owner,
                nv,
                MaxNvBuffer::try_from(content).unwrap(),
                0,
            )
        })
        .unwrap();
        let entries: Vec<_> = values
            .iter()
            .map(|v| {
                let hex: String = v.value.iter().map(|b| format!("{b:02x}")).collect();
                serde_json::json!({"pcr": v.pcr, "values": [hex]})
            })
            .collect();
        std::fs::write(
            self.dir.join("pcrlock.json"),
            serde_json::to_vec(&serde_json::json!({
                "pcrBank": "sha256", "pcrValues": entries, "nvIndex": self.nv_index
            }))
            .unwrap(),
        )
        .unwrap();
    }

    /// Rewrite this fixture's existing NV index and prediction JSON for
    /// arbitrary per-PCR predicted value lists (including > 8 branches).
    pub(crate) fn reprovision_entries(&self, entries: &[(u32, Vec<[u8; 32]>)]) {
        use tss_esapi::structures::MaxNvBuffer;
        let json_entries: Vec<_> = entries
            .iter()
            .map(|(pcr, values)| {
                let hexes: Vec<String> = values
                    .iter()
                    .map(|v| v.iter().map(|b| format!("{b:02x}")).collect())
                    .collect();
                serde_json::json!({"pcr": pcr, "values": hexes})
            })
            .collect();
        let bytes = serde_json::to_vec(&serde_json::json!({
            "pcrBank": "sha256", "pcrValues": json_entries, "nvIndex": self.nv_index
        }))
        .unwrap();
        let plock = parse_pcrlock_json(&bytes, "fixture").expect("parse fixture");
        let super_pcr = build_super_pcr(&plock).expect("super pcr");

        let mut ctx = open_context().unwrap();
        let nv = nv_index_handle(&mut ctx, self.nv_index).unwrap();
        let mut content = vec![0x00, 0x0b];
        content.extend_from_slice(super_pcr.root.value());
        ctx.execute_with_nullauth_session(|ctx| {
            ctx.nv_write(
                NvAuth::Owner,
                nv,
                MaxNvBuffer::try_from(content).unwrap(),
                0,
            )
        })
        .unwrap();
        std::fs::write(self.dir.join("pcrlock.json"), bytes).unwrap();
    }
}

impl Drop for PcrlockFixture {
    fn drop(&mut self) {
        if let Ok(mut ctx) = open_context() {
            if let Ok(nv) = nv_index_handle(&mut ctx, self.nv_index) {
                let _ = ctx.execute_with_nullauth_session(|ctx| {
                    ctx.nv_undefine_space(Provision::Owner, nv)
                });
            }
        }
        std::env::remove_var("IRLUME_PCRLOCK_JSON");
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// Seal to a file, inject a TPM fault out-of-band (tpm2_clear, pcrextend,
// evictcontrol, nvundefine, blob corruption), then assert unseal fails
// GRACEFULLY (Err, not panic/hang/segfault) so the daemon denies and PAM
// falls back to the password. `*_expect_ok` verifies recovery after re-arm.
const FAULT_SECRET: &[u8] = b"irlume-fault-injection-secret!!!";
