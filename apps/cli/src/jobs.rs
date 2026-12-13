//! Private operator queue. No public compute admission or registry publication keys.
use crate::{Failure, invalid, io_error, private_state as fs, read, replay};
use std::{
    fs::{self as stdfs, File},
    io::Read,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use unimatrix_core::{
    jobs::{Event, JobRequest, Journal, LeaseToken, MAX_JOB, State},
    *,
};
const MAX_REPORT: usize = 1024 * 1024;
fn now() -> Result<u64, Failure> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("invalid_queue_clock"))?
        .as_secs())
}
fn json<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, Failure> {
    serde_json::to_vec(v).map_err(|_| invalid("invalid_queue_record"))
}
fn root(directory: &str) -> Result<&Path, Failure> {
    let p = Path::new(directory);
    fs::directory(p)?;
    fs::directory(&p.join("jobs"))?;
    fs::directory(&p.join("staging"))?;
    Ok(p)
}
fn job(root: &Path, id: EvidenceId) -> Result<PathBuf, Failure> {
    let p = root.join("jobs").join(id.object_id().filename());
    fs::directory(&p)?;
    Ok(p)
}
fn verify_result(dir: &Path, journal: &Journal) -> Result<(), Failure> {
    if let State::Recorded { attempt, report } = journal.state() {
        let bytes = fs::read(
            &dir.join("reports").join(report.object_id().filename()),
            MAX_REPORT,
        )?;
        if EvidenceId::of(&bytes)? != *report {
            return Err(invalid("job_report_digest_mismatch"));
        }
        let result: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| invalid("invalid_job_report"))?;
        if result["job"] != journal.request().id().to_string()
            || result["attempt"] != *attempt
            || result["expected"]
                != serde_json::to_value(journal.request().expected())
                    .map_err(|_| invalid("invalid_job_report"))?
        {
            return Err(invalid("job_report_binding_mismatch"));
        }
    }
    Ok(())
}
fn load(dir: &Path, id: EvidenceId) -> Result<Journal, Failure> {
    let mut j = Journal::from_json(&fs::read(&dir.join("journal.json"), MAX_JOB)?)?;
    if j.request().id() != id {
        return Err(invalid("job_identity_mismatch"));
    }
    let pending = dir.join("journal.pending");
    if pending.try_exists().map_err(io_error)? {
        let candidate = Journal::from_json(&fs::read(&pending, MAX_JOB)?)?;
        if !candidate.extends_one(&j) {
            return Err(invalid("invalid_pending_job_transition"));
        }
        verify_result(dir, &candidate)?;
        stdfs::rename(pending, dir.join("journal.json")).map_err(io_error)?;
        fs::sync(dir)?;
        j = candidate;
    }
    verify_result(dir, &j)?;
    Ok(j)
}
fn save(dir: &Path, journal: &Journal) -> Result<(), Failure> {
    let pending = dir.join("journal.pending");
    fs::write_new(&pending, &journal.encode()?)?;
    stdfs::rename(pending, dir.join("journal.json")).map_err(io_error)?;
    fs::sync(dir)
}
fn view(j: &Journal, operation: &str) -> String {
    let (state, attempt, until, report) = match *j.state() {
        State::Queued => ("queued", None, None, None),
        State::Leased { attempt, until, .. } => ("leased", Some(attempt), Some(until), None),
        State::Recorded { attempt, report } => ("recorded", Some(attempt), None, Some(report)),
        State::Cancelled => ("cancelled", None, None, None),
    };
    serde_json::json!({"schema":"unimatrix.job-status.v1","operation":operation,"job":j.request().id(),"state":state,"attempt":attempt,"lease_until":until,"report":report,"execution":"not_performed","mathematical":"not_evaluated","scope":"operational journal; recorded result is a stored claim"}).to_string()
}
pub fn init(directory: &str) -> Result<String, Failure> {
    let p = Path::new(directory);
    fs::create_dir(p)?;
    fs::create_dir(&p.join("jobs"))?;
    fs::create_dir(&p.join("staging"))?;
    fs::write_new(&p.join("lock"), b"")?;
    for i in 0..4 {
        fs::write_new(&p.join(format!("worker-{i}.lock")), b"")?;
    }
    fs::sync(p)?;
    Ok("{\"queue\":\"initialised_private\",\"max_jobs\":128,\"max_workers\":4,\"execution\":\"not_performed\"}".into())
}
pub fn submit(directory: &str, bundle_path: &str, request_path: &str) -> Result<String, Failure> {
    let root = root(directory)?;
    let _lock = fs::lock(&root.join("lock"))?;
    let request = JobRequest::from_json(&read(Path::new(request_path), MAX_JOB)?)?;
    let bytes = read(Path::new(bundle_path), MAX_BUNDLE)?;
    let bundle = IntegrityChecked::decode(&bytes, Some(request.expected().package))?;
    bundle.bind_check_inputs(request.expected())?;
    let id = request.id();
    let destination = root.join("jobs").join(id.object_id().filename());
    if destination.try_exists().map_err(io_error)? {
        let _lock = fs::lock(&destination.join("lock"))?;
        return Ok(view(&load(&destination, id)?, "existing_job"));
    }
    let mut count = 0;
    for entry in stdfs::read_dir(root.join("jobs")).map_err(io_error)? {
        fs::directory(&entry.map_err(io_error)?.path())?;
        count += 1;
        if count >= 128 {
            return Err(invalid("job_count_limit"));
        }
    }
    let mut staging_count = 0;
    for entry in stdfs::read_dir(root.join("staging")).map_err(io_error)? {
        fs::directory(&entry.map_err(io_error)?.path())?;
        staging_count += 1;
        if staging_count >= 16 {
            return Err(invalid("job_staging_limit"));
        }
    }
    let pending = root.join("staging").join(id.object_id().filename());
    fs::create_dir(&pending)?;
    fs::create_dir(&pending.join("reports"))?;
    fs::write_new(&pending.join("lock"), b"")?;
    fs::write_new(&pending.join("bundle"), &bytes)?;
    fs::write_new(&pending.join("request.json"), &json(&request.expected())?)?;
    let journal = Journal::new(request);
    fs::write_new(&pending.join("journal.json"), &journal.encode()?)?;
    fs::sync(&pending)?;
    stdfs::rename(pending, &destination).map_err(io_error)?;
    fs::sync(&root.join("jobs"))?;
    fs::sync(&root.join("staging"))?;
    Ok(view(&journal, "job_submitted"))
}
pub fn status(directory: &str, id: &str) -> Result<String, Failure> {
    let id: EvidenceId = id.parse()?;
    let dir = job(root(directory)?, id)?;
    let _lock = fs::lock(&dir.join("lock"))?;
    Ok(view(&load(&dir, id)?, "journal_revalidated"))
}
pub fn cancel(directory: &str, id: &str) -> Result<String, Failure> {
    let id: EvidenceId = id.parse()?;
    let dir = job(root(directory)?, id)?;
    let _lock = fs::lock(&dir.join("lock"))?;
    let next = load(&dir, id)?.append(Event::Cancel { at: now()? })?;
    save(&dir, &next)?;
    Ok(serde_json::json!({"job":id,"state":"cancelled","active_execution":"may_continue_until_supervisor_deadline","mathematical":"not_evaluated"}).to_string())
}
pub fn work(
    directory: &str,
    id: &str,
    installation: &str,
    sandbox: &str,
    sandbox_digest: &str,
) -> Result<String, Failure> {
    let id: EvidenceId = id.parse()?;
    let root = root(directory)?;
    let dir = job(root, id)?;
    let mut slot = None;
    for i in 0..4 {
        match fs::lock(&root.join(format!("worker-{i}.lock"))) {
            Ok(lock) => {
                slot = Some(lock);
                break;
            }
            Err(e) if e.code == "state_busy" => (),
            Err(e) => return Err(e),
        }
    }
    let _slot = slot.ok_or(invalid("worker_capacity_exhausted"))?;
    let (token, attempt, expected) = {
        let _lock = fs::lock(&dir.join("lock"))?;
        let current = load(&dir, id)?;
        if matches!(current.state(), State::Recorded { .. }) {
            return Ok(view(&current, "returned_recorded_result"));
        }
        let mut bytes = [0u8; 32];
        File::open("/dev/urandom")
            .map_err(io_error)?
            .read_exact(&mut bytes)
            .map_err(io_error)?;
        let token = LeaseToken::from_bytes(bytes)?;
        let next = current.append(Event::Claim { at: now()?, token })?;
        let attempt = match next.state() {
            State::Leased { attempt, .. } => *attempt,
            _ => return Err(invalid("invalid_claim_transition")),
        };
        let expected = next.request().expected();
        save(&dir, &next)?;
        (token, attempt, expected)
    };
    let bundle = fs::read(&dir.join("bundle"), MAX_BUNDLE)?;
    IntegrityChecked::decode(&bundle, Some(expected.package))?.bind_check_inputs(expected)?;
    let request =
        ExpectedCheckInputs::from_json(&fs::read(&dir.join("request.json"), MAX_CHECK_REQUEST)?)?;
    if request != expected {
        return Err(invalid("job_request_substitution"));
    }
    let evidence = dir.join(format!("attempt-{attempt}"));
    let text = |p: &Path| {
        p.to_str()
            .map(String::from)
            .ok_or(invalid("non_utf8_queue_path"))
    };
    let (result, exit, execution) = match replay::verify(
        &text(&dir.join("bundle"))?,
        &text(&dir.join("request.json"))?,
        installation,
        sandbox,
        sandbox_digest,
        &text(&evidence)?,
    ) {
        Ok(completed) => {
            let (output, exit) = completed.into_output();
            (
                serde_json::from_str::<serde_json::Value>(&output)
                    .map_err(|_| invalid("invalid_worker_report"))?,
                exit,
                "fresh_native_replay",
            )
        }
        Err(failure) => (
            serde_json::json!({"error":failure.code,"mathematical":"not_evaluated"}),
            failure.exit,
            "no_completed_replay",
        ),
    };
    let bytes = json(
        &serde_json::json!({"attempt":attempt,"execution":execution,"expected":expected,"job":id,"native_exit":exit,"report":result,"schema":"unimatrix.job-result.v1"}),
    )?;
    if bytes.len() > MAX_REPORT {
        return Err(invalid("job_report_limit"));
    }
    let report = EvidenceId::of(&bytes)?;
    fs::write_new(
        &dir.join("reports").join(report.object_id().filename()),
        &bytes,
    )?;
    fs::sync(&dir.join("reports"))?;
    let _lock = fs::lock(&dir.join("lock"))?;
    let next = load(&dir, id)?.append(Event::Record {
        at: now()?,
        token,
        attempt,
        report,
    })?;
    save(&dir, &next)?;
    Ok(serde_json::json!({"job":id,"state":"recorded","attempt":attempt,"report":report,"execution":execution,"native_exit":exit,"mathematical":"inspect_scoped_native_report","publication":"not_performed"}).to_string())
}
