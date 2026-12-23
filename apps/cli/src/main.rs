#![forbid(unsafe_code)]
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};
use unimatrix_core::*;
mod contribution;
#[cfg(all(test, target_os = "linux"))]
mod cursor_rehearsal;
mod disclosure;
#[cfg(target_os = "linux")]
mod durable_log;
#[cfg(target_os = "linux")]
mod durable_witness;
mod identity;
#[cfg(target_os = "linux")]
mod jobs;
mod log;
#[cfg(target_os = "linux")]
mod mirror;
mod policy;
#[cfg(target_os = "linux")]
mod private_state;
mod publication;
mod release;
mod replay;
mod retrieval;
mod signatures;
mod store;
mod toolchain;
mod transparency;

struct Failure {
    code: &'static str,
    exit: u8,
}
impl From<unimatrix_core::Error> for Failure {
    fn from(e: unimatrix_core::Error) -> Self {
        Self {
            code: e.code(),
            exit: 2,
        }
    }
}
fn invalid(code: &'static str) -> Failure {
    Failure { code, exit: 2 }
}
fn io_error(_: std::io::Error) -> Failure {
    Failure {
        code: "local_io",
        exit: 4,
    }
}
fn read(path: &Path, limit: usize) -> Result<Vec<u8>, Failure> {
    if !fs::symlink_metadata(path)
        .map_err(io_error)?
        .file_type()
        .is_file()
    {
        return Err(invalid("nonregular_file"));
    }
    let file = File::open(path).map_err(io_error)?;
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return Err(invalid("file_limit"));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() > limit {
        return Err(invalid("file_limit"));
    }
    Ok(bytes)
}
fn pack(
    profile: BundleProfile,
    manifest_path: &str,
    directory: &str,
    output: &str,
) -> Result<String, Failure> {
    let manifest = Manifest::from_json(&read(Path::new(manifest_path), MAX_MANIFEST)?)?;
    let mut pending = manifest.references();
    let mut objects = BTreeMap::new();
    let mut total = 0usize;
    while let Some(id) = pending.pop() {
        if objects.contains_key(&id) {
            continue;
        }
        if objects.len() >= MAX_OBJECTS {
            return Err(invalid("object_count_limit"));
        }
        let bytes = read(
            &Path::new(directory).join(id.filename()),
            profile.object_limit(),
        )?;
        total = total
            .checked_add(bytes.len())
            .ok_or(invalid("bundle_limit"))?;
        if total > MAX_BUNDLE {
            return Err(invalid("bundle_limit"));
        }
        let object = Object::new_with_profile(profile, id.kind(), bytes)?;
        if object.id() != id {
            return Err(invalid("object_digest_mismatch"));
        }
        if id.kind() == Kind::Package {
            pending.extend(Manifest::from_canonical(object.bytes())?.references());
        }
        objects.insert(id, object);
    }
    let bundle = IntegrityChecked::from_objects_with_profile(
        profile,
        manifest,
        objects.into_values().collect(),
    )?;
    let encoded = bundle.encode()?;
    // Never unlink on failure: another process may have replaced the path.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .map_err(io_error)?;
    file.write_all(&encoded).map_err(io_error)?;
    file.sync_all().map_err(io_error)?;
    Ok(bundle.id().to_string())
}
fn report(path: &str, expected: Option<PackageId>, require_math: bool) -> Result<String, Failure> {
    let bundle = IntegrityChecked::decode(&read(Path::new(path), MAX_BUNDLE)?, expected)?;
    if require_math {
        return Err(Failure {
            code: "checker_unavailable",
            exit: 3,
        });
    }
    Ok(serde_json::json!({
        "package": bundle.id().to_string(), "expected_identity_checked": expected.is_some(),
        "bundle_profile": bundle.profile().number(),
        "results": {"integrity":"passed", "mathematical":"not_evaluated", "specification":"not_evaluated",
                    "implementation":"not_evaluated", "empirical":"not_evaluated"}
    }).to_string())
}
fn prepare_check(path: &str, request: &str) -> Result<String, Failure> {
    let expected = ExpectedCheckInputs::from_json(&read(Path::new(request), MAX_CHECK_REQUEST)?)?;
    let bundle =
        IntegrityChecked::decode(&read(Path::new(path), MAX_BUNDLE)?, Some(expected.package))?;
    let inputs = bundle.bind_check_inputs(expected)?;
    let plan = LeanExportPlan::prepare(&inputs)?;
    let configuration: serde_json::Value = serde_json::from_str(plan.comparator_configuration())
        .map_err(|_| invalid("invalid_lean_policy"))?;
    Ok(serde_json::json!({"schema":"unimatrix.lean-export-preflight.v1", "expected":plan.expected(),
        "comparator_configuration":configuration, "execution":"not_performed",
        "results":{"integrity":"passed","mathematical":"not_evaluated", "specification":"not_evaluated",
        "implementation":"not_evaluated","empirical":"not_evaluated"}}).to_string())
}
fn check_toolchain(path: &str, request: &str, installation: &str) -> Result<String, Failure> {
    let expected = ExpectedCheckInputs::from_json(&read(Path::new(request), MAX_CHECK_REQUEST)?)?;
    let bundle =
        IntegrityChecked::decode(&read(Path::new(path), MAX_BUNDLE)?, Some(expected.package))?;
    let inputs = bundle.bind_check_inputs(expected)?;
    let _plan = LeanExportPlan::prepare(&inputs)?;
    let requirement = LeanToolchainRequirement::from_inputs(&inputs)?;
    let actual = toolchain::digest(Path::new(installation))?;
    if actual != requirement.tree_sha256() {
        return Err(invalid("toolchain_tree_mismatch"));
    }
    Ok(serde_json::json!({"schema":"unimatrix.toolchain-installation.v1", "expected":expected,
        "installation":"snapshot_matched", "tree_sha256":actual, "execution":"not_performed",
        "results":{"integrity":"passed","mathematical":"not_evaluated","specification":"not_evaluated",
        "implementation":"not_evaluated","empirical":"not_evaluated"},
        "limitations":["operator-controlled quiescent installation required", "not an immutable execution handle", "archive extraction provenance not established by snapshot matching"]}).to_string())
}
fn run_simple(args: &[String]) -> Result<String, Failure> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    if let [
        "verify-derivation",
        "--offline",
        "--expect",
        pin,
        "--now",
        epoch,
        provenance @ ..,
    ] = a.as_slice()
    {
        let signature = match provenance {
            [] => "not_evaluated",
            ["--public-key", key, "--signature", sig] => {
                unimatrix_attestation::derivation::verify_pin(pin, key, sig)?;
                "passed"
            }
            _ => return Err(invalid("invalid_arguments")),
        };
        let now = epoch.parse::<u32>().map_err(|_| invalid("invalid_epoch"))?;
        if now == 0 || now.to_string() != *epoch {
            return Err(invalid("invalid_epoch"));
        }
        let mut bytes = Vec::new();
        std::io::stdin()
            .lock()
            .take(derivation::MAX_ENVELOPE as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(io_error)?;
        let report = derivation::verify(&bytes, pin, now)?;
        let mut output = serde_json::to_value(report).map_err(|_| invalid("invalid_report"))?;
        output["provenance_signature"] = signature.into();
        return Ok(output.to_string());
    }
    if a.first() == Some(&"fetch") {
        return retrieval::run(&a);
    }
    if a.first() == Some(&"log") && a.get(1) != Some(&"state") {
        return log::run(&a);
    }
    if a.first() == Some(&"transparency") {
        return transparency::run(&a);
    }
    if matches!(a.first(), Some(&"store" | &"pin" | &"pull" | &"export")) {
        return store::run(&a);
    }
    match a.as_slice() {
        #[cfg(target_os = "linux")]
        ["mirror","init",directory,"--subscription",plan] => mirror::init(directory,plan,false),
        #[cfg(target_os = "linux")]
        ["mirror","init",directory,"--subscription",plan,"--allow-loopback-http"] => mirror::init(directory,plan,true),
        #[cfg(target_os = "linux")]
        ["mirror","anchor",directory,"--pins",pins,"--checkpoint",checkpoint] => mirror::feed::run(directory,pins,mirror::feed::Action::Anchor(checkpoint)),
        #[cfg(target_os = "linux")]
        ["mirror","advance",directory,"--pins",pins,"--from",from,"--target",target,"--controls",controls] => mirror::feed::run(directory,pins,mirror::feed::Action::Advance(from,target,controls)),
        #[cfg(target_os = "linux")]
        ["mirror","check",directory,"--pins",pins,"--expect",expected] => mirror::feed::run(directory,pins,mirror::feed::Action::Check(expected)),
        #[cfg(target_os = "linux")]
        ["mirror","sync",directory] => mirror::sync(directory),
        #[cfg(target_os = "linux")]
        ["mirror","status",directory] => mirror::status(directory),
        #[cfg(target_os = "linux")]
        ["mirror","export",directory,id,"--output",output] => mirror::export(directory,id,output),
        #[cfg(target_os = "linux")]
        ["log","state","init",directory,"--log",log] => durable_log::init(directory,log),
        #[cfg(target_os = "linux")]
        ["log","state","status",directory] => durable_log::status(directory),
        #[cfg(target_os = "linux")]
        ["log","state","append",directory,"--expect-root",root,"--expect-size",size,"--entry",entry] => durable_log::append(directory,root,size,entry),
        #[cfg(target_os = "linux")]
        ["log","state","export",directory,"--output",output] => durable_log::export(directory,output),
        #[cfg(target_os = "linux")]
        ["jobs","init",directory] => jobs::init(directory),
        #[cfg(target_os = "linux")]
        ["jobs","submit",directory,"--bundle",bundle,"--request",request] => jobs::submit(directory,bundle,request),
        #[cfg(target_os = "linux")]
        ["jobs","status",directory,id] => jobs::status(directory,id),
        #[cfg(target_os = "linux")]
        ["jobs","cancel",directory,id] => jobs::cancel(directory,id),
        #[cfg(target_os = "linux")]
        ["jobs","work",directory,id,"--installation",installation,"--sandbox",sandbox,"--sandbox-sha256",digest] => jobs::work(directory,id,installation,sandbox,digest),
        #[cfg(target_os = "linux")]
        ["witness","state","init",directory,"--log",log,"--registry-key",registry,"--witness-key",witness,"--checkpoint",initial] => durable_witness::init(directory,log,registry,witness,initial),
        #[cfg(target_os = "linux")]
        ["witness","state","status",directory] => durable_witness::status(directory),
        #[cfg(target_os = "linux")]
        ["witness","state","advance",directory,"--checkpoint",next,"--proof",proof,"--key",key,"--output",output] => durable_witness::advance(directory,next,proof,key,output),
        ["publication","policy",path] => publication::inspect_policy(path),
        ["publication","sign",intent,"--key",key,"--output",output] => publication::sign_intent(intent,key,output),
        ["publication","check","--offline",bundle,"--expect",expected,"--review",review,"--intent",intent,"--public-key",key,"--policy",policy,"--at",at] => publication::check(bundle,expected,review,intent,key,policy,at),
        ["release","sign",manifest,"--key",key,"--output",output] => release::sign(manifest,key,output),
        ["release","verify",envelope,"--source",source,"--version",version,"--public-key",key,"--directory",directory] => release::verify(envelope,source,version,key,directory),
        ["witness","checkpoint","--request",request,"--key",key,"--output",output] => signatures::witness_checkpoint(request,key,output),
        ["witness","verify",envelope,"--request",request,"--public-key",key] => signatures::verify_witness(envelope,request,key),
        ["checkpoint","sign",payload,"--key",key,"--output",output] => signatures::sign_checkpoint(payload,key,output),
        ["checkpoint","verify",envelope,"--log",log,"--public-key",key] => signatures::verify_checkpoint(envelope,log,key),
        ["node","init","--directory",directory] => identity::init(directory),
        ["fork","--offline",path,"--expect",expected,"--name",name,"--output",output] => contribution::fork(path,expected,name,output),
        ["evidence","add","--offline",path,"--expect",expected,"--subject",subject,"--file",source,"--output",output] => contribution::evidence(path,expected,subject,source,output),
        ["lineage","--offline",path,"--expect",expected] => contribution::lineage(path,expected),
        ["sign-report",report,"--request",request,"--key",key,"--output",output] => signatures::sign(report,request,key,output),
        ["disclosure","inventory","--offline",bundle,"--expect",expected,"--output",output] => disclosure::inventory(bundle,expected,output),
        ["verify-report",envelope,"--request",request,"--public-key",key] => signatures::verify(envelope,request,key),
        ["export-public-key",key,"--output",output] => signatures::public_key(key,output),
        ["id", kind, path] => Ok(ObjectId::of(kind.parse()?, &read(Path::new(path), MAX_OBJECT)?)?.to_string()),
        ["id", "--profile", "2", kind, path] => Ok(ObjectId::of_with_profile(BundleProfile::ProofTerms, kind.parse()?, &read(Path::new(path), MAX_PROOF_TERM_OBJECT)?)?.to_string()),
        ["pack", manifest, directory, output] => pack(BundleProfile::Compact, manifest, directory, output),
        ["pack", "--profile", "2", manifest, directory, output] => pack(BundleProfile::ProofTerms, manifest, directory, output),
        ["prepare-check", "--offline", path, "--request", request] => prepare_check(path, request),
        ["check-toolchain", "--offline", path, "--request", request, "--installation", installation] => check_toolchain(path, request, installation),
        ["inspect", path] => report(path, None, false),
        ["verify", "--offline", path, "--expect", id] => report(path, Some(id.parse()?), false),
        ["verify", "--offline", path, "--expect", id, "--require-mathematical"] => report(path, Some(id.parse()?), true),
        ["--help"] => Ok("unimatrix verify-derivation --offline --expect SHA256 --now EPOCH [--public-key HEX --signature HEX] < envelope.json\nunimatrix mirror init DIRECTORY --subscription FILE [--allow-loopback-http]\nunimatrix mirror anchor DIRECTORY --pins FILE --checkpoint FILE\nunimatrix mirror advance DIRECTORY --pins FILE --from ID --target ID --controls DIRECTORY\nunimatrix mirror check DIRECTORY --pins FILE --expect ID\nunimatrix mirror sync DIRECTORY\nunimatrix mirror status DIRECTORY\nunimatrix mirror export DIRECTORY PACKAGE_ID --output NEW_BUNDLE\nunimatrix log state init DIRECTORY --log LOG_ID\nunimatrix log state status DIRECTORY\nunimatrix log state append DIRECTORY --expect-root HASH --expect-size N --entry FILE\nunimatrix log state export DIRECTORY --output NEW_SNAPSHOT\nunimatrix jobs init DIRECTORY\nunimatrix jobs submit DIRECTORY --bundle BUNDLE --request JOB_REQUEST\nunimatrix jobs status DIRECTORY JOB_ID\nunimatrix jobs cancel DIRECTORY JOB_ID\nunimatrix jobs work DIRECTORY JOB_ID --installation DIRECTORY --sandbox BWRAP --sandbox-sha256 SHA256\nunimatrix witness state init DIRECTORY --log LOG_ID --registry-key KEY_FILE --witness-key KEY_FILE --checkpoint ENVELOPE\nunimatrix witness state status DIRECTORY\nunimatrix witness state advance DIRECTORY --checkpoint ENVELOPE --proof PATH_JSON --key SEED_FILE --output NEW_ENVELOPE\nunimatrix publication policy POLICY_JSON\nunimatrix publication sign INTENT_JSON --key SEED_FILE --output NEW_ENVELOPE\nunimatrix publication check --offline BUNDLE --expect PACKAGE_ID --review REVIEW_JSON --intent ENVELOPE --public-key KEY_FILE --policy POLICY_JSON --at UNIX_SECONDS\nunimatrix release sign MANIFEST --key SEED_FILE --output NEW_ENVELOPE\nunimatrix release verify ENVELOPE --source COMMIT --version VERSION --public-key KEY_FILE --directory ASSETS\nunimatrix fetch PACKAGE_ID --url HTTPS_URL --output NEW_BUNDLE [--allow-loopback-http]\nunimatrix id [--profile 2] KIND FILE\nunimatrix pack [--profile 2] MANIFEST OBJECT_DIRECTORY OUTPUT\nunimatrix inspect BUNDLE\nunimatrix verify --offline BUNDLE --expect PACKAGE_ID [--require-mathematical]\nunimatrix prepare-check --offline BUNDLE --request REQUEST_JSON\nunimatrix check-toolchain --offline BUNDLE --request REQUEST_JSON --installation DIRECTORY\nunimatrix verify-lean --offline BUNDLE --request REQUEST_JSON --installation DIRECTORY --sandbox BWRAP --sandbox-sha256 DIGEST --evidence-directory NEW_DIRECTORY\nunimatrix sign-report REPORT --request REQUEST_JSON --key SEED_FILE --output NEW_ENVELOPE\nunimatrix verify-report ENVELOPE --request REQUEST_JSON --public-key PUBLIC_KEY_FILE\nunimatrix export-public-key SEED_FILE --output NEW_PUBLIC_KEY_FILE\nunimatrix fork --offline BUNDLE --expect PACKAGE_ID --name NAME --output NEW_BUNDLE\nunimatrix evidence add --offline BUNDLE --expect PACKAGE_ID --subject SUBJECT_ID --file FILE --output NEW_BUNDLE\nunimatrix lineage --offline BUNDLE --expect PACKAGE_ID\nunimatrix store init DIRECTORY\nunimatrix pin --offline BUNDLE --expect PACKAGE_ID --store DIRECTORY\nunimatrix pull PACKAGE_ID --store DIRECTORY --output NEW_BUNDLE\nunimatrix export PACKAGE_ID --store DIRECTORY --output NEW_BUNDLE\nunimatrix node init --directory NEW_DIRECTORY\nunimatrix policy evaluate --request REQUEST --policy POLICY --reports REPORTS --at UNIX_SECONDS\nunimatrix reports inspect --request REQUEST --reports REPORTS\nunimatrix disclosure inventory --offline BUNDLE --expect PACKAGE_ID --output NEW_REVIEW\nunimatrix disclosure check --offline BUNDLE --expect PACKAGE_ID --review REVIEW\nunimatrix transparency inclusion --leaf FILE --index N --size N --root HASH --path PATH_JSON\nunimatrix transparency consistency --first-size N --second-size N --first-root HASH --second-root HASH --path PATH_JSON\nunimatrix checkpoint sign PAYLOAD --key SEED_FILE --output NEW_ENVELOPE\nunimatrix checkpoint verify ENVELOPE --log LOG_ID --public-key KEY_FILE\nunimatrix witness checkpoint --request REQUEST --key SEED_FILE --output NEW_ENVELOPE\nunimatrix witness verify ENVELOPE --request REQUEST --public-key KEY_FILE\nunimatrix log init --log LOG_ID --output NEW_SNAPSHOT\nunimatrix log append SNAPSHOT --expect-root HASH --expect-size N --entry FILE --output NEW_SNAPSHOT\nunimatrix log inspect SNAPSHOT\nunimatrix log checkpoint SNAPSHOT --output NEW_CHECKPOINT_JSON\nunimatrix log inclusion SNAPSHOT --index N --output NEW_PATH_JSON\nunimatrix log consistency SNAPSHOT --first-size N --output NEW_PATH_JSON\nNative replay requires an explicitly approved Linux supervisor and tools. Signatures authenticate claims, not mathematical truth.".into()),
        _ => Err(invalid("invalid_arguments")),
    }
}
fn run(args: &[String]) -> Result<(String, u8), Failure> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    if let [
        "reports",
        "inspect",
        "--request",
        request,
        "--reports",
        reports,
    ] = a.as_slice()
    {
        return policy::inspect(request, reports);
    }
    if let [
        "disclosure",
        "check",
        "--offline",
        bundle,
        "--expect",
        expected,
        "--review",
        review,
    ] = a.as_slice()
    {
        return disclosure::check(bundle, expected, review);
    }
    if let [
        "policy",
        "evaluate",
        "--request",
        request,
        "--policy",
        policy,
        "--reports",
        reports,
        "--at",
        at,
    ] = a.as_slice()
    {
        return policy::evaluate(request, policy, reports, at);
    }
    if let [
        "verify-lean",
        "--offline",
        bundle,
        "--request",
        request,
        "--installation",
        installation,
        "--sandbox",
        sandbox,
        "--sandbox-sha256",
        digest,
        "--evidence-directory",
        evidence,
    ] = a.as_slice()
    {
        return replay::verify(bundle, request, installation, sandbox, digest, evidence)
            .map(|r| r.into_output());
    }
    run_simple(args).map(|s| (s, 0))
}
fn main() -> std::process::ExitCode {
    let args: Result<Vec<_>, _> = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string())
        .collect();
    let result = args
        .map_err(|_| invalid("invalid_arguments"))
        .and_then(|a| run(&a));
    match result {
        Ok((output, exit)) => match writeln!(std::io::stdout().lock(), "{output}") {
            Ok(()) => std::process::ExitCode::from(exit),
            Err(_) => std::process::ExitCode::from(4),
        },
        Err(e) => {
            let _ = writeln!(
                std::io::stderr().lock(),
                "{}",
                serde_json::json!({"error": e.code})
            );
            std::process::ExitCode::from(e.exit)
        }
    }
}
