//! Pushed updates: when admins push a release and it is this agent's turn
//! (after every DR), the signed binary comes from the DR, is checked
//! against the release key built into this binary, and replaces it. The
//! previous binary is kept for `soor self rollback`.

use std::path::{Path, PathBuf};

use soor_auth::release;
use soor_proto::v1::{GetUpdateReq, UpdateCheckReq};
use tokio_stream::StreamExt;

use crate::Error;
use crate::client::Dr;

/// Exit code after an update: the service manager starts the new binary.
pub const RESTART_EXIT: i32 = 75;
/// Largest binary accepted.
const MAX_BINARY: u64 = 512 * 1024 * 1024;

fn dr_err(dr: &Dr, s: tonic::Status) -> Error {
    Error::Dr {
        addr: dr.address.clone(),
        status: Box::new(s),
    }
}

/// The helper binary next to `exe`, when there is one.
fn helper_of(exe: &Path) -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "soor-helper.exe"
    } else {
        "soor-helper"
    };
    let h = exe.with_file_name(name);
    h.exists().then_some(h)
}

/// Checks for a pushed update of `component` and installs it over `exe`.
/// Returns the version installed, or why nothing was.
async fn one(
    dr: &mut Dr,
    component: &str,
    exe: &Path,
    running: &str,
    staged: &Path,
) -> Result<Result<String, String>, Error> {
    let platform = release::platform();
    let r = dr
        .rpc
        .update_check(UpdateCheckReq {
            component: component.to_owned(),
            platform: platform.clone(),
            version: running.to_owned(),
        })
        .await
        .map_err(|s| dr_err(dr, s))?
        .into_inner();
    // Kept for `soor self rollback`.
    if let Err(e) = release::note_formats(staged, &r.formats) {
        tracing::warn!(error = %e, "could not note the formats setting");
    }
    if r.version.is_empty() {
        return Ok(Err(r.waiting_for));
    }
    let blake3: [u8; 32] = r
        .blake3
        .as_slice()
        .try_into()
        .map_err(|_| Error::Protocol("malformed update hash"))?;
    if r.size > MAX_BINARY {
        return Err(Error::Protocol("update too large"));
    }
    let mut s = dr
        .rpc
        .get_update(GetUpdateReq {
            blake3: blake3.to_vec(),
        })
        .await
        .map_err(|s| dr_err(dr, s))?
        .into_inner();
    let mut bytes = Vec::new();
    while let Some(part) = s.next().await {
        let part = part.map_err(|s| dr_err(dr, s))?;
        if (bytes.len() + part.data.len()) as u64 > r.size {
            return Err(Error::Protocol("update larger than announced"));
        }
        bytes.extend_from_slice(&part.data);
    }
    // Trusted only through the release key: the comment names exactly this
    // component, version, platform and file.
    let signed = release::verify(&bytes, &r.signature, &release::release_keys())
        .map_err(|e| Error::Usage(format!("update refused: {e}")))?;
    let expected = release::update_comment(component, &r.version, &platform, &blake3);
    if signed.trusted_comment != expected || blake3::hash(&bytes).as_bytes() != &blake3 {
        return Err(Error::Usage(
            "update refused: the signature names another release".into(),
        ));
    }
    let exe = exe.to_path_buf();
    let staged = staged.to_path_buf();
    let component = component.to_owned();
    let sig = r.signature.clone();
    let formats = r.formats.clone();
    tokio::task::spawn_blocking(move || {
        if release::can_replace(&exe) {
            release::install(&exe, &bytes, &formats)
        } else {
            // A service may not write its own binary: the privileged start
            // step (`soor self install-staged`) installs it.
            release::stage(&staged, &component, &bytes, &sig)
        }
    })
    .await
    .map_err(|_| Error::Protocol("install task failed"))?
    .map_err(Error::Usage)?;
    Ok(Ok(r.version))
}

/// Where updates wait for the privileged start step.
pub fn staged_dir(state: &Path) -> PathBuf {
    state.join("staged")
}

/// Installs staged updates of the agent and its helper (run as root before
/// the service starts).
pub fn install_staged(state: &Path, exe: &Path) -> Result<Vec<String>, Error> {
    let dir = staged_dir(state);
    let running = env!("CARGO_PKG_VERSION");
    let mut done = Vec::new();
    let helper = exe.with_file_name(if cfg!(windows) {
        "soor-helper.exe"
    } else {
        "soor-helper"
    });
    for (component, target) in [("soor-helper", helper.as_path()), ("soor", exe)] {
        match release::install_staged(&dir, component, target, running) {
            Ok(Some(v)) => done.push(format!("{component} {v}")),
            Ok(None) => {}
            Err(e) => tracing::error!(component, error = %e, "alert: staged update refused"),
        }
    }
    Ok(done)
}

/// Checks for a pushed update and installs it (the helper first, then the
/// agent). `Some(version)` when the agent binary was replaced.
pub async fn check(
    dr: &mut Dr,
    exe: &Path,
    running: &str,
    state: &Path,
) -> Result<Option<String>, Error> {
    let staged = staged_dir(state);
    if let Some(h) = helper_of(exe) {
        match one(dr, "soor-helper", &h, running, &staged).await? {
            Ok(v) => tracing::warn!(version = %v, "helper updated"),
            Err(why) => tracing::debug!(%why, "no helper update"),
        }
    }
    match one(dr, "soor", exe, running, &staged).await? {
        Ok(v) => {
            tracing::warn!(from = running, to = %v, "alert: agent updated; restarting");
            Ok(Some(v))
        }
        Err(why) => {
            tracing::debug!(%why, "no update");
            Ok(None)
        }
    }
}

/// Puts the previous binaries back, unless new formats were switched on
/// since they were replaced (`formats`: the `cluster.formats` setting now).
pub fn rollback(exe: &Path, formats: &str) -> Result<(), Error> {
    let helper = helper_of(exe).filter(|h| {
        let mut prev = h.as_os_str().to_owned();
        prev.push(".prev");
        Path::new(&prev).exists()
    });
    // Both checked before either is touched.
    release::may_roll_back(exe, formats).map_err(Error::Usage)?;
    if let Some(h) = &helper {
        release::may_roll_back(h, formats).map_err(Error::Usage)?;
    }
    release::rollback(exe, formats).map_err(Error::Usage)?;
    if let Some(h) = &helper {
        release::rollback(h, formats).map_err(Error::Usage)?;
    }
    Ok(())
}

/// The `cluster.formats` setting: asked of a DR when one answers, else as
/// last seen; the second value says which.
pub fn current_formats(cfg: &crate::config::Config) -> (String, bool) {
    let staged = staged_dir(&cfg.state_dir.value);
    let asked = (|| {
        let state = crate::state::StateDir::open(&cfg.state_dir.value).ok()?;
        let id = crate::client::Identity::load(cfg, &state).ok()?;
        let rt = tokio::runtime::Runtime::new().ok()?;
        rt.block_on(async {
            let mut dr = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                Dr::connect_first(&cfg.drs, &id),
            )
            .await
            .ok()?
            .ok()?;
            let r = dr
                .rpc
                .update_check(UpdateCheckReq {
                    component: "soor".into(),
                    platform: release::platform(),
                    version: env!("CARGO_PKG_VERSION").into(),
                })
                .await
                .ok()?
                .into_inner();
            Some(r.formats)
        })
    })();
    match asked {
        Some(f) => {
            let _ = release::note_formats(&staged, &f);
            (f, true)
        }
        None => (release::seen_formats(&staged), false),
    }
}
