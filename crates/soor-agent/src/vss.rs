//! Volume Shadow Copy (Windows): an application-consistent frozen view of
//! the volumes a group reads from.
//!
//! The agent acts as a VSS backup requestor: writers (SQL Server, Exchange,
//! the registry...) are asked to flush and freeze, the volumes are
//! snapshotted, and the group is read from the shadow devices. The
//! snapshots are non-persistent (backup context) and deleted when the read
//! is done; a crashed agent's shadows vanish with its VSS session.
//!
//! `IVssBackupComponents` is a C++ class without a COM interface ID in the
//! SDK, so the `windows` crate has no binding for it: its vtable is
//! declared here, slot by slot in the order of `vsbackup.h`. Only the
//! methods called have real signatures; the others hold their place.
#![allow(unsafe_code, non_snake_case, clippy::upper_case_acronyms)]

use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows::Win32::Storage::FileSystem::GetVolumePathNameW;
use windows::Win32::Storage::Vss::{
    IVssAsync, VSS_BT_COPY, VSS_CTX_BACKUP, VSS_OBJECT_SNAPSHOT_SET, VSS_S_ASYNC_FINISHED,
    VSS_SNAPSHOT_PROP,
};
use windows::Win32::System::Com::{
    COINIT_MULTITHREADED, CoInitializeEx, CoInitializeSecurity, EOAC_DYNAMIC_CLOAKING,
    RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IDENTIFY,
};
use windows_core::{GUID, HRESULT, IUnknown, IUnknown_Vtbl, Interface, PCWSTR};

/// A placeholder slot: never called.
type Slot = HRESULT;

#[windows_core::interface("665c1d5f-c218-414d-a05d-7fef5f9d5c86")]
unsafe trait IVssBackupComponents: IUnknown {
    fn GetWriterComponentsCount(&self) -> Slot; // 1
    fn GetWriterComponents(&self) -> Slot; // 2
    fn InitializeForBackup(&self, xml: *mut core::ffi::c_void) -> HRESULT; // 3
    fn SetBackupState(
        &self,
        select_components: bool,
        bootable_state: bool,
        backup_type: i32,
        partial_files: bool,
    ) -> HRESULT; // 4
    fn InitializeForRestore(&self) -> Slot; // 5
    fn SetRestoreState(&self) -> Slot; // 6
    fn GatherWriterMetadata(&self, out: *mut *mut core::ffi::c_void) -> HRESULT; // 7
    fn GetWriterMetadataCount(&self) -> Slot; // 8
    fn GetWriterMetadata(&self) -> Slot; // 9
    fn FreeWriterMetadata(&self) -> HRESULT; // 10
    fn AddComponent(&self) -> Slot; // 11
    fn PrepareForBackup(&self, out: *mut *mut core::ffi::c_void) -> HRESULT; // 12
    fn AbortBackup(&self) -> HRESULT; // 13
    fn GatherWriterStatus(&self) -> Slot; // 14
    fn GetWriterStatusCount(&self) -> Slot; // 15
    fn FreeWriterStatus(&self) -> Slot; // 16
    fn GetWriterStatus(&self) -> Slot; // 17
    fn SetBackupSucceeded(&self) -> Slot; // 18
    fn SetBackupOptions(&self) -> Slot; // 19
    fn SetSelectedForRestore(&self) -> Slot; // 20
    fn SetRestoreOptions(&self) -> Slot; // 21
    fn SetAdditionalRestores(&self) -> Slot; // 22
    fn SetPreviousBackupStamp(&self) -> Slot; // 23
    fn SaveAsXML(&self) -> Slot; // 24
    fn BackupComplete(&self, out: *mut *mut core::ffi::c_void) -> HRESULT; // 25
    fn AddAlternativeLocationMapping(&self) -> Slot; // 26
    fn AddRestoreSubcomponent(&self) -> Slot; // 27
    fn SetFileRestoreStatus(&self) -> Slot; // 28
    fn AddNewTarget(&self) -> Slot; // 29
    fn SetRangesFilePath(&self) -> Slot; // 30
    fn PreRestore(&self) -> Slot; // 31
    fn PostRestore(&self) -> Slot; // 32
    fn SetContext(&self, context: i32) -> HRESULT; // 33
    fn StartSnapshotSet(&self, set: *mut GUID) -> HRESULT; // 34
    fn AddToSnapshotSet(&self, volume: PCWSTR, provider: GUID, id: *mut GUID) -> HRESULT; // 35
    fn DoSnapshotSet(&self, out: *mut *mut core::ffi::c_void) -> HRESULT; // 36
    fn DeleteSnapshots(
        &self,
        source: GUID,
        source_type: i32,
        force: i32,
        deleted: *mut i32,
        not_deleted: *mut GUID,
    ) -> HRESULT; // 37
    fn ImportSnapshots(&self) -> Slot; // 38
    fn BreakSnapshotSet(&self) -> Slot; // 39
    fn GetSnapshotProperties(&self, id: GUID, prop: *mut VSS_SNAPSHOT_PROP) -> HRESULT; // 40
    fn Query(&self) -> Slot; // 41
    fn IsVolumeSupported(&self) -> Slot; // 42
    fn DisableWriterClasses(&self) -> Slot; // 43
    fn EnableWriterClasses(&self) -> Slot; // 44
    fn DisableWriterInstances(&self) -> Slot; // 45
    fn ExposeSnapshot(&self) -> Slot; // 46
    fn RevertToSnapshot(&self) -> Slot; // 47
    fn QueryRevertStatus(&self) -> Slot; // 48
}

#[link(name = "vssapi")]
unsafe extern "system" {
    fn CreateVssBackupComponentsInternal(out: *mut *mut core::ffi::c_void) -> HRESULT;
    fn VssFreeSnapshotPropertiesInternal(prop: *mut VSS_SNAPSHOT_PROP);
}

fn err(what: &str, hr: HRESULT) -> String {
    // VSS's own codes have no system message: the number says which.
    format!(
        "VSS {what}: {} (0x{:08x})",
        windows_core::Error::from_hresult(hr).message(),
        hr.0
    )
}

/// The process's COM security, as a VSS requester needs it (VSS and its
/// writers call back into the requester); set once, before any other COM
/// call of the process. Too late (already set) is fine.
fn com_security() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: default descriptor and services; identify-level
        // impersonation; no reserved arguments.
        let _ = unsafe {
            CoInitializeSecurity(
                None,
                -1,
                None,
                None,
                RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                RPC_C_IMP_LEVEL_IDENTIFY,
                None,
                EOAC_DYNAMIC_CLOAKING,
                None,
            )
        };
    });
}

/// Waits for a VSS asynchronous operation and checks its outcome.
fn wait(what: &str, raw: *mut core::ffi::c_void) -> Result<(), String> {
    if raw.is_null() {
        return Err(format!("VSS {what}: no operation"));
    }
    // SAFETY: `raw` is an IVssAsync the call above handed over (one
    // reference, now owned by `a`).
    let a = unsafe { IVssAsync::from_raw(raw) };
    // SAFETY: `a` is a live IVssAsync.
    unsafe { a.Wait(u32::MAX) }.map_err(|e| err(what, e.code()))?;
    let mut hr = HRESULT(0);
    // SAFETY: QueryStatus writes the HRESULT; the reserved argument may be
    // null.
    unsafe { a.QueryStatus(&mut hr, std::ptr::null_mut()) }.map_err(|e| err(what, e.code()))?;
    if hr == VSS_S_ASYNC_FINISHED || hr.0 == 0 {
        Ok(())
    } else {
        Err(err(what, hr))
    }
}

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// The root of the volume holding `path` (`C:\`, or a mount point).
pub fn volume_of(path: &Path) -> Option<PathBuf> {
    let w = wide(path.as_os_str());
    let mut buf = vec![0u16; 1024];
    // SAFETY: `w` is NUL-terminated; `buf` is writable for its length.
    unsafe { GetVolumePathNameW(PCWSTR(w.as_ptr()), &mut buf) }.ok()?;
    let end = buf.iter().position(|c| *c == 0)?;
    Some(PathBuf::from(std::ffi::OsString::from_wide(
        buf.get(..end)?,
    )))
}

/// A set of shadow copies, deleted when dropped.
pub struct Shadows {
    comps: IVssBackupComponents,
    set: GUID,
    /// (volume root, shadow device root) for the scanner.
    pub map: Vec<(PathBuf, PathBuf)>,
}

impl Shadows {
    /// Snapshots `volumes` (each a volume root such as `C:\`).
    pub fn create(volumes: &[PathBuf]) -> Result<Self, String> {
        // SAFETY: initialises COM for this thread (multithreaded); a thread
        // already initialised another way returns an error we ignore, since
        // VSS works in either apartment from a requestor.
        let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        com_security();
        crate::winrestore::enable_privileges(&["SeBackupPrivilege"]);
        let mut raw = std::ptr::null_mut();
        // SAFETY: writes one IVssBackupComponents reference on success.
        let hr = unsafe { CreateVssBackupComponentsInternal(&mut raw) };
        if hr.is_err() || raw.is_null() {
            return Err(err(
                "is not available (run as an administrator or in Backup Operators)",
                hr,
            ));
        }
        // SAFETY: `raw` is the reference just created; `comps` owns it.
        let comps = unsafe { IVssBackupComponents::from_raw(raw) };
        let mut s = Self {
            comps,
            set: GUID::zeroed(),
            map: Vec::new(),
        };
        // SAFETY (all calls below): `comps` is live; out-pointers point to
        // locals of the right type; strings are NUL-terminated and outlive
        // each call.
        unsafe {
            s.comps
                .InitializeForBackup(std::ptr::null_mut())
                .ok()
                .map_err(|e| err("initialise", e.code()))?;
            s.comps
                .SetContext(VSS_CTX_BACKUP.0)
                .ok()
                .map_err(|e| err("context", e.code()))?;
            // A copy backup: writers keep their own backup history and logs.
            s.comps
                .SetBackupState(false, false, VSS_BT_COPY.0, false)
                .ok()
                .map_err(|e| err("backup state", e.code()))?;
            let mut a = std::ptr::null_mut();
            s.comps
                .GatherWriterMetadata(&mut a)
                .ok()
                .map_err(|e| err("writer metadata", e.code()))?;
            wait("writer metadata", a)?;
            let _ = s.comps.FreeWriterMetadata();
            let mut set = GUID::zeroed();
            s.comps
                .StartSnapshotSet(&mut set)
                .ok()
                .map_err(|e| err("snapshot set", e.code()))?;
            s.set = set;
            let mut ids = Vec::new();
            for v in volumes {
                let w = wide(v.as_os_str());
                let mut id = GUID::zeroed();
                s.comps
                    .AddToSnapshotSet(PCWSTR(w.as_ptr()), GUID::zeroed(), &mut id)
                    .ok()
                    .map_err(|e| err(&format!("add volume {}", v.display()), e.code()))?;
                ids.push((v.clone(), id));
            }
            let mut a = std::ptr::null_mut();
            s.comps
                .PrepareForBackup(&mut a)
                .ok()
                .map_err(|e| err("prepare", e.code()))?;
            wait("prepare", a)?;
            let mut a = std::ptr::null_mut();
            s.comps
                .DoSnapshotSet(&mut a)
                .ok()
                .map_err(|e| err("snapshot", e.code()))?;
            wait("snapshot", a)?;
            for (v, id) in ids {
                let mut prop = VSS_SNAPSHOT_PROP::default();
                s.comps
                    .GetSnapshotProperties(id, &mut prop)
                    .ok()
                    .map_err(|e| err("snapshot properties", e.code()))?;
                let dev = prop.m_pwszSnapshotDeviceObject;
                let path = if dev.is_null() {
                    None
                } else {
                    let len = (0..).take_while(|&i| *dev.add(i) != 0).count();
                    let os = std::ffi::OsString::from_wide(std::slice::from_raw_parts(dev, len));
                    // `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\`
                    let mut p = PathBuf::from(os);
                    p.push("");
                    Some(p)
                };
                VssFreeSnapshotPropertiesInternal(&mut prop);
                let p = path.ok_or_else(|| "VSS: snapshot without a device".to_owned())?;
                s.map.push((v, p));
            }
        }
        Ok(s)
    }
}

impl Drop for Shadows {
    fn drop(&mut self) {
        // SAFETY: as in `create`; the out-pointers are locals.
        unsafe {
            let mut a = std::ptr::null_mut();
            if self.comps.BackupComplete(&mut a).is_ok()
                && let Err(e) = wait("complete", a)
            {
                tracing::warn!(error = %e, "VSS backup completion");
            }
            if self.set != GUID::zeroed() {
                let mut n = 0i32;
                let mut left = GUID::zeroed();
                let _ = self.comps.DeleteSnapshots(
                    self.set,
                    VSS_OBJECT_SNAPSHOT_SET.0,
                    1,
                    &mut n,
                    &mut left,
                );
            }
        }
    }
}

/// Whether this process runs as an administrator (who may create
/// snapshots; members of Backup Operators may too).
pub fn is_admin() -> bool {
    // SAFETY: takes no arguments and reads this process's token.
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin() }.as_bool()
}

/// The volumes `folders` live on, each once.
pub fn volumes(folders: &[&Path]) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = folders.iter().filter_map(|f| volume_of(f)).collect();
    v.sort();
    v.dedup();
    v
}

/// For tests: whether `IVssBackupComponents` has exactly the 48 slots of
/// `vsbackup.h` after IUnknown's 3.
pub const fn vtable_slots() -> usize {
    (size_of::<IVssBackupComponents_Vtbl>() - size_of::<IUnknown_Vtbl>()) / size_of::<usize>()
}

const _: () = assert!(vtable_slots() == 48);
