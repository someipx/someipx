//! Shared C data layout, callback signatures and error constants.
#![cfg_attr(not(unix), allow(dead_code))]
use super::application::{SxResponse, SxServiceToken};
use std::ffi::c_void;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SxServiceId {
    pub service_id: u16,
    pub instance_id: u16,
    pub major: u8,
    pub minor: u32,
}

#[repr(C)]
pub struct SxServiceMatch {
    pub service_id: u16,
    pub instance_id: u16,
    pub major: u8,
    pub instance_is_any: u8,
    pub minor_match: u32,
    pub minor: u32,
    pub domain: *const u8,
    pub domain_len: usize,
}

#[repr(C)]
pub struct SxRequestContext {
    pub daemon_boot: u64,
    pub trace_id: u64,
    pub deadline_unix_ms: u64,
    pub origin_kind: u8,
    pub transport: u8,
    pub client_id: u16,
    pub session_id: u64,
    pub caller: *const u8,
    pub caller_len: usize,
    pub peer: *const u8,
    pub peer_len: usize,
}

#[repr(C)]
pub struct SxE2eStatus {
    pub profile: u32,
    pub state: u32,
}

#[repr(C)]
pub struct SxAppRequest {
    pub e2e: SxE2eStatus,
    pub service: SxServiceId,
    pub method: u16,
    pub data: *const u8,
    pub len: usize,
    pub context: SxRequestContext,
}

#[repr(C)]
pub struct SxAppResult {
    pub e2e: SxE2eStatus,
    pub request_id: u64,
    pub context: u64,
    pub kind: u32,
    pub response_kind: u32,
    pub return_code: u32,
    pub error: i32,
    pub data: *const u8,
    pub len: usize,
}

#[repr(C)]
pub struct SxEventNotification {
    pub e2e: SxE2eStatus,
    pub service: SxServiceId,
    pub event: u16,
    pub data: *const u8,
    pub len: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SxFieldAccessors {
    pub has_getter: u8,
    pub has_setter: u8,
    pub has_notifier: u8,
    pub getter: u16,
    pub setter: u16,
    pub notifier: u16,
}

#[repr(C)]
pub struct SxServiceAvailability {
    pub kind: u32,
    pub service: SxServiceId,
    pub token: *mut SxServiceToken,
    pub error: i32,
}

#[repr(C)]
pub struct SxSubscriptionStatus {
    pub kind: u32,
    pub state: u8,
    pub error: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SxMethodPathStatus {
    pub route: u32,
    pub reason: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SxEventPathStatus {
    pub route: u32,
    pub reason: u32,
}

#[repr(C)]
pub struct SxThreadStartInfo {
    pub role: u32,
    pub index: usize,
    pub name: *const u8,
    pub name_len: usize,
}

#[repr(C)]
pub struct SxLogRecord {
    pub level: u32,
    pub wall_unix_ms: u64,
    pub mono_ms: u64,
    pub pid: u32,
    pub has_thread_id: u8,
    pub thread_id: u64,
    pub truncated: u8,
    pub target: *const u8,
    pub target_len: usize,
    pub thread_name: *const u8,
    pub thread_name_len: usize,
    pub message: *const u8,
    pub message_len: usize,
}

pub type ThreadStartHandler = unsafe extern "C" fn(*mut c_void, *const SxThreadStartInfo);

pub type LogHandler = unsafe extern "C" fn(*mut c_void, *const SxLogRecord);

pub type CompletionHandler = unsafe extern "C" fn(*mut c_void, i32);

pub type RequestHandler = unsafe extern "C" fn(*mut c_void, *const SxAppRequest, *mut SxResponse);

pub type ResultHandler = unsafe extern "C" fn(*mut c_void, *const SxAppResult);

pub type EventHandler = unsafe extern "C" fn(*mut c_void, *const SxEventNotification);

pub type DataLossHandler = unsafe extern "C" fn(*mut c_void, u64);

pub type AvailabilityHandler = unsafe extern "C" fn(*mut c_void, *const SxServiceAvailability);

pub type SubscriptionHandler = unsafe extern "C" fn(*mut c_void, *const SxSubscriptionStatus);

pub const SX_INVALID_ARGUMENT: i32 = -1;

pub const SX_INTERNAL: i32 = -2;

pub const SX_UNSUPPORTED: i32 = -3;

pub const SX_CALLBACK_FORBIDDEN: i32 = -4;

pub const SX_INVALID_CONFIG: i32 = -5;

pub const SX_CONFLICT: i32 = -6;

pub const SX_NOT_OWNER: i32 = -7;

pub const SX_STALE_HANDLE: i32 = -8;

pub const SX_ALREADY_RELEASED: i32 = -9;

pub const SX_UNAVAILABLE: i32 = -10;

pub const SX_TIMEOUT: i32 = -11;

pub const SX_CANCELLED: i32 = -12;

pub const SX_DISCONNECTED: i32 = -13;

pub const SX_RESOURCE_EXHAUSTED: i32 = -14;

pub const SX_INVALID_MESSAGE: i32 = -15;

pub const SX_TRANSPORT: i32 = -16;
