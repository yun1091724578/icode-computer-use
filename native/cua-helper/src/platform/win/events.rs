// Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

//! Lightweight PID-scoped WinEvent wakeup counter for `wait_for_text`.
//! Events are advisory wakeups only — never evidence or a cache-bypass signal.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::Accessibility::{HWINEVENTHOOK, SetWinEventHook, UnhookWinEvent};
use windows::Win32::UI::WindowsAndMessaging::{
    EVENT_OBJECT_CREATE, EVENT_OBJECT_VALUECHANGE, MSG, MsgWaitForMultipleObjectsEx, PM_NOREMOVE,
    PeekMessageW, QS_ALLINPUT, WINEVENT_OUTOFCONTEXT,
};

static VERSION: AtomicU64 = AtomicU64::new(0);

unsafe extern "system" fn receive(
    _: HWINEVENTHOOK,
    _: u32,
    _: HWND,
    _: i32,
    _: i32,
    _: u32,
    _: u32,
) {
    VERSION.fetch_add(1, Ordering::Relaxed);
}

pub(super) struct Watch {
    hook: HWINEVENTHOOK,
}

impl Watch {
    pub fn start(pid: u32) -> Option<Self> {
        if pid == 0 {
            return None;
        }
        let hook = unsafe {
            SetWinEventHook(
                EVENT_OBJECT_CREATE,
                EVENT_OBJECT_VALUECHANGE,
                None,
                Some(receive),
                pid,
                0,
                WINEVENT_OUTOFCONTEXT,
            )
        };
        if hook.is_invalid() {
            return None;
        }
        Some(Self { hook })
    }

    pub fn version(&self) -> u64 {
        // Peek dispatches sent WinEvent notifications without consuming posted messages.
        unsafe {
            let _ = PeekMessageW(&mut MSG::default(), None, 0, 0, PM_NOREMOVE);
        }
        VERSION.load(Ordering::Relaxed)
    }

    pub fn wait_change(&self, version: u64, budget: Duration, cancel: &AtomicBool) -> bool {
        let deadline = Instant::now() + budget.min(Duration::from_millis(300));
        while !cancel.load(Ordering::SeqCst) && Instant::now() < deadline {
            if self.version() != version {
                return true;
            }
            let ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(1, 20) as u32;
            unsafe {
                let _ = MsgWaitForMultipleObjectsEx(None, ms, QS_ALLINPUT, Default::default());
            }
        }
        false
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        unsafe {
            let _ = UnhookWinEvent(self.hook);
        }
    }
}
