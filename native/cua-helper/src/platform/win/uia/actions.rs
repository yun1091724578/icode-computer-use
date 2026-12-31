// Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

//! Fail-closed UIA control verification, pattern dispatch, and text/button actions.

use windows::Win32::Foundation::{BOOL, HWND};
use windows::Win32::UI::Accessibility::{
    self as access, IUIAutomationExpandCollapsePattern, IUIAutomationInvokePattern,
    IUIAutomationSelectionItemPattern, IUIAutomationTogglePattern, IUIAutomationValuePattern,
};
use windows::core::BSTR;

use crate::protocol::{Bounds, HelperError, WindowInfo};

use super::super::Dispatch;
use super::snapshot::control_type_label;
use super::{PublishedClickRoute, StoredRef};

fn verify_control(stored: &StoredRef) -> Result<(), HelperError> {
    verify_properties(stored, || Ok(()))
}

pub(in crate::platform::win) fn verify_for_dispatch(
    stored: &StoredRef,
    gate: Dispatch<'_>,
) -> Result<(), HelperError> {
    verify_properties(stored, || gate.check())
}

// A background control can become foreground between the two COM calls.
fn verify_properties(
    stored: &StoredRef,
    after_read: impl Fn() -> Result<(), HelperError>,
) -> Result<(), HelperError> {
    unsafe {
        let is_offscreen = stored.element.CurrentIsOffscreen();
        after_read()?;
        let is_offscreen = is_offscreen.map_err(|_| {
            HelperError::new(
                "stale_ref",
                "Cannot verify whether UI element is offscreen (fail-closed).",
            )
        })?;
        if is_offscreen.as_bool() {
            return Err(HelperError::new(
                "stale_ref",
                "UI element is currently offscreen.",
            ));
        }
        let is_enabled = stored.element.CurrentIsEnabled();
        after_read()?;
        let is_enabled = is_enabled.map_err(|_| {
            HelperError::new(
                "stale_ref",
                "Cannot verify whether UI element is enabled (fail-closed).",
            )
        })?;
        if !is_enabled.as_bool() {
            return Err(HelperError::new(
                "blocked",
                "UI element is currently disabled.",
            ));
        }
        Ok(())
    }
}

pub fn query_live_bounds(stored: &StoredRef) -> Result<Bounds, HelperError> {
    verify_control(stored)?;
    unsafe {
        let rect = stored
            .element
            .CurrentBoundingRectangle()
            .map_err(|_| HelperError::new("stale_ref", "UI element is no longer available."))?;
        let w = rect.right - rect.left;
        let h = rect.bottom - rect.top;
        if w <= 0 || h <= 0 {
            return Err(HelperError::new(
                "stale_ref",
                "UI element currently has empty bounds.",
            ));
        }
        Ok(Bounds {
            x: rect.left,
            y: rect.top,
            width: w,
            height: h,
        })
    }
}

/// Strictly verify that *stored* currently holds keyboard focus (fail-closed on query error).
pub fn has_keyboard_focus(stored: &StoredRef) -> bool {
    unsafe { matches!(stored.element.CurrentHasKeyboardFocus(), Ok(b) if b.as_bool()) }
}

fn uncertain_action() -> HelperError {
    HelperError::new(
        "uncertain",
        "UIA action was attempted. Verify the result before any further input.",
    )
}

impl StoredRef {
    pub(in crate::platform::win) fn query_invoke_pattern(
        &self,
        gate: Dispatch<'_>,
    ) -> Result<Option<IUIAutomationInvokePattern>, HelperError> {
        self.query_pattern_checked(
            gate,
            access::UIA_IsInvokePatternAvailablePropertyId,
            access::UIA_InvokePatternId,
        )
    }

    pub(in crate::platform::win) fn query_toggle_pattern(
        &self,
        gate: Dispatch<'_>,
    ) -> Result<Option<IUIAutomationTogglePattern>, HelperError> {
        self.query_pattern_checked(
            gate,
            access::UIA_IsTogglePatternAvailablePropertyId,
            access::UIA_TogglePatternId,
        )
    }

    pub(in crate::platform::win) fn query_value_pattern(
        &self,
        gate: Dispatch<'_>,
    ) -> Result<Option<IUIAutomationValuePattern>, HelperError> {
        self.query_pattern_checked(
            gate,
            access::UIA_IsValuePatternAvailablePropertyId,
            access::UIA_ValuePatternId,
        )
    }

    fn query_select_pattern(
        &self,
        gate: Dispatch<'_>,
    ) -> Result<Option<IUIAutomationSelectionItemPattern>, HelperError> {
        self.query_pattern_checked(
            gate,
            access::UIA_IsSelectionItemPatternAvailablePropertyId,
            access::UIA_SelectionItemPatternId,
        )
    }

    fn query_expand_pattern(
        &self,
        gate: Dispatch<'_>,
    ) -> Result<Option<IUIAutomationExpandCollapsePattern>, HelperError> {
        self.query_pattern_checked(
            gate,
            access::UIA_IsExpandCollapsePatternAvailablePropertyId,
            access::UIA_ExpandCollapsePatternId,
        )
    }

    fn query_pattern_checked<T: windows::core::Interface>(
        &self,
        gate: Dispatch<'_>,
        available_prop: access::UIA_PROPERTY_ID,
        pattern_id: access::UIA_PATTERN_ID,
    ) -> Result<Option<T>, HelperError> {
        query_pattern_with(
            gate,
            || unsafe {
                let prop = self
                    .element
                    .GetCurrentPropertyValue(available_prop)
                    .map_err(|_| {
                        HelperError::new(
                            "stale_ref",
                            "Cannot verify UIA control pattern before dispatch. Observe before retrying.",
                        )
                    })?;
                bool::try_from(&prop).map_err(|_| {
                    HelperError::new(
                        "stale_ref",
                        "Unreadable UIA control pattern availability. Observe before retrying.",
                    )
                })
            },
            || unsafe { self.element.GetCurrentPatternAs::<T>(pattern_id) },
        )
    }
}

pub(super) fn query_pattern_with<T>(
    gate: Dispatch<'_>,
    read_available: impl FnOnce() -> Result<bool, HelperError>,
    read_pattern: impl FnOnce() -> windows::core::Result<T>,
) -> Result<Option<T>, HelperError> {
    // Sample activity/cancellation immediately after EACH COM provider read, including failures.
    let available = gate.read(read_available())??;
    if !available {
        return Ok(None);
    }
    gate.read(read_pattern())?.map(Some).map_err(|_| {
        HelperError::new(
            "stale_ref",
            "UIA control pattern became unavailable before dispatch. Observe before retrying.",
        )
    })
}

fn check_click_route_compatible(
    published: PublishedClickRoute,
    live: PublishedClickRoute,
) -> Result<(), HelperError> {
    match published {
        PublishedClickRoute::Other => Ok(()),
        expected if live != expected => Err(HelperError::new(
            "stale_ref",
            "Control UIA click pattern changed before dispatch. Observe before retrying.",
        )),
        _ => Ok(()),
    }
}

pub(super) fn check_value_pattern_absent(
    published_has_value: bool,
    published_read_only: bool,
) -> Result<(), HelperError> {
    if published_read_only {
        return Err(HelperError::new("blocked", "The target is read-only."));
    }
    if published_has_value {
        return Err(HelperError::new(
            "stale_ref",
            "Control UIA ValuePattern became unavailable before dispatch. Observe before retrying.",
        ));
    }
    Ok(())
}

pub(super) fn dispatch_expand_collapse(
    gate: Dispatch<'_>,
    published_expandable: bool,
    read_state: impl FnOnce() -> windows::core::Result<access::ExpandCollapseState>,
    do_expand: impl FnOnce() -> windows::core::Result<()>,
    do_collapse: impl FnOnce() -> windows::core::Result<()>,
) -> Result<Option<&'static str>, HelperError> {
    let state = gate.read(read_state())?.map_err(|_| {
        HelperError::new(
            "stale_ref",
            "Cannot verify expand/collapse state before dispatch.",
        )
    })?;
    match state {
        access::ExpandCollapseState_Collapsed | access::ExpandCollapseState_PartiallyExpanded => {
            invoke_provider(gate, "uia_expand", do_expand)
        }
        access::ExpandCollapseState_Expanded => invoke_provider(gate, "uia_collapse", do_collapse),
        access::ExpandCollapseState_LeafNode => {
            if published_expandable {
                Err(HelperError::new(
                    "stale_ref",
                    "Control is no longer expandable. Observe before retrying.",
                ))
            } else {
                Ok(None)
            }
        }
        _ => Err(HelperError::new(
            "stale_ref",
            "Unrecognized expand/collapse state before dispatch.",
        )),
    }
}

pub(in crate::platform::win) fn checked(pattern: &IUIAutomationTogglePattern) -> Option<bool> {
    match unsafe { pattern.CurrentToggleState() }.ok()? {
        access::ToggleState_On => Some(true),
        access::ToggleState_Off => Some(false),
        _ => None,
    }
}

pub(super) trait ClickBackend {
    type Invoke;
    type Toggle;
    type Select;
    type Expand;

    fn query_invoke(&self) -> Result<Option<Self::Invoke>, HelperError>;
    fn do_invoke(&self, p: Self::Invoke) -> windows::core::Result<()>;
    fn query_toggle(&self) -> Result<Option<Self::Toggle>, HelperError>;
    fn do_toggle(&self, p: Self::Toggle) -> windows::core::Result<()>;
    fn query_select(&self) -> Result<Option<Self::Select>, HelperError>;
    fn do_select(&self, p: Self::Select) -> windows::core::Result<()>;
    fn query_expand(&self) -> Result<Option<Self::Expand>, HelperError>;
    fn read_expand_state(
        &self,
        p: &Self::Expand,
    ) -> windows::core::Result<access::ExpandCollapseState>;
    fn do_expand(&self, p: &Self::Expand) -> windows::core::Result<()>;
    fn do_collapse(&self, p: &Self::Expand) -> windows::core::Result<()>;
}

struct LiveClickBackend<'a> {
    stored: &'a StoredRef,
    gate: Dispatch<'a>,
}

impl ClickBackend for LiveClickBackend<'_> {
    type Invoke = IUIAutomationInvokePattern;
    type Toggle = IUIAutomationTogglePattern;
    type Select = IUIAutomationSelectionItemPattern;
    type Expand = IUIAutomationExpandCollapsePattern;

    fn query_invoke(&self) -> Result<Option<Self::Invoke>, HelperError> {
        self.stored.query_invoke_pattern(self.gate)
    }

    fn do_invoke(&self, p: Self::Invoke) -> windows::core::Result<()> {
        unsafe { p.Invoke() }
    }

    fn query_toggle(&self) -> Result<Option<Self::Toggle>, HelperError> {
        self.stored.query_toggle_pattern(self.gate)
    }

    fn do_toggle(&self, p: Self::Toggle) -> windows::core::Result<()> {
        unsafe { p.Toggle() }
    }

    fn query_select(&self) -> Result<Option<Self::Select>, HelperError> {
        self.stored.query_select_pattern(self.gate)
    }

    fn do_select(&self, p: Self::Select) -> windows::core::Result<()> {
        unsafe { p.Select() }
    }

    fn query_expand(&self) -> Result<Option<Self::Expand>, HelperError> {
        self.stored.query_expand_pattern(self.gate)
    }

    fn read_expand_state(
        &self,
        p: &Self::Expand,
    ) -> windows::core::Result<access::ExpandCollapseState> {
        unsafe { p.CurrentExpandCollapseState() }
    }

    fn do_expand(&self, p: &Self::Expand) -> windows::core::Result<()> {
        unsafe { p.Expand() }
    }

    fn do_collapse(&self, p: &Self::Expand) -> windows::core::Result<()> {
        unsafe { p.Collapse() }
    }
}

/// A missing pattern permits fallback only when no explicit UIA click route was published.
/// COM failures and incompatible pattern drift fail closed with `stale_ref`, and once called a
/// provider may have acted even on error (`uncertain`).
pub fn try_uia_invoke(
    stored: &StoredRef,
    gate: Dispatch<'_>,
) -> Result<Option<&'static str>, HelperError> {
    dispatch_click_route(
        stored.published_click_route,
        gate,
        &LiveClickBackend { stored, gate },
    )
}

pub(super) fn dispatch_click_route<B: ClickBackend>(
    published: PublishedClickRoute,
    gate: Dispatch<'_>,
    backend: &B,
) -> Result<Option<&'static str>, HelperError> {
    if let Some(button) = backend.query_invoke()? {
        check_click_route_compatible(published, PublishedClickRoute::Invoke)?;
        return invoke_provider(gate, "uia_invoke", || backend.do_invoke(button));
    }
    if let Some(toggle) = backend.query_toggle()? {
        check_click_route_compatible(published, PublishedClickRoute::Toggle)?;
        return invoke_provider(gate, "uia_toggle", || backend.do_toggle(toggle));
    }
    if let Some(item) = backend.query_select()? {
        check_click_route_compatible(published, PublishedClickRoute::Select)?;
        return invoke_provider(gate, "uia_select", || backend.do_select(item));
    }
    if let Some(expand) = backend.query_expand()? {
        check_click_route_compatible(published, PublishedClickRoute::Expand)?;
        return dispatch_expand_collapse(
            gate,
            published == PublishedClickRoute::Expand,
            || backend.read_expand_state(&expand),
            || backend.do_expand(&expand),
            || backend.do_collapse(&expand),
        );
    }
    check_click_route_compatible(published, PublishedClickRoute::Other)?;
    Ok(None)
}

pub(super) fn invoke_provider(
    gate: Dispatch<'_>,
    route: &'static str,
    send: impl FnOnce() -> windows::core::Result<()>,
) -> Result<Option<&'static str>, HelperError> {
    gate.commit(|| send().map(|()| Some(route)).map_err(|_| uncertain_action()))
}

pub fn set_checked(
    stored: &StoredRef,
    desired: bool,
    gate: Dispatch<'_>,
) -> Result<&'static str, HelperError> {
    unsafe {
        let toggle = stored.query_toggle_pattern(gate)?.ok_or_else(|| {
            HelperError::new("bad_request", "Control does not support TogglePattern.")
        })?;
        let read = || checked(&toggle);
        let current = gate.read(read())?.ok_or_else(|| {
            HelperError::new(
                "blocked",
                "Cannot safely toggle an unreadable or mixed state.",
            )
        })?;
        if current == desired {
            return Ok("already_checked_state");
        }
        let native = activate_button(stored, None, gate)?;
        if !native {
            gate.commit(|| toggle.Toggle().map_err(|_| uncertain_action()))?;
        }
        if !super::super::polling::confirm(
            gate.cancel,
            std::time::Duration::from_millis(500),
            || gate.read(read() == Some(desired)),
        ) {
            return Err(uncertain_action());
        }
        Ok(if native {
            "native_toggle_verified"
        } else {
            "uia_toggle_verified"
        })
    }
}

pub(super) fn commit_value(
    gate: Dispatch<'_>,
    read_only: Option<bool>,
    set: impl FnOnce() -> windows::core::Result<()>,
) -> Result<(), HelperError> {
    gate.commit(|| match read_only {
        Some(false) => set().map_err(|_| uncertain_action()),
        Some(true) => Err(HelperError::new("blocked", "The target is read-only.")),
        None => Err(HelperError::new(
            "blocked",
            "Cannot verify whether target is read-only (fail-closed).",
        )),
    })
}

pub(super) fn prepare_append_value(
    gate: Dispatch<'_>,
    read_is_password: impl FnOnce() -> windows::core::Result<BOOL>,
    read_existing: impl FnOnce() -> windows::core::Result<BSTR>,
    text: &str,
) -> Result<String, HelperError> {
    let is_password = gate
        .read(read_is_password())?
        .map_err(|_| {
            HelperError::new(
                "blocked",
                "Cannot verify whether target is a password field before append (clear=false); pass clear=true to overwrite explicitly.",
            )
        })?
        .as_bool();
    if is_password {
        return Err(HelperError::new(
            "blocked",
            "Cannot append (clear=false) to a password field; pass clear=true to overwrite explicitly.",
        ));
    }
    let existing = gate
        .read(read_existing())?
        .map_err(|_| {
            HelperError::new(
                "unavailable",
                "Cannot read existing control value for append (clear=false); pass clear=true to overwrite explicitly.",
            )
        })?
        .to_string();
    Ok(format!("{existing}{text}"))
}

/// Set or append text via UIA `ValuePattern`.
/// Fail-closed: COM errors on pattern acquisition, missing published `ValuePattern`, password
/// checks on `clear=false`, or unreadable existing text never fall back to HID.
pub fn try_uia_set_value(
    stored: &StoredRef,
    text: &str,
    clear: bool,
    gate: Dispatch<'_>,
) -> Result<bool, HelperError> {
    unsafe {
        let Some(vp) = stored.query_value_pattern(gate)? else {
            check_value_pattern_absent(stored.published_has_value, stored.published_read_only)?;
            return Ok(false);
        };
        let target_text = if clear {
            text.to_string()
        } else {
            prepare_append_value(
                gate,
                || stored.element.CurrentIsPassword(),
                || vp.CurrentValue(),
                text,
            )?
        };
        let bstr = BSTR::from(target_text.as_str());
        commit_value(
            gate,
            vp.CurrentIsReadOnly().ok().map(|v| v.as_bool()),
            || vp.SetValue(&bstr),
        )?;
        Ok(true)
    }
}

fn is_text_input_control_type(ctrl_type: i32) -> bool {
    ctrl_type == access::UIA_EditControlTypeId.0 || ctrl_type == access::UIA_DocumentControlTypeId.0
}

pub(super) fn allow_hid_text_input(
    ctrl_type: Option<i32>,
    has_text_pattern: bool,
    value_read_only: Option<Option<bool>>,
) -> Result<(), HelperError> {
    let Some(ct) = ctrl_type else {
        return Err(HelperError::new(
            "blocked",
            "Cannot verify whether target accepts text input (fail-closed).",
        ));
    };
    let writable_value = match value_read_only {
        Some(Some(false)) => true,
        Some(Some(true)) => return Err(HelperError::new("blocked", "The target is read-only.")),
        Some(None) => {
            return Err(HelperError::new(
                "blocked",
                "Cannot verify whether target is read-only (fail-closed).",
            ));
        }
        None => false,
    };
    let role = control_type_label(ct);
    let allowed = if is_text_input_control_type(ct) {
        true
    } else if ct == access::UIA_ComboBoxControlTypeId.0 {
        writable_value
    } else if role == "control" {
        writable_value || has_text_pattern
    } else {
        false
    };
    if allowed {
        return Ok(());
    }
    let detail = if ct == access::UIA_ComboBoxControlTypeId.0 {
        "ComboBox does not expose a writable ValuePattern; refusing HID typing fallback before clicking. Target an editable child 'edit' control or use 'click' to choose an item."
            .to_string()
    } else {
        format!(
            "Control role '{role}' does not accept text input; refusing HID typing fallback before clicking."
        )
    };
    Err(HelperError::new("blocked", detail))
}

/// Verify live UIA control type / editability before issuing any HID positioning click for `type(ref)`.
pub(in crate::platform::win) fn verify_text_input_target(
    stored: &StoredRef,
    gate: Dispatch<'_>,
) -> Result<(), HelperError> {
    check_value_pattern_absent(stored.published_has_value, stored.published_read_only)?;
    unsafe {
        let ctrl_type = gate
            .read(stored.element.CurrentControlType())?
            .ok()
            .map(|c| c.0);
        // Only generic "control" roles consult TextPattern in allow_hid_text_input.
        let has_text_pattern = if ctrl_type.is_some_and(|ct| control_type_label(ct) == "control") {
            matches!(
                gate.read(
                    stored
                        .element
                        .GetCurrentPropertyValue(access::UIA_IsTextPatternAvailablePropertyId)
                )?
                .ok()
                .and_then(|v| bool::try_from(&v).ok()),
                Some(true)
            )
        } else {
            false
        };
        let value_read_only = match stored.query_value_pattern(gate)? {
            Some(vp) => Some(gate.read(vp.CurrentIsReadOnly())?.ok().map(|v| v.as_bool())),
            None => None,
        };
        allow_hid_text_input(ctrl_type, has_text_pattern, value_read_only)
    }
}

pub fn try_uia_focus(stored: &StoredRef) -> bool {
    unsafe { stored.element.SetFocus().is_ok() }
}

pub(in crate::platform::win) fn focused_child(
    field: &StoredRef,
    target: &WindowInfo,
) -> Option<HWND> {
    use super::super::windows_util::{
        foreground_hwnd, foreground_root_matches, parse_window_token, verify_window_identity,
    };
    let (root, pid, created) = parse_window_token(&target.window_id)?;
    let child = unsafe { field.element.CurrentNativeWindowHandle() }.ok()?;
    (field.hwnd == root
        && child != root
        && foreground_hwnd() == Some(child)
        && foreground_root_matches(root)
        && has_keyboard_focus(field)
        && verify_window_identity(root, pid, created)
        && verify_window_identity(child, pid, created)
        && verify_control(field).is_ok())
    .then_some(child)
}

pub(super) fn push_name_eligible(push_name: Option<&str>) -> bool {
    !matches!(push_name, Some(""))
}

pub(super) fn commit_button(
    kind: i32,
    push: bool,
    published: PublishedClickRoute,
    gate: Dispatch<'_>,
    verify: impl FnOnce() -> Result<(), HelperError>,
    click: impl FnOnce() -> Result<bool, HelperError>,
) -> Result<bool, HelperError> {
    use windows::Win32::UI::WindowsAndMessaging::{
        BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_PUSHBUTTON,
    };
    let supported = if push {
        matches!(kind, BS_PUSHBUTTON | BS_DEFPUSHBUTTON)
    } else {
        kind == BS_AUTOCHECKBOX
    };
    if !supported {
        return Ok(false);
    }
    if push {
        check_click_route_compatible(published, PublishedClickRoute::Invoke)?;
    }
    verify()?;
    gate.commit(click)
}

/// Some Win32 UIA proxies synthesize desktop input for Invoke. Use the native
/// button message for standard push buttons or automatic checkboxes only.
pub(in crate::platform::win) fn activate_button(
    stored: &StoredRef,
    push_name: Option<&str>,
    gate: Dispatch<'_>,
) -> Result<bool, HelperError> {
    use windows::Win32::Foundation::{LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        BM_CLICK, BS_TYPEMASK, GA_ROOT, GWL_STYLE, GetAncestor, GetClassNameW, GetWindowLongW,
        SMTO_ABORTIFHUNG, SMTO_BLOCK, SendMessageTimeoutW,
    };
    // Unnamed push buttons cannot be verified by expected name; let ordinary UIA dispatch handle them.
    if !push_name_eligible(push_name) {
        return Ok(false);
    }
    unsafe {
        let el = &stored.element;
        let Ok(hwnd) = gate.read(el.CachedNativeWindowHandle())? else {
            return Ok(false);
        };
        if hwnd.0.is_null() || hwnd == stored.hwnd {
            return Ok(false);
        }
        let mut buf = [0u16; 32];
        let len = GetClassNameW(hwnd, &mut buf);
        let kind = GetWindowLongW(hwnd, GWL_STYLE) & BS_TYPEMASK;
        if len <= 0
            || !String::from_utf16_lossy(&buf[..len as usize]).eq_ignore_ascii_case("button")
        {
            return Ok(false);
        }
        commit_button(
            kind,
            push_name.is_some(),
            stored.published_click_route,
            gate,
            || {
                let name_matches = match push_name {
                    Some(name) => gate.name_matches(name, || el.CurrentName())?,
                    None => true,
                };
                if !name_matches
                    || !gate
                        .read(el.CurrentNativeWindowHandle())?
                        .is_ok_and(|id| id == hwnd)
                    || GetAncestor(hwnd, GA_ROOT) != stored.hwnd
                    || !super::super::windows_util::verify_window_identity(
                        hwnd,
                        stored.pid,
                        stored.process_create_time,
                    )
                {
                    return Err(HelperError::new(
                        "blocked",
                        "Cannot verify the native button before activation.",
                    ));
                }
                verify_for_dispatch(stored, gate)
            },
            || {
                if SendMessageTimeoutW(
                    hwnd,
                    BM_CLICK,
                    WPARAM(0),
                    LPARAM(0),
                    SMTO_ABORTIFHUNG | SMTO_BLOCK,
                    1000,
                    None,
                )
                .0 == 0
                {
                    return Err(uncertain_action());
                }
                Ok(true)
            },
        )
    }
}
