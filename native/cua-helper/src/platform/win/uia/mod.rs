// Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

mod actions;
mod hittest;
mod snapshot;
#[cfg(test)]
mod tests;

use std::collections::HashMap;

use windows::Win32::Foundation::{HWND, S_FALSE, S_OK};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::UI::Accessibility::{
    self as access, CUIAutomation, IUIAutomation, IUIAutomationCacheRequest, IUIAutomationElement,
};

use crate::protocol::{Bounds, HelperError, UiElement, WindowInfo};

pub(super) use self::actions::{
    activate_button, checked, focused_child, verify_for_dispatch, verify_text_input_target,
};
pub use self::actions::{
    has_keyboard_focus, query_live_bounds, set_checked, try_uia_focus, try_uia_invoke,
    try_uia_set_value,
};
pub(super) use self::snapshot::{control_name, control_type_label};

struct ComGuard {
    initialized: bool,
}

impl ComGuard {
    fn init_mta() -> Result<Self, HelperError> {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self { initialized: true })
        } else if hr.0 == 0x8001_0106_u32 as i32 {
            // RPC_E_CHANGED_MODE: thread already initialized with another apartment model; do not uninitialize.
            Ok(Self { initialized: false })
        } else {
            Err(HelperError::new(
                "unavailable",
                format!("CoInitializeEx failed: {hr:?}"),
            ))
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.initialized {
            unsafe { CoUninitialize() };
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PublishedClickRoute {
    #[default]
    Other,
    Invoke,
    Toggle,
    Select,
    Expand,
}

#[derive(Clone)]
pub struct StoredRef {
    pub hwnd: HWND,
    pub pid: u32,
    pub process_create_time: u64,
    pub element: IUIAutomationElement,
    pub published_click_route: PublishedClickRoute,
    pub published_has_value: bool,
    pub published_read_only: bool,
}

#[derive(Clone, Copy)]
pub struct SampleLimits {
    pub depth: usize,
    pub elements: usize,
}

impl Default for SampleLimits {
    fn default() -> Self {
        Self {
            depth: crate::protocol::DEFAULT_UIA_DEPTH,
            elements: 150,
        }
    }
}

/// An unpublished sample cannot invalidate a caller's refs or advance its diff baseline.
#[derive(Default)]
pub struct Sample {
    pub entries: Vec<(UiElement, StoredRef)>,
    pub truncated: usize,
    pub limits: SampleLimits,
}

impl Sample {
    pub(super) fn required<T>(&mut self, value: windows::core::Result<T>) -> Option<T> {
        value.map_err(|_| self.truncated += 1).ok()
    }

    pub(super) fn optional_bool(
        &mut self,
        value: windows::core::Result<windows::Win32::Foundation::BOOL>,
    ) -> Option<bool> {
        self.required(value)
            .map(windows::Win32::Foundation::BOOL::as_bool)
    }

    pub(super) fn cached_bool_prop(
        &mut self,
        value: windows::core::Result<windows::core::VARIANT>,
    ) -> bool {
        match value {
            Ok(v) => bool::try_from(&v).unwrap_or(false),
            Err(_) => {
                self.truncated += 1;
                false
            }
        }
    }

    pub(super) fn edge(
        &mut self,
        result: windows::core::Result<IUIAutomationElement>,
    ) -> Option<IUIAutomationElement> {
        // windows-rs maps a successful null COM interface (no child/sibling) to Error::empty().
        match result {
            Ok(element) => Some(element),
            Err(e) if e.code() == windows::core::Error::empty().code() => None,
            Err(_) => {
                self.truncated += 1;
                None
            }
        }
    }
}

#[derive(PartialEq, Eq, Hash)]
struct ContentKey<'a> {
    window_id: &'a str,
    role: &'a str,
    name: &'a str,
    value: &'a str,
    states: &'a [String],
    patterns: &'a [String],
    bounds: Option<Bounds>,
}

impl<'a> ContentKey<'a> {
    fn of(el: &'a UiElement) -> Self {
        Self {
            window_id: &el.window_id,
            role: &el.role,
            name: &el.name,
            value: &el.value,
            states: &el.states,
            patterns: &el.patterns,
            bounds: el.bounds.clone(),
        }
    }
}

/// Mark elements as changed relative to `previous` using content-multiset matching so inserting
/// a banner or expanding a tree node does not falsely flag every subsequent shifted element `*`.
pub(super) fn mark_changed_elements(previous: &[UiElement], current: &mut [UiElement]) {
    if previous.is_empty() {
        for el in current {
            el.changed = false;
        }
        return;
    }
    let changed_flags: Vec<bool> = {
        let mut remaining: HashMap<ContentKey<'_>, usize> = HashMap::with_capacity(previous.len());
        for old in previous {
            *remaining.entry(ContentKey::of(old)).or_insert(0) += 1;
        }
        current
            .iter()
            .map(|el| {
                let key = ContentKey::of(el);
                if let Some(count) = remaining.get_mut(&key)
                    && *count > 0
                {
                    *count -= 1;
                    false
                } else {
                    true
                }
            })
            .collect()
    };
    for (el, changed) in current.iter_mut().zip(changed_flags) {
        el.changed = changed;
    }
}

#[derive(Default)]
pub struct PublishedView {
    pub refs: HashMap<String, StoredRef>,
    next_ref_num: u64,
    previous: Vec<UiElement>,
    window_id: String,
    limits_window_id: String,
    limits: SampleLimits,
}

impl PublishedView {
    pub fn invalidate(&mut self) {
        self.refs.clear();
        self.previous.clear();
        self.window_id.clear();
    }

    pub fn window_id(&self) -> &str {
        &self.window_id
    }

    pub fn limits_for(&self, window_id: &str) -> SampleLimits {
        if !self.limits_window_id.is_empty()
            && self.limits_window_id.eq_ignore_ascii_case(window_id)
        {
            self.limits
        } else {
            SampleLimits::default()
        }
    }

    pub fn publish(&mut self, sample: Sample, window_id: &str) -> Vec<UiElement> {
        self.window_id = window_id.to_owned();
        self.limits_window_id = window_id.to_owned();
        self.limits = sample.limits;
        let mut elements = Vec::with_capacity(sample.entries.len());
        self.refs.clear();
        for (mut el, stored) in sample.entries {
            el.source_ref.clear();
            self.next_ref_num += 1;
            el.ref_id = format!("e{}", self.next_ref_num);
            self.refs.insert(el.ref_id.clone(), stored);
            elements.push(el);
        }
        mark_changed_elements(&self.previous, &mut elements);
        self.previous.clone_from(&elements);
        elements
    }

    pub fn track(&self, ids: &[String]) -> Result<Vec<(String, StoredRef)>, HelperError> {
        if ids.len() > 8 {
            return Err(HelperError::new("bad_request", "Too many identity checks."));
        }
        ids.iter()
            .map(|id| {
                self.refs
                    .get(id)
                    .map(|r| (id.clone(), r.clone()))
                    .ok_or_else(|| {
                        HelperError::new("stale_ref", "Check target is no longer current.")
                    })
            })
            .collect()
    }

    pub fn baseline(&self, requested: &str) -> Vec<UiElement> {
        if self.previous.first().is_some_and(|e| e.ref_id == requested) {
            self.previous.clone()
        } else {
            Vec::new()
        }
    }
}

pub struct UiaContext {
    // Field order matters: COM interfaces MUST drop BEFORE `_com` calls CoUninitialize!
    pub(super) automation: IUIAutomation,
    pub(super) cache_req: IUIAutomationCacheRequest,
    pub(super) hit_cache_req: IUIAutomationCacheRequest,
    _com: ComGuard,
}

#[cfg(test)]
impl UiaContext {
    pub(super) fn root_element(&self) -> IUIAutomationElement {
        unsafe { self.automation.GetRootElement() }.expect("UIA root element")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ControlIdentity {
    Same,
    Different,
    Unknown,
}

const SNAPSHOT_CACHE_PROPS: &[access::UIA_PROPERTY_ID] = &[
    access::UIA_IsPasswordPropertyId,
    access::UIA_NativeWindowHandlePropertyId,
    access::UIA_ControlTypePropertyId,
    access::UIA_NamePropertyId,
    access::UIA_BoundingRectanglePropertyId,
    access::UIA_IsOffscreenPropertyId,
    access::UIA_IsEnabledPropertyId,
    access::UIA_HasKeyboardFocusPropertyId,
    access::UIA_ValueValuePropertyId,
    access::UIA_ToggleToggleStatePropertyId,
    access::UIA_SelectionItemIsSelectedPropertyId,
    access::UIA_ExpandCollapseExpandCollapseStatePropertyId,
    access::UIA_ValueIsReadOnlyPropertyId,
    access::UIA_IsInvokePatternAvailablePropertyId,
    access::UIA_IsValuePatternAvailablePropertyId,
    access::UIA_IsTogglePatternAvailablePropertyId,
    access::UIA_IsSelectionItemPatternAvailablePropertyId,
    access::UIA_IsExpandCollapsePatternAvailablePropertyId,
    access::UIA_IsRangeValuePatternAvailablePropertyId,
    access::UIA_RangeValueValuePropertyId,
];

pub(super) const HITTEST_ACTION_PATTERN_PROPS: &[access::UIA_PROPERTY_ID] = &[
    access::UIA_IsInvokePatternAvailablePropertyId,
    access::UIA_IsTogglePatternAvailablePropertyId,
    access::UIA_IsSelectionItemPatternAvailablePropertyId,
    access::UIA_IsRangeValuePatternAvailablePropertyId,
    access::UIA_IsExpandCollapsePatternAvailablePropertyId,
    access::UIA_IsValuePatternAvailablePropertyId,
];

const HITTEST_BASE_PROPS: &[access::UIA_PROPERTY_ID] = &[
    access::UIA_ControlTypePropertyId,
    access::UIA_IsKeyboardFocusablePropertyId,
    access::UIA_NativeWindowHandlePropertyId,
];

unsafe fn build_cache_request(
    automation: &IUIAutomation,
    label: &str,
    groups: &[&[access::UIA_PROPERTY_ID]],
) -> Result<IUIAutomationCacheRequest, HelperError> {
    unsafe {
        let req = automation.CreateCacheRequest().map_err(|e| {
            HelperError::new(
                "unavailable",
                format!("UIA CreateCacheRequest ({label}) failed: {e}"),
            )
        })?;
        for group in groups {
            for &prop in *group {
                req.AddProperty(prop).map_err(|e| {
                    HelperError::new(
                        "unavailable",
                        format!("UIA {label} failed to register property {}: {e}", prop.0),
                    )
                })?;
            }
        }
        Ok(req)
    }
}

impl UiaContext {
    pub fn new() -> Result<Self, HelperError> {
        let com = ComGuard::init_mta()?;
        unsafe {
            let automation: IUIAutomation =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).map_err(|e| {
                    HelperError::new(
                        "unavailable",
                        format!("Failed to initialize UIAutomation: {e}"),
                    )
                })?;
            // Security-critical properties (especially IsPassword) MUST register in cache_req.
            let cache_req = build_cache_request(&automation, "cache_req", &[SNAPSHOT_CACHE_PROPS])?;
            let hit_cache_req = build_cache_request(
                &automation,
                "hit_cache_req",
                &[HITTEST_BASE_PROPS, HITTEST_ACTION_PATTERN_PROPS],
            )?;
            Ok(Self {
                automation,
                cache_req,
                hit_cache_req,
                _com: com,
            })
        }
    }

    /// One-hop evidence only. Never grant an old reference access to the new view.
    pub fn link_sources(
        &self,
        tracked: &[(String, StoredRef)],
        view: &PublishedView,
        elements: &mut [UiElement],
    ) {
        if tracked.is_empty() {
            return;
        }
        for el in elements {
            if !el.patterns.iter().any(|p| p == "value" || p == "toggle") {
                continue;
            }
            let Some(current) = view.refs.get(&el.ref_id) else {
                continue;
            };
            let mut matched_id: Option<&String> = None;
            let mut ambiguous_or_unknown = false;
            for (id, old) in tracked {
                match self.compare_controls(old, current) {
                    ControlIdentity::Same => {
                        if matched_id.is_some() {
                            ambiguous_or_unknown = true;
                            break;
                        }
                        matched_id = Some(id);
                    }
                    ControlIdentity::Unknown => {
                        ambiguous_or_unknown = true;
                        break;
                    }
                    ControlIdentity::Different => {}
                }
            }
            if !ambiguous_or_unknown && let Some(id) = matched_id {
                el.source_ref.clone_from(id);
            }
        }
    }

    pub(super) fn compare_controls(&self, old: &StoredRef, current: &StoredRef) -> ControlIdentity {
        if old.hwnd != current.hwnd
            || old.pid != current.pid
            || old.process_create_time != current.process_create_time
        {
            return ControlIdentity::Different;
        }
        match unsafe {
            self.automation
                .CompareElements(&old.element, &current.element)
        } {
            Ok(v) if v.as_bool() => ControlIdentity::Same,
            Ok(_) => ControlIdentity::Different,
            Err(_) => ControlIdentity::Unknown,
        }
    }

    pub fn contains(&self, sample: &Sample, stored: &StoredRef, target: &WindowInfo) -> bool {
        stored.pid == target.pid
            && stored.process_create_time == target.process_create_time
            && contains_unique_identity(
                sample
                    .entries
                    .iter()
                    .map(|(_, current)| self.compare_controls(stored, current)),
            )
    }
}

/// Fail-closed identity uniqueness check: returns `true` iff exactly one element is `Same` and
/// no element returned `Unknown` (COM error during `CompareElements`).
pub(super) fn contains_unique_identity(
    identities: impl IntoIterator<Item = ControlIdentity>,
) -> bool {
    let mut found = false;
    for identity in identities {
        match identity {
            ControlIdentity::Same => {
                if found {
                    return false;
                }
                found = true;
            }
            ControlIdentity::Unknown => return false,
            ControlIdentity::Different => {}
        }
    }
    found
}
