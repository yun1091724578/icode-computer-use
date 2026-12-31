// Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

//! Single-pass cached UIA tree sampling and control classification.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};

use windows::Win32::Foundation::HWND;
use windows::Win32::System::Variant::{VT_BOOL, VT_BSTR, VT_I4, VT_R8};
use windows::Win32::UI::Accessibility::{self as access, IUIAutomationElement};
use windows::core::{BSTR, VARIANT};

use crate::protocol::{Bounds, HelperError, UiElement, WindowInfo};

use super::{PublishedClickRoute, Sample, SampleLimits, StoredRef, UiaContext};

enum NodeDisposition {
    Wrapper,
    Skip,
    Keep(Box<(UiElement, StoredRef)>),
}

impl UiaContext {
    pub fn sample_window(
        &self,
        hwnd: HWND,
        win_info: &WindowInfo,
        limits: SampleLimits,
        cancel: &AtomicBool,
    ) -> Result<Sample, HelperError> {
        const MAX_VISITED_NODES: usize = 3000;
        const MAX_RAW_DEPTH: usize = 36;
        unsafe {
            if cancel.load(Ordering::SeqCst) {
                return Err(HelperError::new(
                    "unavailable",
                    "UIA snapshot cancelled before start.",
                ));
            }
            let root = self
                .automation
                .ElementFromHandleBuildCache(hwnd, &self.cache_req)
                .map_err(|e| {
                    HelperError::new("unavailable", format!("UIA ElementFromHandle failed: {e}"))
                })?;
            let walker = self.automation.ControlViewWalker().map_err(|e| {
                HelperError::new("unavailable", format!("UIA ControlViewWalker failed: {e}"))
            })?;

            // Queue tracks (element, semantic_depth, raw_depth): pure structural container wrappers
            // (Electron/Chromium/WinUI layout panes) are traversed without spending semantic depth.
            let mut queue: VecDeque<(IUIAutomationElement, usize, usize)> = VecDeque::new();
            queue.push_back((root, 0, 0));

            let mut sample = Sample {
                limits,
                ..Default::default()
            };
            let mut visited = 0usize;

            while let Some((el, sem_depth, raw_depth)) = queue.pop_front() {
                if cancel.load(Ordering::SeqCst) {
                    return Err(HelperError::new(
                        "unavailable",
                        "UIA snapshot cancelled in flight.",
                    ));
                }
                visited += 1;
                // Look one edge ahead: reaching a limit at a leaf is still a complete walk.
                let first_child =
                    sample.edge(walker.GetFirstChildElementBuildCache(&el, &self.cache_req));
                let has_children = first_child.is_some();

                let is_wrapper = if raw_depth == 0 {
                    false
                } else {
                    match inspect_cached_node(&el, hwnd, win_info, has_children, &mut sample) {
                        NodeDisposition::Wrapper => true,
                        NodeDisposition::Skip => false,
                        NodeDisposition::Keep(entry) => {
                            if sample.entries.len() < limits.elements {
                                sample.entries.push(*entry);
                                false
                            } else {
                                // Stop immediately on the first overflow element instead of
                                // burning hundreds of cross-process COM RPCs after the limit.
                                sample.truncated += 1 + queue.len() + usize::from(has_children);
                                break;
                            }
                        }
                    }
                };

                let next_sem_depth = if raw_depth == 0 {
                    1
                } else if is_wrapper {
                    sem_depth
                } else {
                    sem_depth + 1
                };

                let mut next = first_child;
                let mut siblings = 0;
                while let Some(child) = next {
                    if next_sem_depth > limits.depth
                        || raw_depth >= MAX_RAW_DEPTH
                        || siblings >= 256
                        || visited + queue.len() >= MAX_VISITED_NODES
                    {
                        sample.truncated += 1;
                        break;
                    }
                    if cancel.load(Ordering::SeqCst) {
                        return Err(HelperError::new(
                            "unavailable",
                            "UIA snapshot cancelled in flight.",
                        ));
                    }
                    next = sample
                        .edge(walker.GetNextSiblingElementBuildCache(&child, &self.cache_req));
                    queue.push_back((child, next_sem_depth, raw_depth + 1));
                    siblings += 1;
                }
            }

            Ok(sample)
        }
    }
}

unsafe fn cached_bool(
    el: &IUIAutomationElement,
    prop: access::UIA_PROPERTY_ID,
    sample: &mut Sample,
) -> bool {
    unsafe { sample.cached_bool_prop(el.GetCachedPropertyValue(prop)) }
}

fn variant_vt(value: &VARIANT) -> u16 {
    // SAFETY: reading the discriminant tag `vt` on a valid COM VARIANT is always defined.
    unsafe { value.as_raw().Anonymous.Anonymous.vt }
}

pub(super) fn variant_bstr(value: &VARIANT) -> Option<String> {
    if variant_vt(value) != VT_BSTR.0 {
        return None;
    }
    BSTR::try_from(value).ok().map(|b| b.to_string())
}

pub(super) fn variant_i4(value: &VARIANT) -> Option<i32> {
    if variant_vt(value) != VT_I4.0 {
        return None;
    }
    i32::try_from(value).ok()
}

pub(super) fn variant_bool(value: &VARIANT) -> Option<bool> {
    if variant_vt(value) != VT_BOOL.0 {
        return None;
    }
    bool::try_from(value).ok()
}

unsafe fn cached_expand_state(el: &IUIAutomationElement, sample: &mut Sample) -> Option<i32> {
    unsafe {
        // Pass ignoredefaultvalue=true so missing properties do not coerce to LeafNode (3).
        let value = sample.required(el.GetCachedPropertyValueEx(
            access::UIA_ExpandCollapseExpandCollapseStatePropertyId,
            true,
        ))?;
        variant_i4(&value)
    }
}

unsafe fn cached_value(el: &IUIAutomationElement, sample: &mut Sample) -> Option<String> {
    unsafe {
        // Pass ignoredefaultvalue=true so NotSupported never coerces to VT_BSTR("") / value_empty.
        let value =
            sample.required(el.GetCachedPropertyValueEx(access::UIA_ValueValuePropertyId, true))?;
        variant_bstr(&value)
    }
}

unsafe fn cached_range_value(el: &IUIAutomationElement) -> Option<String> {
    unsafe {
        // Advisory display value for sliders/spinners; never marks a snapshot truncated if unsupported.
        let value = el
            .GetCachedPropertyValueEx(access::UIA_RangeValueValuePropertyId, true)
            .ok()?;
        if variant_vt(&value) != VT_R8.0 {
            return None;
        }
        f64::try_from(&value).ok().and_then(format_range_value)
    }
}

pub(super) fn format_range_value(v: f64) -> Option<String> {
    if !v.is_finite() {
        return None;
    }
    let normalized = if v == 0.0 { 0.0 } else { v };
    if normalized.fract() == 0.0 && normalized.abs() <= 9_007_199_254_740_992.0 {
        Some(format!("{normalized:.0}"))
    } else {
        Some(format!("{normalized}"))
    }
}

pub(super) fn expose_range_value(
    ctrl_type: i32,
    has_value: bool,
    has_range_value: bool,
    explicitly_not_password: bool,
) -> bool {
    !has_value
        && has_range_value
        && explicitly_not_password
        && ctrl_type != access::UIA_ScrollBarControlTypeId.0
}

/// Single-pass inspection of a cached UIA node: classifies structural wrappers and extracts
/// element metadata without re-reading any cached property twice.
unsafe fn inspect_cached_node(
    el: &IUIAutomationElement,
    hwnd: HWND,
    win_info: &WindowInfo,
    has_children: bool,
    sample: &mut Sample,
) -> NodeDisposition {
    unsafe {
        let Some(ctrl_type) = sample.required(el.CachedControlType()) else {
            return NodeDisposition::Skip;
        };
        let has_value = cached_bool(el, access::UIA_IsValuePatternAvailablePropertyId, sample);
        let has_invoke = cached_bool(el, access::UIA_IsInvokePatternAvailablePropertyId, sample);
        let has_toggle = cached_bool(el, access::UIA_IsTogglePatternAvailablePropertyId, sample);
        let has_select = cached_bool(
            el,
            access::UIA_IsSelectionItemPatternAvailablePropertyId,
            sample,
        );
        let has_expand_pattern = cached_bool(
            el,
            access::UIA_IsExpandCollapsePatternAvailablePropertyId,
            sample,
        );
        let (expand_label, can_expand) = if has_expand_pattern {
            classify_expand_state(cached_expand_state(el, sample))
        } else {
            (None, false)
        };
        let has_range_value = cached_bool(
            el,
            access::UIA_IsRangeValuePatternAvailablePropertyId,
            sample,
        );

        // Single fail-closed IsPassword read: expose ValuePattern ONLY when explicitly false.
        let is_password_flag = sample.optional_bool(el.CachedIsPassword());
        let explicitly_not_password = is_password_flag == Some(false);
        let is_password = is_password_flag == Some(true) || (has_value && !explicitly_not_password);

        // Keep structural-wrapper elision restricted to actionable patterns (never RangeValue,
        // so composite ScrollBar containers stay elided rather than polluting the element budget).
        let has_any_pattern = has_value || has_invoke || has_toggle || has_select || can_expand;
        if is_structural_wrapper(
            ctrl_type.0,
            has_any_pattern,
            is_password_flag.unwrap_or(true),
            has_children,
        ) {
            return NodeDisposition::Wrapper;
        }

        let Some(is_offscreen) = sample.required(el.CachedIsOffscreen()) else {
            return NodeDisposition::Skip;
        };
        if is_offscreen.as_bool() {
            return NodeDisposition::Skip;
        }

        let role = control_type_label(ctrl_type.0);
        let Some(raw_name) = sample.required(el.CachedName()) else {
            return NodeDisposition::Skip;
        };
        let name = control_name(raw_name);

        let mut states = Vec::new();
        let value = if has_value {
            if explicitly_not_password {
                let read = cached_value(el, sample);
                if read.as_deref() == Some("") {
                    states.push("value_empty".into());
                }
                read.unwrap_or_default()
            } else {
                "[PASSWORD]".to_string()
            }
        } else if expose_range_value(
            ctrl_type.0,
            has_value,
            has_range_value,
            explicitly_not_password,
        ) {
            cached_range_value(el).unwrap_or_default()
        } else {
            String::new()
        };

        let has_control_pattern = has_value || has_toggle || can_expand;
        if !is_interactive_control(ctrl_type.0)
            && !has_control_pattern
            && name.is_empty()
            && value.is_empty()
        {
            return NodeDisposition::Skip;
        }

        let Some(rect) = sample.required(el.CachedBoundingRectangle()) else {
            return NodeDisposition::Skip;
        };
        let bounds = parse_element_bounds(rect);
        if !should_keep_element(
            ctrl_type.0,
            &name,
            &value,
            bounds.as_ref(),
            has_control_pattern,
        ) {
            return NodeDisposition::Skip;
        }

        if is_password {
            states.push("password".to_string());
        }
        if sample.optional_bool(el.CachedIsEnabled()) == Some(false) {
            states.push("disabled".to_string());
        }
        if sample.optional_bool(el.CachedHasKeyboardFocus()) == Some(true) {
            states.push("focused".to_string());
        }

        let mut patterns = Vec::new();
        if has_invoke {
            patterns.push("invoke".to_string());
        }
        let mut published_read_only = false;
        if has_value {
            patterns.push("value".to_string());
            if cached_bool(el, access::UIA_ValueIsReadOnlyPropertyId, sample) {
                published_read_only = true;
                states.push("readonly".into());
            }
        }
        if has_toggle {
            patterns.push("toggle".to_string());
            // Pass ignoredefaultvalue=true so NotSupported emits checked=unknown rather than checked=false.
            let toggle = sample
                .required(
                    el.GetCachedPropertyValueEx(access::UIA_ToggleToggleStatePropertyId, true),
                )
                .and_then(|v| variant_i4(&v));
            states.push(
                match toggle {
                    Some(0) => "checked=false",
                    Some(1) => "checked=true",
                    Some(2) => "checked=mixed",
                    _ => "checked=unknown",
                }
                .into(),
            );
        }
        if has_select {
            patterns.push("select".to_string());
            // Pass ignoredefaultvalue=true so NotSupported omits selection state rather than selected=false.
            if let Some(selected) =
                sample
                    .required(el.GetCachedPropertyValueEx(
                        access::UIA_SelectionItemIsSelectedPropertyId,
                        true,
                    ))
                    .and_then(|v| variant_bool(&v))
            {
                states.push(format!("selected={selected}"));
            }
        }
        if let Some(label) = expand_label {
            states.push(label.into());
        }
        // Only advertise uia=expand when ordinary click(ref) actually routes to ExpandCollapse.
        let direct_expand = can_expand && !has_invoke && !has_toggle && !has_select;
        if direct_expand {
            patterns.push("expand".to_string());
        }
        let published_click_route = if has_invoke {
            PublishedClickRoute::Invoke
        } else if has_toggle {
            PublishedClickRoute::Toggle
        } else if has_select {
            PublishedClickRoute::Select
        } else if direct_expand {
            PublishedClickRoute::Expand
        } else {
            PublishedClickRoute::Other
        };

        let stored = StoredRef {
            hwnd,
            pid: win_info.pid,
            process_create_time: win_info.process_create_time,
            element: el.clone(),
            published_click_route,
            published_has_value: has_value,
            published_read_only,
        };
        let ui_el = UiElement {
            previous_ref: String::new(),
            source_ref: String::new(),
            ref_id: String::new(),
            role: role.to_string(),
            name,
            value,
            states,
            bounds,
            window_id: win_info.window_id.clone(),
            changed: false,
            patterns,
        };
        NodeDisposition::Keep(Box::new((ui_el, stored)))
    }
}

pub(in crate::platform::win) fn control_name(name: BSTR) -> String {
    name.to_string().trim().to_owned()
}

pub(super) fn classify_expand_state(raw: Option<i32>) -> (Option<&'static str>, bool) {
    match raw {
        Some(v) if v == access::ExpandCollapseState_Collapsed.0 => (Some("expanded=false"), true),
        Some(v) if v == access::ExpandCollapseState_Expanded.0 => (Some("expanded=true"), true),
        Some(v) if v == access::ExpandCollapseState_PartiallyExpanded.0 => {
            (Some("expanded=partial"), true)
        }
        // LeafNode (3) and unreadable/unknown values do not advertise direct expand/collapse.
        _ => (None, false),
    }
}

pub(super) fn parse_element_bounds(rect: windows::Win32::Foundation::RECT) -> Option<Bounds> {
    let w = rect.right - rect.left;
    let h = rect.bottom - rect.top;
    (w > 0 && h > 0).then_some(Bounds {
        x: rect.left,
        y: rect.top,
        width: w,
        height: h,
    })
}

/// Keep interactive controls, custom value/toggle/expand/range controls, and readable non-offscreen
/// `text` labels even with 0x0 bounds so pre-existing controls/labels cannot disappear with `truncated == 0`.
pub(super) fn should_keep_element(
    ctrl_type: i32,
    name: &str,
    value: &str,
    bounds: Option<&Bounds>,
    has_control_pattern: bool,
) -> bool {
    let is_control = is_interactive_control(ctrl_type) || has_control_pattern;
    if !is_control && name.is_empty() && value.is_empty() {
        return false;
    }
    bounds.is_some() || is_control || ctrl_type == access::UIA_TextControlTypeId.0
}

pub(super) fn is_interactive_control(id: i32) -> bool {
    matches!(
        id,
        x if x == access::UIA_ButtonControlTypeId.0
            || x == access::UIA_SplitButtonControlTypeId.0
            || x == access::UIA_EditControlTypeId.0
            || x == access::UIA_CheckBoxControlTypeId.0
            || x == access::UIA_ComboBoxControlTypeId.0
            || x == access::UIA_HyperlinkControlTypeId.0
            || x == access::UIA_ListItemControlTypeId.0
            || x == access::UIA_DataItemControlTypeId.0
            || x == access::UIA_MenuItemControlTypeId.0
            || x == access::UIA_RadioButtonControlTypeId.0
            || x == access::UIA_SliderControlTypeId.0
            || x == access::UIA_TabItemControlTypeId.0
            || x == access::UIA_TreeItemControlTypeId.0
            || x == access::UIA_DocumentControlTypeId.0
    )
}

pub(super) fn is_structural_wrapper(
    ctrl_type: i32,
    has_any_pattern: bool,
    is_password: bool,
    has_children: bool,
) -> bool {
    has_children
        && !has_any_pattern
        && !is_password
        && !is_interactive_control(ctrl_type)
        && ctrl_type != access::UIA_TextControlTypeId.0
        && ctrl_type != access::UIA_WindowControlTypeId.0
}

pub(in crate::platform::win) fn control_type_label(id: i32) -> &'static str {
    match id {
        x if x == access::UIA_ButtonControlTypeId.0 => "button",
        x if x == access::UIA_SplitButtonControlTypeId.0 => "splitbutton",
        x if x == access::UIA_EditControlTypeId.0 => "edit",
        x if x == access::UIA_CheckBoxControlTypeId.0 => "checkbox",
        x if x == access::UIA_ComboBoxControlTypeId.0 => "combobox",
        x if x == access::UIA_HyperlinkControlTypeId.0 => "link",
        x if x == access::UIA_ListItemControlTypeId.0 => "listitem",
        x if x == access::UIA_DataItemControlTypeId.0 => "dataitem",
        x if x == access::UIA_MenuItemControlTypeId.0 => "menuitem",
        x if x == access::UIA_RadioButtonControlTypeId.0 => "radio",
        x if x == access::UIA_SliderControlTypeId.0 => "slider",
        x if x == access::UIA_TabItemControlTypeId.0 => "tab",
        x if x == access::UIA_TreeItemControlTypeId.0 => "treeitem",
        x if x == access::UIA_DocumentControlTypeId.0 => "document",
        x if x == access::UIA_TextControlTypeId.0 => "text",
        x if x == access::UIA_WindowControlTypeId.0 => "window",
        _ => "control",
    }
}
