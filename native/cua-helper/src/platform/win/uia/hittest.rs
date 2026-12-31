// Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

//! Cached UIA hit-testing to verify that a screen point resolves to the intended control
//! rather than an independent actionable child or another control.

use windows::Win32::Foundation::POINT;
use windows::Win32::UI::Accessibility::{self as access, IUIAutomationElement};

use crate::protocol::HelperError;

use super::snapshot::is_interactive_control;
use super::{StoredRef, UiaContext};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct HitNodeMeta {
    pub(super) control_type: i32,
    pub(super) has_action_pattern: bool,
    pub(super) keyboard_focusable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HitStep {
    Target,
    Descendant(HitNodeMeta),
    ComboEditor,
    Unreadable,
}

impl UiaContext {
    /// Confirm via live UIA hit-testing (with per-hop property caching) that `(x, y)` resolves
    /// to `stored.element` directly or via purely decorative descendants (never an independent
    /// actionable child control). Fail-closed: any COM error, unresolvable point, actionable
    /// child hit, or mismatch returns `stale_ref`.
    pub fn verify_point_hits_control(
        &self,
        stored: &StoredRef,
        x: i32,
        y: i32,
    ) -> Result<(), HelperError> {
        const MAX_ANCESTOR_HOPS: usize = 24;
        unsafe {
            let hit = self
                .automation
                .ElementFromPointBuildCache(POINT { x, y }, &self.hit_cache_req)
                .map_err(|_| {
                    HelperError::new(
                        "stale_ref",
                        format!("Cannot confirm UI element at ({x},{y}) (fail-closed)."),
                    )
                })?;
            match self.automation.CompareElements(&stored.element, &hit) {
                Ok(same) if same.as_bool() => return Ok(()),
                Err(_) => {
                    return Err(HelperError::new(
                        "stale_ref",
                        format!("Cannot compare UI element at ({x},{y}) (fail-closed)."),
                    ));
                }
                Ok(_) => {}
            }
            let target_ctrl_type = stored
                .element
                .CurrentControlType()
                .map(|ct| ct.0)
                .map_err(|_| {
                    HelperError::new(
                        "stale_ref",
                        "Cannot verify target control type for hit-test verification (fail-closed).",
                    )
                })?;
            let walker = self.automation.RawViewWalker().map_err(|_| {
                HelperError::new(
                    "stale_ref",
                    "Cannot initialize UIA tree walker for hit-test verification.",
                )
            })?;
            let mut current = Some(hit);
            verify_hit_path(Some(target_ctrl_type), MAX_ANCESTOR_HOPS, x, y, |hop| {
                let candidate = if hop == 0 {
                    current.take()?
                } else {
                    let prev = current.take()?;
                    let parent = walker
                        .GetParentElementBuildCache(&prev, &self.hit_cache_req)
                        .ok()?;
                    match self.automation.CompareElements(&stored.element, &parent) {
                        Ok(same) if same.as_bool() => return Some(HitStep::Target),
                        Err(_) => return Some(HitStep::Unreadable),
                        Ok(_) => parent,
                    }
                };
                let Some(meta) = read_hit_node_meta_cached(&candidate) else {
                    return Some(HitStep::Unreadable);
                };
                let is_combo_editor = target_ctrl_type == access::UIA_ComboBoxControlTypeId.0
                    && meta.control_type == access::UIA_EditControlTypeId.0
                    && is_native_combo_editor_cached(&stored.element, &candidate);
                current = Some(candidate);
                if is_combo_editor {
                    return Some(HitStep::ComboEditor);
                }
                Some(HitStep::Descendant(meta))
            })
        }
    }
}

/// Only Win32 can attest that this is the component's own editable field.
fn is_native_combo_editor_cached(
    combo: &IUIAutomationElement,
    edit: &IUIAutomationElement,
) -> bool {
    use windows::Win32::UI::Controls::{COMBOBOXINFO, GetComboBoxInfo};
    unsafe {
        let (Ok(parent), Ok(child)) = (
            combo.CurrentNativeWindowHandle(),
            edit.CachedNativeWindowHandle(),
        ) else {
            return false;
        };
        let mut info = COMBOBOXINFO {
            cbSize: std::mem::size_of::<COMBOBOXINFO>() as u32,
            ..Default::default()
        };
        !parent.0.is_null()
            && !child.0.is_null()
            && GetComboBoxInfo(parent, &mut info).is_ok()
            && info.hwndCombo == parent
            && info.hwndItem == child
            && matches!(action_pattern_cached(edit, false), Some(false))
    }
}

fn is_independent_actionable_child(child: HitNodeMeta) -> bool {
    is_interactive_control(child.control_type)
        || child.control_type == access::UIA_ScrollBarControlTypeId.0
        || child.has_action_pattern
        || child.keyboard_focusable
}

pub(super) fn verify_hit_path(
    target_control_type: Option<i32>,
    max_hops: usize,
    x: i32,
    y: i32,
    mut next_step: impl FnMut(usize) -> Option<HitStep>,
) -> Result<(), HelperError> {
    for hop in 0..=max_hops {
        let Some(step) = next_step(hop) else {
            break;
        };
        match step {
            HitStep::Target => return Ok(()),
            HitStep::ComboEditor => {
                if target_control_type == Some(access::UIA_ComboBoxControlTypeId.0)
                    && hop < max_hops
                    && matches!(next_step(hop + 1), Some(HitStep::Target))
                {
                    return Ok(());
                }
                break;
            }
            HitStep::Unreadable => {
                return Err(HelperError::new(
                    "stale_ref",
                    format!(
                        "Cannot verify UI element metadata along hit path at ({x},{y}) (fail-closed)."
                    ),
                ));
            }
            HitStep::Descendant(meta) => {
                if is_independent_actionable_child(meta) {
                    return Err(HelperError::new(
                        "stale_ref",
                        format!(
                            "Point ({x},{y}) hits an independent actionable child control rather than the target control. Target the child directly or observe again."
                        ),
                    ));
                }
            }
        }
    }
    Err(HelperError::new(
        "stale_ref",
        format!("Control moved or another control now occupies ({x},{y}). Observe again."),
    ))
}

unsafe fn read_hit_node_meta_cached(el: &IUIAutomationElement) -> Option<HitNodeMeta> {
    unsafe {
        let control_type = el.CachedControlType().ok()?.0;
        let keyboard_focusable = el.CachedIsKeyboardFocusable().ok()?.as_bool();
        let has_action_pattern = action_pattern_cached(el, true)?;
        Some(HitNodeMeta {
            control_type,
            has_action_pattern,
            keyboard_focusable,
        })
    }
}

fn action_pattern_cached(el: &IUIAutomationElement, include_value: bool) -> Option<bool> {
    for &property in super::HITTEST_ACTION_PATTERN_PROPS {
        if !include_value && property == access::UIA_IsValuePatternAvailablePropertyId {
            continue;
        }
        let value = unsafe { el.GetCachedPropertyValue(property) }.ok()?;
        if bool::try_from(&value).ok()? {
            return Some(true);
        }
    }
    Some(false)
}
