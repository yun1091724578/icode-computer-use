// Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};

use windows::Win32::Foundation::{BOOL, RECT};
use windows::Win32::UI::Accessibility::{
    self as access, UIA_CustomControlTypeId, UIA_GroupControlTypeId, UIA_PaneControlTypeId,
};
use windows::core::{BSTR, VARIANT};

use crate::protocol::{Bounds, HelperError, UiElement};

use super::super::Dispatch;
use super::actions::{
    ClickBackend, allow_hid_text_input, check_value_pattern_absent, commit_button, commit_value,
    dispatch_click_route, dispatch_expand_collapse, invoke_provider, prepare_append_value,
    push_name_eligible, query_pattern_with,
};
use super::hittest::{HitNodeMeta, HitStep, verify_hit_path};
use super::snapshot::{
    classify_expand_state, control_name, control_type_label, expose_range_value,
    format_range_value, is_interactive_control, is_structural_wrapper, parse_element_bounds,
    should_keep_element, variant_bool, variant_bstr, variant_i4,
};
use super::{
    ControlIdentity, PublishedClickRoute, Sample, UiaContext, contains_unique_identity,
    mark_changed_elements,
};

#[test]
fn uia_context_initializes_snapshot_and_hittest_cache_requests() {
    let ctx = UiaContext::new().expect("UiaContext::new must build both cache requests");
    let _root = ctx.root_element();
}

#[test]
fn failed_identity_reads_are_not_empty_labels() {
    let mut sample = Sample::default();
    assert_eq!(control_name(BSTR::from(" Prepare ")), "Prepare");
    assert_eq!(
        control_name(sample.required(Ok(BSTR::default())).unwrap()),
        ""
    );
    assert_eq!(sample.truncated, 0);
    assert!(
        sample
            .required::<BSTR>(Err(windows::core::Error::empty()))
            .is_none()
    );
    assert_eq!(sample.truncated, 1);
}

#[test]
fn cached_property_com_errors_increment_truncated_while_empty_values_do_not() {
    let mut sample = Sample::default();
    assert_eq!(sample.optional_bool(Ok(BOOL(0))), Some(false));
    assert_eq!(sample.optional_bool(Ok(BOOL(1))), Some(true));
    assert!(!sample.cached_bool_prop(Ok(VARIANT::default())));
    assert!(!sample.cached_bool_prop(Ok(VARIANT::from(false))));
    assert!(sample.cached_bool_prop(Ok(VARIANT::from(true))));
    assert_eq!(sample.required(Ok(RECT::default())), Some(RECT::default()));
    assert_eq!(sample.truncated, 0);

    assert_eq!(
        sample.optional_bool(Err(windows::core::Error::empty())),
        None
    );
    assert_eq!(sample.truncated, 1);
    assert!(!sample.cached_bool_prop(Err(windows::core::Error::empty())));
    assert_eq!(sample.truncated, 2);
    assert!(
        sample
            .required::<RECT>(Err(windows::core::Error::empty()))
            .is_none()
    );
    assert_eq!(sample.truncated, 3);
}

#[test]
fn zero_size_text_labels_are_retained_and_bounds_com_errors_mark_sample_incomplete() {
    let empty_rect = RECT {
        left: 10,
        top: 20,
        right: 10,
        bottom: 20,
    };
    assert_eq!(parse_element_bounds(empty_rect), None);
    let sized_rect = RECT {
        left: 10,
        top: 20,
        right: 130,
        bottom: 44,
    };
    let sized = parse_element_bounds(sized_rect).expect("positive rect yields bounds");

    // 1. Bounds COM read failure increments sample.truncated so callers fail closed.
    let mut failed_sample = Sample::default();
    assert!(
        failed_sample
            .required::<RECT>(Err(windows::core::Error::empty()))
            .is_none()
    );
    assert_eq!(failed_sample.truncated, 1);

    // 2. Zero-size readable static text label is retained with bounds=None (sample stays complete).
    assert!(should_keep_element(
        access::UIA_TextControlTypeId.0,
        "Submitted 42",
        "",
        None,
        false,
    ));
    // Empty text label is still dropped.
    assert!(!should_keep_element(
        access::UIA_TextControlTypeId.0,
        "",
        "",
        None,
        false,
    ));
    // Zero-size non-interactive generic control without patterns is still dropped, while sized one is kept.
    assert!(!should_keep_element(
        UIA_PaneControlTypeId.0,
        "Hidden Container",
        "",
        None,
        false,
    ));
    assert!(should_keep_element(
        UIA_PaneControlTypeId.0,
        "Visible Container",
        "",
        Some(&sized),
        false,
    ));
    // Zero-size custom controls with ValuePattern/TogglePattern/Expand/RangeValue remain retained.
    assert!(should_keep_element(
        UIA_CustomControlTypeId.0,
        "Custom Switch",
        "",
        None,
        true,
    ));
    assert!(should_keep_element(
        UIA_CustomControlTypeId.0,
        "",
        "",
        None,
        true,
    ));
    // Zero-size interactive controls (including SplitButton & DataItem) remain retained.
    for interactive in [
        access::UIA_ButtonControlTypeId.0,
        access::UIA_SplitButtonControlTypeId.0,
        access::UIA_DataItemControlTypeId.0,
    ] {
        assert!(should_keep_element(interactive, "Item", "", None, false));
    }
}

#[test]
fn splitbutton_dataitem_and_range_value_formatting_are_supported() {
    assert_eq!(
        control_type_label(access::UIA_SplitButtonControlTypeId.0),
        "splitbutton"
    );
    assert_eq!(
        control_type_label(access::UIA_DataItemControlTypeId.0),
        "dataitem"
    );
    assert!(is_interactive_control(
        access::UIA_SplitButtonControlTypeId.0
    ));
    assert!(is_interactive_control(access::UIA_DataItemControlTypeId.0));
    // Interactive controls are never elided as structural wrappers even with children.
    assert!(!is_structural_wrapper(
        access::UIA_SplitButtonControlTypeId.0,
        false,
        false,
        true
    ));
    assert!(!is_structural_wrapper(
        access::UIA_DataItemControlTypeId.0,
        false,
        false,
        true
    ));

    // RangeValue formatting: clean integer representation, finite decimals, reject NaN/inf.
    assert_eq!(format_range_value(50.0).as_deref(), Some("50"));
    assert_eq!(format_range_value(-0.0).as_deref(), Some("0"));
    assert_eq!(format_range_value(-12.0).as_deref(), Some("-12"));
    assert_eq!(format_range_value(3.75).as_deref(), Some("3.75"));
    assert_eq!(format_range_value(f64::NAN), None);
    assert_eq!(format_range_value(f64::INFINITY), None);
    assert_eq!(format_range_value(f64::NEG_INFINITY), None);

    // RangeValue exposure excludes ScrollBar, password controls, and controls with ValuePattern,
    // while allowing Slider/Spinner/ProgressBar display values without preventing ScrollBar elision.
    assert!(expose_range_value(
        access::UIA_SliderControlTypeId.0,
        false,
        true,
        true
    ));
    assert!(expose_range_value(
        access::UIA_ProgressBarControlTypeId.0,
        false,
        true,
        true
    ));
    assert!(!expose_range_value(
        access::UIA_ScrollBarControlTypeId.0,
        false,
        true,
        true
    ));
    assert!(!expose_range_value(
        access::UIA_SliderControlTypeId.0,
        true,
        true,
        true
    ));
    assert!(!expose_range_value(
        access::UIA_SliderControlTypeId.0,
        false,
        true,
        false
    ));
    // ScrollBar stays elided as a structural wrapper and unnamed 0x0 scrollbars are not retained.
    assert!(is_structural_wrapper(
        access::UIA_ScrollBarControlTypeId.0,
        false,
        false,
        true
    ));
    assert!(!should_keep_element(
        access::UIA_ScrollBarControlTypeId.0,
        "",
        "",
        None,
        false
    ));
}

#[test]
fn contains_unique_identity_fails_closed_on_unknown_or_duplicate_matches() {
    use ControlIdentity::{Different, Same, Unknown};

    assert!(contains_unique_identity([Different, Same, Different]));
    assert!(!contains_unique_identity([Different, Different]));
    assert!(!contains_unique_identity([Same, Same]));
    assert!(!contains_unique_identity([Same, Unknown]));
    assert!(!contains_unique_identity([Unknown, Same]));
    assert!(!contains_unique_identity([Unknown]));
}

#[test]
fn typed_variant_extractors_reject_empty_and_mismatched_types_without_default_coercion() {
    let empty = VARIANT::default();
    assert_eq!(variant_bstr(&empty), None);
    assert_eq!(variant_i4(&empty), None);
    assert_eq!(variant_bool(&empty), None);

    // Explicit empty string, 0 (ToggleState_Off), and false remain accepted when exact VT matches.
    assert_eq!(
        variant_bstr(&VARIANT::from(BSTR::from(""))),
        Some(String::new())
    );
    assert_eq!(
        variant_bstr(&VARIANT::from(BSTR::from("ok"))),
        Some("ok".into())
    );
    assert_eq!(variant_bstr(&VARIANT::from(0i32)), None);

    assert_eq!(variant_i4(&VARIANT::from(0i32)), Some(0));
    assert_eq!(variant_i4(&VARIANT::from(1i32)), Some(1));
    assert_eq!(variant_i4(&VARIANT::from(false)), None);

    assert_eq!(variant_bool(&VARIANT::from(false)), Some(false));
    assert_eq!(variant_bool(&VARIANT::from(true)), Some(true));
    assert_eq!(variant_bool(&VARIANT::from(0i32)), None);
}

#[test]
fn mark_changed_elements_handles_insertions_expansions_and_duplicates_without_shift_cascade() {
    let make = |role: &str, name: &str, value: &str, y: i32| UiElement {
        window_id: "w:1:1:1".into(),
        role: role.into(),
        name: name.into(),
        value: value.into(),
        bounds: Some(Bounds {
            x: 10,
            y,
            width: 100,
            height: 24,
        }),
        ..Default::default()
    };

    // 1. Initial publish (previous empty): nothing marked changed.
    let mut initial = vec![
        make("button", "Save", "", 40),
        make("edit", "Title", "Draft", 80),
        make("button", "Delete", "", 120),
    ];
    mark_changed_elements(&[], &mut initial);
    assert!(initial.iter().all(|e| !e.changed));

    // 2. Banner inserted at index 0: ONLY the new banner is marked changed; shifted items stay false.
    let mut after_banner = vec![
        make("text", "Saved!", "", 10),
        make("button", "Save", "", 40),
        make("edit", "Title", "Draft", 80),
        make("button", "Delete", "", 120),
    ];
    mark_changed_elements(&initial, &mut after_banner);
    assert_eq!(
        after_banner.iter().map(|e| e.changed).collect::<Vec<_>>(),
        vec![true, false, false, false]
    );

    // 3. Expanding a node in the middle: changed parent + newly inserted children are true;
    //    unchanged siblings before and after remain false.
    let mut collapsed_parent = make("treeitem", "Folder", "", 40);
    collapsed_parent.states.push("expanded=false".into());
    let prev_tree = vec![
        make("text", "Header", "", 10),
        collapsed_parent,
        make("button", "Footer", "", 200),
    ];
    let mut expanded_parent = make("treeitem", "Folder", "", 40);
    expanded_parent.states.push("expanded=true".into());
    let mut after_expand = vec![
        make("text", "Header", "", 10),
        expanded_parent,
        make("treeitem", "Child A", "", 70),
        make("treeitem", "Child B", "", 100),
        make("button", "Footer", "", 200),
    ];
    mark_changed_elements(&prev_tree, &mut after_expand);
    assert_eq!(
        after_expand.iter().map(|e| e.changed).collect::<Vec<_>>(),
        vec![false, true, true, true, false]
    );

    // 4. Duplicate identical controls: adding a 3rd identical item flags ONLY the 3rd one.
    let dup = make("button", "Row Action", "", 50);
    let prev_dups = vec![dup.clone(), dup.clone()];
    let mut next_dups = vec![dup.clone(), dup.clone(), dup];
    mark_changed_elements(&prev_dups, &mut next_dups);
    assert_eq!(
        next_dups.iter().map(|e| e.changed).collect::<Vec<_>>(),
        vec![false, false, true]
    );
}

#[test]
fn cancellation_during_property_read_prevents_write() {
    let cancel = AtomicBool::new(false);
    let read_property = || {
        cancel.store(true, Ordering::SeqCst);
        Some(false)
    };
    assert!(
        commit_value(Dispatch::quiet(&cancel), read_property(), || panic!(
            "unexpected write"
        ))
        .is_err()
    );
}

#[test]
fn commit_value_fails_closed_when_readonly_unreadable() {
    let cancel = AtomicBool::new(false);
    let err = commit_value(Dispatch::quiet(&cancel), None, || {
        panic!("must not write on unreadable readonly")
    })
    .unwrap_err();
    assert_eq!(err.code, "blocked");
    let ro_err = commit_value(Dispatch::quiet(&cancel), Some(true), || {
        panic!("must not write readonly")
    })
    .unwrap_err();
    assert_eq!(ro_err.code, "blocked");
    let mut wrote = false;
    commit_value(Dispatch::quiet(&cancel), Some(false), || {
        wrote = true;
        Ok(())
    })
    .unwrap();
    assert!(wrote);
}

#[test]
fn value_pattern_absence_and_password_append_fail_closed() {
    // Published read-only or published ValuePattern MUST NEVER fall back to HID.
    assert_eq!(
        check_value_pattern_absent(true, true).unwrap_err().code,
        "blocked"
    );
    assert_eq!(
        check_value_pattern_absent(false, true).unwrap_err().code,
        "blocked"
    );
    assert_eq!(
        check_value_pattern_absent(true, false).unwrap_err().code,
        "stale_ref"
    );
    assert!(check_value_pattern_absent(false, false).is_ok());

    let cancel = AtomicBool::new(false);
    let gate = Dispatch::quiet(&cancel);

    // clear=false on a password field blocks BEFORE CurrentValue() is ever invoked.
    let err = prepare_append_value(
        gate,
        || Ok(BOOL(1)),
        || panic!("must not read password CurrentValue"),
        "suffix",
    )
    .unwrap_err();
    assert_eq!(err.code, "blocked");

    // clear=false when CurrentIsPassword() fails with COM error blocks BEFORE CurrentValue().
    let err = prepare_append_value(
        gate,
        || Err(windows::core::Error::empty()),
        || panic!("must not read CurrentValue when IsPassword failed"),
        "suffix",
    )
    .unwrap_err();
    assert_eq!(err.code, "blocked");

    // Takeover arriving during CurrentIsPassword() aborts with human_takeover before CurrentValue().
    let took_over = Cell::new(false);
    let tk_gate = Dispatch {
        cancel: &cancel,
        activity: &|| {
            if took_over.get() {
                Err(HelperError::new("human_takeover", "user moved mouse"))
            } else {
                Ok(())
            }
        },
    };
    let tk_err = prepare_append_value(
        tk_gate,
        || {
            took_over.set(true);
            Ok(BOOL(0))
        },
        || panic!("must not read CurrentValue after takeover"),
        "suffix",
    )
    .unwrap_err();
    assert_eq!(tk_err.code, "human_takeover");

    // Non-password control with unreadable existing value returns unavailable.
    let unavail = prepare_append_value(
        gate,
        || Ok(BOOL(0)),
        || Err(windows::core::Error::empty()),
        "suffix",
    )
    .unwrap_err();
    assert_eq!(unavail.code, "unavailable");

    // Non-password control appends cleanly.
    let appended =
        prepare_append_value(gate, || Ok(BOOL(0)), || Ok(BSTR::from("hello ")), "world").unwrap();
    assert_eq!(appended, "hello world");
}

#[test]
fn hid_text_input_allowlist_blocks_buttons_checkboxes_and_non_text_controls() {
    // Non-text interactive controls must be blocked before any HID click (even if TextPattern is reported).
    for non_text in [
        access::UIA_ButtonControlTypeId.0,
        access::UIA_SplitButtonControlTypeId.0,
        access::UIA_DataItemControlTypeId.0,
        access::UIA_CheckBoxControlTypeId.0,
        access::UIA_RadioButtonControlTypeId.0,
        access::UIA_HyperlinkControlTypeId.0,
        access::UIA_MenuItemControlTypeId.0,
        access::UIA_TabItemControlTypeId.0,
        access::UIA_SliderControlTypeId.0,
        access::UIA_TextControlTypeId.0,
    ] {
        let err = allow_hid_text_input(Some(non_text), false, None)
            .expect_err("non-text control must be rejected before HID click");
        assert_eq!(err.code, "blocked");
        let err_tp = allow_hid_text_input(Some(non_text), true, None)
            .expect_err("explicit non-text role must stay rejected even with TextPattern");
        assert_eq!(err_tp.code, "blocked");
        let err_vp = allow_hid_text_input(Some(non_text), false, Some(Some(false))).expect_err(
            "explicit non-text role must stay rejected even with writable ValuePattern",
        );
        assert_eq!(err_vp.code, "blocked");
    }

    // Unreadable control type or generic control without TextPattern/ValuePattern fails closed.
    assert_eq!(
        allow_hid_text_input(None, false, None).unwrap_err().code,
        "blocked"
    );
    assert_eq!(
        allow_hid_text_input(Some(UIA_PaneControlTypeId.0), false, None)
            .unwrap_err()
            .code,
        "blocked"
    );

    // Select-only ComboBox (no writable ValuePattern) must be blocked before any HID click/focus.
    assert_eq!(
        allow_hid_text_input(Some(access::UIA_ComboBoxControlTypeId.0), false, None)
            .unwrap_err()
            .code,
        "blocked"
    );
    assert_eq!(
        allow_hid_text_input(Some(access::UIA_ComboBoxControlTypeId.0), true, None)
            .unwrap_err()
            .code,
        "blocked"
    );
    assert_eq!(
        allow_hid_text_input(
            Some(access::UIA_ComboBoxControlTypeId.0),
            false,
            Some(Some(true))
        )
        .unwrap_err()
        .code,
        "blocked"
    );

    // Editable text roles, writable ComboBox, and custom editors with TextPattern/writable ValuePattern remain allowed.
    allow_hid_text_input(Some(access::UIA_EditControlTypeId.0), false, None).unwrap();
    allow_hid_text_input(Some(access::UIA_DocumentControlTypeId.0), false, None).unwrap();
    allow_hid_text_input(
        Some(access::UIA_ComboBoxControlTypeId.0),
        false,
        Some(Some(false)),
    )
    .unwrap();
    allow_hid_text_input(Some(UIA_CustomControlTypeId.0), true, None).unwrap();
    allow_hid_text_input(Some(UIA_CustomControlTypeId.0), false, Some(Some(false))).unwrap();

    // Read-only or unreadable ValuePattern fails closed.
    assert_eq!(
        allow_hid_text_input(
            Some(access::UIA_EditControlTypeId.0),
            false,
            Some(Some(true))
        )
        .unwrap_err()
        .code,
        "blocked"
    );
    assert_eq!(
        allow_hid_text_input(Some(access::UIA_EditControlTypeId.0), false, Some(None))
            .unwrap_err()
            .code,
        "blocked"
    );
}

#[test]
fn type_ref_dispatch_sequence_blocks_select_only_combobox_with_zero_clicks_and_typing() {
    fn simulate_type_ref(
        ctrl_type: i32,
        has_text_pattern: bool,
        value_read_only: Option<Option<bool>>,
    ) -> (Result<&'static str, HelperError>, usize, usize) {
        let mut clicks = 0usize;
        let mut keystrokes = 0usize;
        if let Some(ro) = value_read_only {
            let cancel = AtomicBool::new(false);
            let res = commit_value(Dispatch::quiet(&cancel), ro, || Ok(()));
            return (res.map(|()| "uia_value"), clicks, keystrokes);
        }
        if let Err(err) = allow_hid_text_input(Some(ctrl_type), has_text_pattern, None) {
            return (Err(err), clicks, keystrokes);
        }
        clicks += 1;
        keystrokes += 1;
        (Ok("hid"), clicks, keystrokes)
    }

    // Select-only ComboBox (no ValuePattern): blocked before any click or typing.
    let (sel_only, clicks, keys) =
        simulate_type_ref(access::UIA_ComboBoxControlTypeId.0, false, None);
    assert_eq!(sel_only.unwrap_err().code, "blocked");
    assert_eq!((clicks, keys), (0, 0));

    // Read-only ComboBox: blocked with zero clicks and zero typing.
    let (ro_combo, clicks, keys) =
        simulate_type_ref(access::UIA_ComboBoxControlTypeId.0, false, Some(Some(true)));
    assert_eq!(ro_combo.unwrap_err().code, "blocked");
    assert_eq!((clicks, keys), (0, 0));

    // Editable ComboBox with writable ValuePattern: succeeds via uia_value with zero clicks.
    let (rw_combo, clicks, keys) = simulate_type_ref(
        access::UIA_ComboBoxControlTypeId.0,
        false,
        Some(Some(false)),
    );
    assert_eq!(rw_combo.unwrap(), "uia_value");
    assert_eq!((clicks, keys), (0, 0));

    // Editable Edit without ValuePattern: still uses HID fallback cleanly.
    let (hid_edit, clicks, keys) = simulate_type_ref(access::UIA_EditControlTypeId.0, false, None);
    assert_eq!(hid_edit.unwrap(), "hid");
    assert_eq!((clicks, keys), (1, 1));
}

#[test]
fn structural_wrapper_elides_layout_containers_but_preserves_semantic_and_leaf_nodes() {
    // Electron/Chromium/WinUI layout containers with children and no UIA patterns are elided.
    assert!(is_structural_wrapper(
        UIA_PaneControlTypeId.0,
        false,
        false,
        true
    ));
    assert!(is_structural_wrapper(
        UIA_CustomControlTypeId.0,
        false,
        false,
        true
    ));
    assert!(is_structural_wrapper(
        UIA_GroupControlTypeId.0,
        false,
        false,
        true
    ));

    // Leaf custom controls (no children) are preserved.
    assert!(!is_structural_wrapper(
        UIA_PaneControlTypeId.0,
        false,
        false,
        false
    ));
    assert!(!is_structural_wrapper(
        UIA_CustomControlTypeId.0,
        false,
        false,
        false
    ));

    // Any container exposing a UIA pattern or password flag is preserved.
    assert!(!is_structural_wrapper(
        UIA_PaneControlTypeId.0,
        true,
        false,
        true
    ));
    assert!(!is_structural_wrapper(
        UIA_CustomControlTypeId.0,
        false,
        true,
        true
    ));

    // Semantic controls (Document, Button, Edit, ListItem, Text, Window) are always preserved.
    for semantic in [
        access::UIA_DocumentControlTypeId.0,
        access::UIA_ButtonControlTypeId.0,
        access::UIA_EditControlTypeId.0,
        access::UIA_ListItemControlTypeId.0,
        access::UIA_TextControlTypeId.0,
        access::UIA_WindowControlTypeId.0,
    ] {
        assert!(!is_structural_wrapper(semantic, false, false, true));
    }
}

#[test]
fn verify_hit_path_accepts_direct_and_decorative_descendants_but_rejects_actionable_children_and_siblings()
 {
    let decorative_text = HitNodeMeta {
        control_type: access::UIA_TextControlTypeId.0,
        has_action_pattern: false,
        keyboard_focusable: false,
    };
    let decorative_group = HitNodeMeta {
        control_type: UIA_GroupControlTypeId.0,
        has_action_pattern: false,
        keyboard_focusable: false,
    };
    let child_button = HitNodeMeta {
        control_type: access::UIA_ButtonControlTypeId.0,
        has_action_pattern: true,
        keyboard_focusable: true,
    };
    let child_splitbutton = HitNodeMeta {
        control_type: access::UIA_SplitButtonControlTypeId.0,
        has_action_pattern: false,
        keyboard_focusable: false,
    };
    let child_dataitem = HitNodeMeta {
        control_type: access::UIA_DataItemControlTypeId.0,
        has_action_pattern: false,
        keyboard_focusable: false,
    };
    let custom_invoke_group = HitNodeMeta {
        control_type: UIA_GroupControlTypeId.0,
        has_action_pattern: true,
        keyboard_focusable: false,
    };
    let custom_focusable_pane = HitNodeMeta {
        control_type: UIA_PaneControlTypeId.0,
        has_action_pattern: false,
        keyboard_focusable: true,
    };
    let combo_edit = HitNodeMeta {
        control_type: access::UIA_EditControlTypeId.0,
        has_action_pattern: true,
        keyboard_focusable: true,
    };

    let run_path = |target_type: Option<i32>, steps: &[HitStep]| {
        verify_hit_path(target_type, 24, 150, 200, |hop| steps.get(hop).copied())
    };

    // 1. Direct hit on target container -> Ok.
    assert!(
        run_path(
            Some(access::UIA_DocumentControlTypeId.0),
            &[HitStep::Target]
        )
        .is_ok()
    );

    // 2. Purely decorative Text/Group child inside Button or Document -> Ok.
    assert!(
        run_path(
            Some(access::UIA_ButtonControlTypeId.0),
            &[
                HitStep::Descendant(decorative_text),
                HitStep::Descendant(decorative_group),
                HitStep::Target,
            ],
        )
        .is_ok()
    );

    // 3. Independent actionable child (including SplitButton & DataItem) inside Document -> Err(stale_ref).
    for path in [
        vec![HitStep::Descendant(child_button), HitStep::Target],
        vec![HitStep::Descendant(child_splitbutton), HitStep::Target],
        vec![HitStep::Descendant(child_dataitem), HitStep::Target],
        vec![
            HitStep::Descendant(HitNodeMeta {
                control_type: access::UIA_ScrollBarControlTypeId.0,
                ..decorative_group
            }),
            HitStep::Target,
        ],
        vec![
            HitStep::Descendant(decorative_text),
            HitStep::Descendant(child_button),
            HitStep::Target,
        ],
        vec![HitStep::Descendant(custom_invoke_group), HitStep::Target],
        vec![HitStep::Descendant(custom_focusable_pane), HitStep::Target],
        vec![HitStep::Unreadable, HitStep::Target],
    ] {
        let mut clicks = 0usize;
        let res = run_path(Some(access::UIA_DocumentControlTypeId.0), &path);
        if res.is_ok() {
            clicks += 1;
        }
        assert_eq!(clicks, 0);
        assert_eq!(res.unwrap_err().code, "stale_ref");
    }

    for edit in [HitStep::Descendant(combo_edit), HitStep::ComboEditor] {
        let path = [edit, HitStep::Descendant(decorative_group), HitStep::Target];
        assert!(run_path(Some(access::UIA_ComboBoxControlTypeId.0), &path).is_err());
    }
    assert!(
        run_path(
            Some(access::UIA_ComboBoxControlTypeId.0),
            &[HitStep::Descendant(combo_edit), HitStep::Target]
        )
        .is_err()
    );

    // 4. Win32 ComboBox intrinsic child Edit -> Ok when reaching ComboBox, Err when Edit is unrelated.
    assert!(
        run_path(
            Some(access::UIA_ComboBoxControlTypeId.0),
            &[HitStep::ComboEditor, HitStep::Target],
        )
        .is_ok()
    );
    assert_eq!(
        run_path(
            Some(access::UIA_DocumentControlTypeId.0),
            &[HitStep::Descendant(combo_edit), HitStep::Target],
        )
        .unwrap_err()
        .code,
        "stale_ref"
    );

    // 5. Unrelated sibling / desktop (never reaches Target) -> Err(stale_ref) with 0 clicks.
    let mut sibling_clicks = 0usize;
    let sibling_res = run_path(
        Some(access::UIA_ButtonControlTypeId.0),
        &[
            HitStep::Descendant(decorative_text),
            HitStep::Descendant(decorative_group),
        ],
    );
    if sibling_res.is_ok() {
        sibling_clicks += 1;
    }
    assert_eq!(sibling_clicks, 0);
    assert_eq!(sibling_res.unwrap_err().code, "stale_ref");
}

#[test]
fn cancelled_native_control_check_never_clicks_and_unnamed_push_button_falls_back() {
    use windows::Win32::UI::WindowsAndMessaging::{BS_AUTOCHECKBOX, BS_PUSHBUTTON};

    // Unnamed push button before a checkpoint is ineligible for native BM_CLICK so it falls back
    // to try_uia_invoke instead of hard-failing with blocked.
    assert!(!push_name_eligible(Some("")));
    assert!(push_name_eligible(Some("Submit")));
    assert!(push_name_eligible(None));

    for (kind, push) in [(BS_PUSHBUTTON, true), (BS_AUTOCHECKBOX, false)] {
        let cancel = AtomicBool::new(false);
        let mut clicks = 0;
        let result = commit_button(
            kind,
            push,
            PublishedClickRoute::Other,
            Dispatch::quiet(&cancel),
            || {
                cancel.store(true, Ordering::SeqCst);
                Ok(())
            },
            || {
                clicks += 1;
                Ok(true)
            },
        );
        assert!(result.is_err());
        assert_eq!(clicks, 0, "kind={kind}");
    }

    // Native checkpoint push-button activation MUST enforce published_click_route compatibility.
    let cancel = AtomicBool::new(false);
    for drifted in [
        PublishedClickRoute::Expand,
        PublishedClickRoute::Select,
        PublishedClickRoute::Toggle,
    ] {
        let mut clicks = 0;
        let err = commit_button(
            BS_PUSHBUTTON,
            true,
            drifted,
            Dispatch::quiet(&cancel),
            || panic!("verify must not run after incompatible published route"),
            || {
                clicks += 1;
                Ok(true)
            },
        )
        .unwrap_err();
        assert_eq!(err.code, "stale_ref");
        assert_eq!(clicks, 0);
    }
    for compat in [PublishedClickRoute::Invoke, PublishedClickRoute::Other] {
        let mut clicks = 0;
        let activated = commit_button(
            BS_PUSHBUTTON,
            true,
            compat,
            Dispatch::quiet(&cancel),
            || Ok(()),
            || {
                clicks += 1;
                Ok(true)
            },
        )
        .unwrap();
        assert!(activated && clicks == 1);
    }
}

#[test]
fn transient_foreground_between_provider_reads_revokes_write_and_submit() {
    let cancel = AtomicBool::new(false);
    for exposed in [false, true] {
        for submit in [false, true] {
            let input = super::super::input::InputController::new();
            let foreground = Cell::new(false);
            let changed = Cell::new(false);
            let gate = Dispatch {
                cancel: &cancel,
                activity: &|| {
                    if input.watch(foreground.get()) && changed.get() {
                        return Err(HelperError::new("human_takeover", "physical input"));
                    }
                    Ok(())
                },
            };
            gate.check().unwrap();
            let mut field = String::from("draft");
            let original = gate
                .read({
                    foreground.set(exposed);
                    field.clone()
                })
                .unwrap();
            foreground.set(false);
            changed.set(true);
            field.push_str("+human");
            let mut calls = 0;
            let result = if submit {
                super::super::guards::commit_guarded(gate, true, || {
                    calls += 1;
                    Ok(())
                })
            } else {
                commit_value(gate, Some(false), || {
                    calls += 1;
                    field = format!("{original}+agent");
                    Ok(())
                })
            };
            assert_eq!(calls, usize::from(!exposed));
            if exposed {
                assert_eq!(result.unwrap_err().code, "human_takeover");
                assert_eq!(field, "draft+human");
            } else {
                result.unwrap();
            }
        }
    }
}

#[test]
fn activity_during_final_property_read_revokes_ui_actions() {
    let cancel = AtomicBool::new(false);
    for foreground in [true, false] {
        let changed = Cell::new(false);
        let check = || {
            if foreground && changed.get() {
                Err(HelperError::new("human_takeover", "physical input"))
            } else {
                Ok(())
            }
        };
        let gate = Dispatch {
            cancel: &cancel,
            activity: &check,
        };
        let mut field = String::from("draft");
        let planned = format!("{field}+agent");
        let mut writes = 0;
        let result = commit_value(
            gate,
            {
                field.push_str("+human");
                changed.set(true);
                Some(false)
            },
            || {
                writes += 1;
                field = planned;
                Ok(())
            },
        );
        if foreground {
            assert_eq!(result.unwrap_err().code, "human_takeover");
            assert_eq!(field, "draft+human");
        } else {
            result.unwrap();
        }
        assert_eq!(writes, usize::from(!foreground));
        changed.set(false);
        let mut calls = 0;
        let result = super::super::guards::commit_guarded(
            gate,
            {
                changed.set(true);
                true
            },
            || {
                calls += 1;
                Ok(())
            },
        );
        if foreground {
            assert_eq!(result.unwrap_err().code, "human_takeover");
        } else {
            result.unwrap();
        }
        assert_eq!(calls, usize::from(!foreground));
        for route in [
            "uia_invoke",
            "uia_toggle",
            "uia_select",
            "uia_expand",
            "uia_collapse",
        ] {
            let mut dispatched = false;
            let result = invoke_provider(gate, route, || {
                dispatched = true;
                Ok(())
            });
            assert_eq!(dispatched, !foreground);
            if foreground {
                assert_eq!(result.unwrap_err().code, "human_takeover");
            } else {
                assert_eq!(result.unwrap(), Some(route));
            }
        }
    }
}

#[derive(Default)]
struct MockClickBackend {
    has_invoke: bool,
    has_toggle: bool,
    has_select: bool,
    has_expand: bool,
    invoke_err: Option<&'static str>,
    expand_state: access::ExpandCollapseState,
    invoked: Cell<usize>,
    toggled: Cell<usize>,
    selected: Cell<usize>,
    expanded: Cell<usize>,
    collapsed: Cell<usize>,
}

impl ClickBackend for MockClickBackend {
    type Invoke = ();
    type Toggle = ();
    type Select = ();
    type Expand = ();

    fn query_invoke(&self) -> Result<Option<()>, HelperError> {
        if let Some(code) = self.invoke_err {
            return Err(HelperError::new(code, "simulated pattern error"));
        }
        Ok(self.has_invoke.then_some(()))
    }

    fn do_invoke(&self, (): ()) -> windows::core::Result<()> {
        self.invoked.set(self.invoked.get() + 1);
        Ok(())
    }

    fn query_toggle(&self) -> Result<Option<()>, HelperError> {
        Ok(self.has_toggle.then_some(()))
    }

    fn do_toggle(&self, (): ()) -> windows::core::Result<()> {
        self.toggled.set(self.toggled.get() + 1);
        Ok(())
    }

    fn query_select(&self) -> Result<Option<()>, HelperError> {
        Ok(self.has_select.then_some(()))
    }

    fn do_select(&self, (): ()) -> windows::core::Result<()> {
        self.selected.set(self.selected.get() + 1);
        Ok(())
    }

    fn query_expand(&self) -> Result<Option<()>, HelperError> {
        Ok(self.has_expand.then_some(()))
    }

    fn read_expand_state(&self, (): &()) -> windows::core::Result<access::ExpandCollapseState> {
        Ok(self.expand_state)
    }

    fn do_expand(&self, (): &()) -> windows::core::Result<()> {
        self.expanded.set(self.expanded.get() + 1);
        Ok(())
    }

    fn do_collapse(&self, (): &()) -> windows::core::Result<()> {
        self.collapsed.set(self.collapsed.get() + 1);
        Ok(())
    }
}

#[test]
fn expand_collapse_classification_retention_and_dispatch_cover_all_states_and_errors() {
    assert_eq!(
        classify_expand_state(Some(access::ExpandCollapseState_Collapsed.0)),
        (Some("expanded=false"), true)
    );
    assert_eq!(
        classify_expand_state(Some(access::ExpandCollapseState_Expanded.0)),
        (Some("expanded=true"), true)
    );
    assert_eq!(
        classify_expand_state(Some(access::ExpandCollapseState_PartiallyExpanded.0)),
        (Some("expanded=partial"), true)
    );
    assert_eq!(
        classify_expand_state(Some(access::ExpandCollapseState_LeafNode.0)),
        (None, false)
    );
    assert_eq!(classify_expand_state(Some(99)), (None, false));
    assert_eq!(classify_expand_state(None), (None, false));

    // Custom expandable container (Group/Custom) with actionable ExpandCollapse is never dropped.
    assert!(should_keep_element(
        UIA_GroupControlTypeId.0,
        "",
        "",
        None,
        true
    ));
    assert!(!should_keep_element(
        UIA_GroupControlTypeId.0,
        "",
        "",
        None,
        false
    ));
    assert!(!is_structural_wrapper(
        UIA_GroupControlTypeId.0,
        true,
        false,
        true
    ));

    let cancel = AtomicBool::new(false);
    let gate = Dispatch::quiet(&cancel);

    // 1. Collapsed & PartiallyExpanded -> Expand() -> uia_expand.
    for state in [
        access::ExpandCollapseState_Collapsed,
        access::ExpandCollapseState_PartiallyExpanded,
    ] {
        let expanded = Cell::new(0usize);
        let collapsed = Cell::new(0usize);
        let route = dispatch_expand_collapse(
            gate,
            true,
            || Ok(state),
            || {
                expanded.set(expanded.get() + 1);
                Ok(())
            },
            || {
                collapsed.set(collapsed.get() + 1);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(route, Some("uia_expand"));
        assert_eq!((expanded.get(), collapsed.get()), (1, 0));
    }

    // 2. Expanded -> Collapse() -> uia_collapse.
    let expanded = Cell::new(0usize);
    let collapsed = Cell::new(0usize);
    let route = dispatch_expand_collapse(
        gate,
        true,
        || Ok(access::ExpandCollapseState_Expanded),
        || {
            expanded.set(expanded.get() + 1);
            Ok(())
        },
        || {
            collapsed.set(collapsed.get() + 1);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(route, Some("uia_collapse"));
    assert_eq!((expanded.get(), collapsed.get()), (0, 1));

    // 3. LeafNode: genuine leaf falls through (Ok(None)), whereas published_expandable drifts to stale_ref.
    assert_eq!(
        dispatch_expand_collapse(
            gate,
            false,
            || Ok(access::ExpandCollapseState_LeafNode),
            || panic!("must not expand leaf"),
            || panic!("must not collapse leaf"),
        )
        .unwrap(),
        None
    );
    assert_eq!(
        dispatch_expand_collapse(
            gate,
            true,
            || Ok(access::ExpandCollapseState_LeafNode),
            || panic!("must not expand drifted leaf"),
            || panic!("must not collapse drifted leaf"),
        )
        .unwrap_err()
        .code,
        "stale_ref"
    );

    // 4. Unreadable or unknown state fails closed with stale_ref (0 calls).
    assert_eq!(
        dispatch_expand_collapse(
            gate,
            true,
            || Err(windows::core::Error::empty()),
            || panic!("must not expand unreadable"),
            || panic!("must not collapse unreadable"),
        )
        .unwrap_err()
        .code,
        "stale_ref"
    );
    assert_eq!(
        dispatch_expand_collapse(
            gate,
            true,
            || Ok(access::ExpandCollapseState(99)),
            || panic!("must not expand unknown"),
            || panic!("must not collapse unknown"),
        )
        .unwrap_err()
        .code,
        "stale_ref"
    );

    // 5. COM failure after invoking Expand/Collapse returns uncertain (never falls back to HID).
    assert_eq!(
        dispatch_expand_collapse(
            gate,
            true,
            || Ok(access::ExpandCollapseState_Collapsed),
            || Err(windows::core::Error::empty()),
            || panic!("wrong action"),
        )
        .unwrap_err()
        .code,
        "uncertain"
    );

    // 6. Per-provider-read activity & cancellation checkpoints inside query_pattern_with.
    {
        // Availability COM error fails closed with stale_ref (never Ok(None)) and skips COM #2.
        let second_called = Cell::new(false);
        let com_err = query_pattern_with::<()>(
            gate,
            || Err(HelperError::new("stale_ref", "availability COM error")),
            || {
                second_called.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(com_err.code, "stale_ref");
        assert!(!second_called.get());

        // Takeover between COM #1 and COM #2 aborts immediately before COM #2.
        let takeover_after_first = Cell::new(false);
        let second_called = Cell::new(false);
        let tk_gate = Dispatch {
            cancel: &cancel,
            activity: &|| {
                if takeover_after_first.get() {
                    Err(HelperError::new("human_takeover", "user moved mouse"))
                } else {
                    Ok(())
                }
            },
        };
        let err = query_pattern_with::<()>(
            tk_gate,
            || {
                takeover_after_first.set(true);
                Ok(true)
            },
            || {
                second_called.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(err.code, "human_takeover");
        assert!(!second_called.get());

        // Cancellation between COM #1 and COM #2 aborts immediately before COM #2.
        let cancel_mid = AtomicBool::new(false);
        let second_called_c = Cell::new(false);
        let c_gate = Dispatch {
            cancel: &cancel_mid,
            activity: &|| Ok(()),
        };
        let c_err = query_pattern_with::<()>(
            c_gate,
            || {
                cancel_mid.store(true, Ordering::SeqCst);
                Ok(true)
            },
            || {
                second_called_c.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(c_err.code, "unavailable");
        assert!(!second_called_c.get());

        // Takeover occurring during a failing COM #2 beats stale_ref.
        let tk_on_second = Cell::new(false);
        let tk_gate2 = Dispatch {
            cancel: &cancel,
            activity: &|| {
                if tk_on_second.get() {
                    Err(HelperError::new("human_takeover", "user moved mouse"))
                } else {
                    Ok(())
                }
            },
        };
        let err2 = query_pattern_with::<()>(
            tk_gate2,
            || Ok(true),
            || {
                tk_on_second.set(true);
                Err(windows::core::Error::empty())
            },
        )
        .unwrap_err();
        assert_eq!(err2.code, "human_takeover");
    }

    // 7. Production dispatch drift through ClickBackend / dispatch_click_route:
    {
        let rev = MockClickBackend {
            has_expand: true,
            expand_state: access::ExpandCollapseState_Collapsed,
            ..Default::default()
        };
        assert_eq!(
            dispatch_click_route(PublishedClickRoute::Select, gate, &rev)
                .unwrap_err()
                .code,
            "stale_ref"
        );
        assert_eq!(rev.expanded.get(), 0);

        let fwd = MockClickBackend {
            has_invoke: true,
            ..Default::default()
        };
        assert_eq!(
            dispatch_click_route(PublishedClickRoute::Expand, gate, &fwd)
                .unwrap_err()
                .code,
            "stale_ref"
        );
        assert_eq!(fwd.invoked.get(), 0);

        let lost = MockClickBackend::default();
        assert_eq!(
            dispatch_click_route(PublishedClickRoute::Expand, gate, &lost)
                .unwrap_err()
                .code,
            "stale_ref"
        );

        let com_fail = MockClickBackend {
            invoke_err: Some("stale_ref"),
            ..Default::default()
        };
        assert_eq!(
            dispatch_click_route(PublishedClickRoute::Other, gate, &com_fail)
                .unwrap_err()
                .code,
            "stale_ref"
        );

        let ok_expand = MockClickBackend {
            has_expand: true,
            expand_state: access::ExpandCollapseState_Collapsed,
            ..Default::default()
        };
        assert_eq!(
            dispatch_click_route(PublishedClickRoute::Expand, gate, &ok_expand).unwrap(),
            Some("uia_expand")
        );
        assert_eq!(ok_expand.expanded.get(), 1);

        let ok_other = MockClickBackend::default();
        assert_eq!(
            dispatch_click_route(PublishedClickRoute::Other, gate, &ok_other).unwrap(),
            None
        );
    }
}
