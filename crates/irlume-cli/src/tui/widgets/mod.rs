// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Reusable zero-dependency TUI widgets (`TextInput`, elevated `ContextMenu`,
//! scrollable 2-column `InspectorPane`, and multi-step `WizardModal` stepper).

pub(super) mod context_menu;
pub(super) mod inspector_pane;
pub(super) mod text_input;
pub(super) mod wizard;

pub(super) use context_menu::{PageContextAction, PageContextMenu, PageContextMenuItem};
pub(super) use inspector_pane::{pose_heatbar_spans, InspectorItem, InspectorSpec};
pub(super) use text_input::{TextCursor, TextInput};
pub(super) use wizard::{render_wizard_header, ENROLL_WIZARD_STEPS};
