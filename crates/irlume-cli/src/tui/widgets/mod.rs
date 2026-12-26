// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Reusable zero-dependency TUI widgets (`TextInput` and elevated `ContextMenu`).

pub(super) mod context_menu;
pub(super) mod text_input;

pub(super) use context_menu::{PageContextAction, PageContextMenu, PageContextMenuItem};
pub(super) use text_input::{TextCursor, TextInput};
