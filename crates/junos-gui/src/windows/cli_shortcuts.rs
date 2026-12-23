use egui::{
    text::{CCursor, CCursorRange},
    text_edit::TextEditState,
    Key, Modifiers,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineEditAction {
    MoveLineStart,
    MoveLineEnd,
    MoveCharBack,
    MoveCharForward,
    MoveWordBack,
    MoveWordForward,
    DeleteCharForward,
    DeleteCharBack,
    KillToLineEnd,
    KillToLineStart,
    KillWordBackUnix,
    KillWordBackWord,
    KillWordForward,
    Yank,
    TransposeChars,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TerminalShortcutResult {
    pub clear_screen: bool,
    pub cancel_line: Option<String>,
    pub redraw_line: bool,
    pub submit_eof: bool,
}

pub fn char_to_byte_idx(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map(|(b, _)| b)
        .unwrap_or(s.len())
}

pub fn prev_word_pos(chars: &[char], cursor: usize) -> usize {
    let mut i = cursor.min(chars.len());
    while i > 0 && !chars[i - 1].is_alphanumeric() {
        i -= 1;
    }
    while i > 0 && chars[i - 1].is_alphanumeric() {
        i -= 1;
    }
    i
}

pub fn next_word_pos(chars: &[char], cursor: usize) -> usize {
    let mut i = cursor.min(chars.len());
    while i < chars.len() && !chars[i].is_alphanumeric() {
        i += 1;
    }
    while i < chars.len() && chars[i].is_alphanumeric() {
        i += 1;
    }
    i
}

pub fn prev_unix_word_pos(chars: &[char], cursor: usize) -> usize {
    let mut i = cursor.min(chars.len());
    while i > 0 && chars[i - 1].is_whitespace() {
        i -= 1;
    }
    while i > 0 && !chars[i - 1].is_whitespace() {
        i -= 1;
    }
    i
}

fn drain_char_range_into_kill(
    input: &mut String,
    start_char: usize,
    end_char: usize,
    kill_buffer: &mut String,
) {
    if start_char >= end_char {
        return;
    }
    let b_start = char_to_byte_idx(input, start_char);
    let b_end = char_to_byte_idx(input, end_char);
    *kill_buffer = input[b_start..b_end].to_string();
    input.drain(b_start..b_end);
}

fn drain_char_range(input: &mut String, start_char: usize, end_char: usize) {
    if start_char >= end_char {
        return;
    }
    let b_start = char_to_byte_idx(input, start_char);
    let b_end = char_to_byte_idx(input, end_char);
    input.drain(b_start..b_end);
}

/// Apply a line editing action with optional selection range `(start_char, end_char)`.
/// When `selection` has `start < end`, edits operate on the active selection.
pub fn apply_line_edit_action_with_selection(
    input: &mut String,
    cursor: usize,
    selection: Option<(usize, usize)>,
    kill_buffer: &mut String,
    action: LineEditAction,
) -> usize {
    let mut chars: Vec<char> = input.chars().collect();
    let cur = cursor.min(chars.len());
    let sel = selection
        .map(|(a, b)| {
            let s = a.min(b).min(chars.len());
            let e = a.max(b).min(chars.len());
            (s, e)
        })
        .filter(|(s, e)| s < e);

    match action {
        LineEditAction::MoveLineStart => 0,
        LineEditAction::MoveLineEnd => chars.len(),
        LineEditAction::MoveCharBack => sel.map_or_else(|| cur.saturating_sub(1), |(s, _)| s),
        LineEditAction::MoveCharForward => sel.map_or_else(|| (cur + 1).min(chars.len()), |(_, e)| e),
        LineEditAction::MoveWordBack => prev_word_pos(&chars, sel.map_or(cur, |(s, _)| s)),
        LineEditAction::MoveWordForward => next_word_pos(&chars, sel.map_or(cur, |(_, e)| e)),
        LineEditAction::DeleteCharForward => {
            if let Some((s, e)) = sel {
                drain_char_range(input, s, e);
                s
            } else if cur < chars.len() {
                drain_char_range(input, cur, cur + 1);
                cur
            } else {
                cur
            }
        }
        LineEditAction::DeleteCharBack => {
            if let Some((s, e)) = sel {
                drain_char_range(input, s, e);
                s
            } else if cur > 0 {
                drain_char_range(input, cur - 1, cur);
                cur - 1
            } else {
                0
            }
        }
        LineEditAction::KillToLineEnd => {
            if let Some((s, e)) = sel {
                drain_char_range_into_kill(input, s, e, kill_buffer);
                s
            } else {
                drain_char_range_into_kill(input, cur, chars.len(), kill_buffer);
                cur
            }
        }
        LineEditAction::KillToLineStart => {
            if let Some((s, e)) = sel {
                drain_char_range_into_kill(input, s, e, kill_buffer);
                s
            } else {
                drain_char_range_into_kill(input, 0, cur, kill_buffer);
                0
            }
        }
        LineEditAction::KillWordBackUnix => {
            if let Some((s, e)) = sel {
                drain_char_range_into_kill(input, s, e, kill_buffer);
                s
            } else {
                let start = prev_unix_word_pos(&chars, cur);
                drain_char_range_into_kill(input, start, cur, kill_buffer);
                start
            }
        }
        LineEditAction::KillWordBackWord => {
            if let Some((s, e)) = sel {
                drain_char_range_into_kill(input, s, e, kill_buffer);
                s
            } else {
                let start = prev_word_pos(&chars, cur);
                drain_char_range_into_kill(input, start, cur, kill_buffer);
                start
            }
        }
        LineEditAction::KillWordForward => {
            if let Some((s, e)) = sel {
                drain_char_range_into_kill(input, s, e, kill_buffer);
                s
            } else {
                let end = next_word_pos(&chars, cur);
                drain_char_range_into_kill(input, cur, end, kill_buffer);
                cur
            }
        }
        LineEditAction::Yank => {
            if let Some((s, e)) = sel {
                drain_char_range(input, s, e);
                if !kill_buffer.is_empty() {
                    let b = char_to_byte_idx(input, s);
                    input.insert_str(b, kill_buffer);
                    s + kill_buffer.chars().count()
                } else {
                    s
                }
            } else if !kill_buffer.is_empty() {
                let b = char_to_byte_idx(input, cur);
                input.insert_str(b, kill_buffer);
                cur + kill_buffer.chars().count()
            } else {
                cur
            }
        }
        LineEditAction::TransposeChars => {
            if sel.is_some() || chars.len() < 2 || cur == 0 {
                return cur;
            }
            if cur == chars.len() {
                chars.swap(cur - 2, cur - 1);
                *input = chars.into_iter().collect();
                cur
            } else {
                chars.swap(cur - 1, cur);
                *input = chars.into_iter().collect();
                (cur + 1).min(input.chars().count())
            }
        }
    }
}

#[cfg(test)]
pub fn apply_line_edit_action(
    input: &mut String,
    cursor: usize,
    kill_buffer: &mut String,
    action: LineEditAction,
) -> usize {
    apply_line_edit_action_with_selection(input, cursor, None, kill_buffer, action)
}

pub fn set_cursor_pos(ctx: &egui::Context, input_id: egui::Id, char_idx: usize) {
    if let Some(mut state) = TextEditState::load(ctx, input_id) {
        state
            .cursor
            .set_char_range(Some(CCursorRange::one(CCursor::new(char_idx))));
        state.store(ctx, input_id);
    }
}

pub fn clear_text_edit_undoer(ctx: &egui::Context, input_id: egui::Id) {
    if let Some(mut state) = TextEditState::load(ctx, input_id) {
        state.clear_undoer();
        state.store(ctx, input_id);
    }
}

/// Returns `true` if `s` ends inside an unclosed double-quoted literal (respecting `\"` escapes).
pub fn is_in_unclosed_quotes(s: &str) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            _ => {}
        }
    }
    in_quotes
}

/// Gate Space-bar auto-completion against loading mode, quotes, mid-line cursor, and paste.
pub fn should_trigger_space_completion(
    complete_on_space: bool,
    loading_set: bool,
    changed: bool,
    prev_input: &str,
    new_input: &str,
    cursor_at_end: bool,
) -> bool {
    complete_on_space
        && !loading_set
        && changed
        && cursor_at_end
        && new_input.len() == prev_input.len() + 1
        && new_input.ends_with(' ')
        && new_input.starts_with(prev_input)
        && !prev_input.trim().is_empty()
        && !prev_input.ends_with(' ')
        && !is_in_unclosed_quotes(prev_input)
}

/// Gate Tab completion against focus, loading mode, quotes, and mid-line cursor.
pub fn should_trigger_tab_completion(
    has_focus: bool,
    loading_set: bool,
    tab_pressed: bool,
    input: &str,
    cursor_at_end: bool,
) -> bool {
    has_focus && !loading_set && tab_pressed && cursor_at_end && !is_in_unclosed_quotes(input)
}

/// Extract context-help query when a single trailing `?` is entered outside quotes at end of line.
pub fn extract_help_query(
    loading_set: bool,
    has_focus: bool,
    changed: bool,
    prev_input: &str,
    new_input: &str,
    cursor_at_end: bool,
) -> Option<String> {
    if loading_set || !has_focus || !changed || !cursor_at_end {
        return None;
    }
    // Ignore deletions/backspaces shrinking an existing string back down to a trailing '?'.
    if prev_input.starts_with(new_input) {
        return None;
    }
    let query = new_input.strip_suffix('?')?;
    if is_in_unclosed_quotes(query) {
        return None;
    }
    Some(query.to_string())
}

/// Count and consume all pressed key events matching `modifiers` exactly (AltGr / Shift / Alt safe).
pub fn count_and_consume_key_exact(
    input_state: &mut egui::InputState,
    modifiers: Modifiers,
    logical_key: Key,
) -> usize {
    let mut count = 0;
    input_state.events.retain(|event| {
        if let egui::Event::Key {
            key,
            pressed: true,
            modifiers: ev_mods,
            ..
        } = event
        {
            if *key == logical_key && ev_mods.matches_exact(modifiers) {
                count += 1;
                return false;
            }
        }
        true
    });
    count
}

pub fn consume_key_exact(ui: &mut egui::Ui, modifiers: Modifiers, logical_key: Key) -> bool {
    ui.input_mut(|i| count_and_consume_key_exact(i, modifiers, logical_key) > 0)
}

fn consume_copy_event(input_state: &mut egui::InputState) -> bool {
    let mut found = false;
    input_state.events.retain(|event| {
        if matches!(event, egui::Event::Copy) {
            found = true;
            return false;
        }
        true
    });
    found
}

/// Must be called BEFORE `ui.add(egui::TextEdit::singleline(...))` so Emacs/tcsh CLI
/// shortcuts (`Alt+B`/`F`/`D`/`Backspace`, `Ctrl+A`/`E`/`B`/`F`/`D`/`H`/`K`/`U`/`W`/`Y`/`T`/`P`/`N`/`C`/`L`/`R`)
/// are consumed before `TextEdit` handles generic desktop shortcuts like Select All.
#[allow(clippy::too_many_arguments)]
pub fn handle_terminal_shortcuts(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    input_id: egui::Id,
    input: &mut String,
    kill_buffer: &mut String,
    history: &[String],
    history_idx: &mut Option<usize>,
    allow_eof_on_empty: bool,
) -> TerminalShortcutResult {
    let mut draft = None;
    handle_terminal_shortcuts_with_draft(
        ctx,
        ui,
        input_id,
        input,
        kill_buffer,
        history,
        history_idx,
        &mut draft,
        allow_eof_on_empty,
    )
}

/// Same as [`handle_terminal_shortcuts`], plus preserves an in-progress draft line across history navigation.
#[allow(clippy::too_many_arguments)]
pub fn handle_terminal_shortcuts_with_draft(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    input_id: egui::Id,
    input: &mut String,
    kill_buffer: &mut String,
    history: &[String],
    history_idx: &mut Option<usize>,
    history_draft: &mut Option<String>,
    allow_eof_on_empty: bool,
) -> TerminalShortcutResult {
    let mut outcome = TerminalShortcutResult::default();
    if !ctx.memory(|m| m.has_focus(input_id)) {
        return outcome;
    }

    let char_len = input.chars().count();
    let (cur_pos, sel_range) = TextEditState::load(ctx, input_id)
        .and_then(|s| s.cursor.char_range())
        .map(|r| {
            let p = r.primary.index.min(char_len);
            let s = r.secondary.index.min(char_len);
            let sel = (p != s).then_some((p.min(s), p.max(s)));
            (p, sel)
        })
        .unwrap_or((char_len, None));
    let has_selection = sel_range.is_some();

    // Ctrl+C: cancel active command line (unless user has selected text to copy).
    // On Windows/Linux, egui-winit translates Ctrl+C into Event::Copy without Event::Key.
    if !has_selection {
        let ctrl_c = ui.input_mut(|i| {
            let key_hit = count_and_consume_key_exact(i, Modifiers::CTRL, Key::C) > 0;
            let copy_hit = consume_copy_event(i);
            key_hit || copy_hit
        });
        if ctrl_c {
            outcome.cancel_line = Some(std::mem::take(input));
            *history_idx = None;
            *history_draft = None;
            set_cursor_pos(ctx, input_id, 0);
            clear_text_edit_undoer(ctx, input_id);
            return outcome;
        }
    }

    // Ctrl+L: clear terminal scrollback
    if consume_key_exact(ui, Modifiers::CTRL, Key::L) {
        outcome.clear_screen = true;
        return outcome;
    }

    // Ctrl+R: redraw active prompt line
    if consume_key_exact(ui, Modifiers::CTRL, Key::R) {
        outcome.redraw_line = true;
        return outcome;
    }

    // Ctrl+D on empty input during `load set terminal` submits EOF (^D)
    if input.is_empty()
        && allow_eof_on_empty
        && consume_key_exact(ui, Modifiers::CTRL, Key::D)
    {
        outcome.submit_eof = true;
        return outcome;
    }

    // History navigation: ArrowUp / Ctrl+P and ArrowDown / Ctrl+N (exact modifiers)
    let prev_count = ui.input_mut(|i| {
        count_and_consume_key_exact(i, Modifiers::NONE, Key::ArrowUp)
            + count_and_consume_key_exact(i, Modifiers::CTRL, Key::P)
    });
    if prev_count > 0 && !history.is_empty() {
        let mut idx = match *history_idx {
            None => {
                *history_draft = Some(input.clone());
                history.len() - 1
            }
            Some(i) => i.saturating_sub(1),
        };
        if prev_count > 1 {
            idx = idx.saturating_sub(prev_count - 1);
        }
        *history_idx = Some(idx);
        *input = history[idx].clone();
        set_cursor_pos(ctx, input_id, input.chars().count());
        clear_text_edit_undoer(ctx, input_id);
        return outcome;
    }

    let next_count = ui.input_mut(|i| {
        count_and_consume_key_exact(i, Modifiers::NONE, Key::ArrowDown)
            + count_and_consume_key_exact(i, Modifiers::CTRL, Key::N)
    });
    if next_count > 0 {
        if let Some(mut idx) = *history_idx {
            let target = idx.saturating_add(next_count);
            if target < history.len() {
                idx = target;
                *history_idx = Some(idx);
                *input = history[idx].clone();
            } else {
                *history_idx = None;
                *input = history_draft.take().unwrap_or_default();
            }
            set_cursor_pos(ctx, input_id, input.chars().count());
            clear_text_edit_undoer(ctx, input_id);
        }
        return outcome;
    }

    let bindings: [(Modifiers, Key, LineEditAction); 17] = [
        (Modifiers::ALT, Key::B, LineEditAction::MoveWordBack),
        (Modifiers::ALT, Key::F, LineEditAction::MoveWordForward),
        (Modifiers::ALT, Key::ArrowLeft, LineEditAction::MoveWordBack),
        (
            Modifiers::ALT,
            Key::ArrowRight,
            LineEditAction::MoveWordForward,
        ),
        (Modifiers::ALT, Key::D, LineEditAction::KillWordForward),
        (
            Modifiers::ALT,
            Key::Backspace,
            LineEditAction::KillWordBackWord,
        ),
        (Modifiers::CTRL, Key::A, LineEditAction::MoveLineStart),
        (Modifiers::CTRL, Key::E, LineEditAction::MoveLineEnd),
        (Modifiers::CTRL, Key::B, LineEditAction::MoveCharBack),
        (Modifiers::CTRL, Key::F, LineEditAction::MoveCharForward),
        (Modifiers::CTRL, Key::D, LineEditAction::DeleteCharForward),
        (Modifiers::CTRL, Key::H, LineEditAction::DeleteCharBack),
        (Modifiers::CTRL, Key::K, LineEditAction::KillToLineEnd),
        (Modifiers::CTRL, Key::U, LineEditAction::KillToLineStart),
        (Modifiers::CTRL, Key::W, LineEditAction::KillWordBackUnix),
        (Modifiers::CTRL, Key::Y, LineEditAction::Yank),
        (Modifiers::CTRL, Key::T, LineEditAction::TransposeChars),
    ];

    let mut cur = cur_pos;
    let mut sel = sel_range;
    for (mods, key, action) in bindings {
        let count = ui.input_mut(|i| count_and_consume_key_exact(i, mods, key));
        if count > 0 {
            if action == LineEditAction::TransposeChars && sel.is_some() {
                break;
            }
            for _ in 0..count {
                cur = apply_line_edit_action_with_selection(input, cur, sel, kill_buffer, action);
                sel = None;
            }
            set_cursor_pos(ctx, input_id, cur);
            break;
        }
    }

    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn run_shortcuts_frame(
        ctx: &egui::Context,
        input_id: egui::Id,
        focused: bool,
        events: Vec<egui::Event>,
        input: &mut String,
        cursor: (usize, usize),
        kill_buffer: &mut String,
        history: &[String],
        history_idx: &mut Option<usize>,
        history_draft: &mut Option<String>,
        allow_eof: bool,
    ) -> (TerminalShortcutResult, Vec<egui::Event>) {
        if focused {
            ctx.memory_mut(|m| m.request_focus(input_id));
        }
        let mut state = TextEditState::default();
        state.cursor.set_char_range(Some(CCursorRange::two(
            CCursor::new(cursor.0),
            CCursor::new(cursor.1),
        )));
        state.store(ctx, input_id);

        let raw = egui::RawInput {
            events,
            ..Default::default()
        };
        let mut outcome = TerminalShortcutResult::default();
        let mut remaining = Vec::new();
        let _ = ctx.run(raw, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                outcome = handle_terminal_shortcuts_with_draft(
                    ctx,
                    ui,
                    input_id,
                    input,
                    kill_buffer,
                    history,
                    history_idx,
                    history_draft,
                    allow_eof,
                );
                remaining = ui.input(|i| i.events.clone());
            });
        });
        (outcome, remaining)
    }

    fn key_event(key: Key, modifiers: Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    fn altgr_mods() -> Modifiers {
        Modifiers {
            alt: true,
            ctrl: true,
            shift: false,
            mac_cmd: false,
            command: true,
        }
    }

    #[test]
    fn test_alt_b_and_alt_f_word_navigation() {
        let mut s = String::from("set interfaces ge-0/0/0 unit 0");
        let mut kill = String::new();
        let end = s.chars().count();

        // Walk backwards with Alt+B: 0 -> unit -> 0 -> 0 -> ge -> interfaces -> set
        let p1 = apply_line_edit_action(&mut s, end, &mut kill, LineEditAction::MoveWordBack);
        assert_eq!(&s[char_to_byte_idx(&s, p1)..], "0");

        let p2 = apply_line_edit_action(&mut s, p1, &mut kill, LineEditAction::MoveWordBack);
        assert!(s[char_to_byte_idx(&s, p2)..].starts_with("unit 0"));

        // Jump back past ge-0/0/0 parts
        let p3 = apply_line_edit_action(&mut s, p2, &mut kill, LineEditAction::MoveWordBack);
        assert!(s[char_to_byte_idx(&s, p3)..].starts_with("0 unit"));

        // Jump forward from 0 with Alt+F
        let f1 = apply_line_edit_action(&mut s, 0, &mut kill, LineEditAction::MoveWordForward);
        assert_eq!(&s[..char_to_byte_idx(&s, f1)], "set");
        let f2 = apply_line_edit_action(&mut s, f1, &mut kill, LineEditAction::MoveWordForward);
        assert_eq!(&s[..char_to_byte_idx(&s, f2)], "set interfaces");
    }

    #[test]
    fn test_ctrl_line_and_char_motions() {
        let mut s = String::from("show vlans");
        let mut kill = String::new();
        assert_eq!(
            apply_line_edit_action(&mut s, 5, &mut kill, LineEditAction::MoveLineStart),
            0
        );
        assert_eq!(
            apply_line_edit_action(&mut s, 0, &mut kill, LineEditAction::MoveLineEnd),
            10
        );
        assert_eq!(
            apply_line_edit_action(&mut s, 5, &mut kill, LineEditAction::MoveCharBack),
            4
        );
        assert_eq!(
            apply_line_edit_action(&mut s, 4, &mut kill, LineEditAction::MoveCharForward),
            5
        );
        assert_eq!(
            apply_line_edit_action(&mut s, 0, &mut kill, LineEditAction::MoveCharBack),
            0
        );
        assert_eq!(
            apply_line_edit_action(&mut s, 99, &mut kill, LineEditAction::MoveCharForward),
            10
        );
    }

    #[test]
    fn test_kill_yank_and_delete_shortcuts() {
        let mut s = String::from("set interfaces ge-0/0/0 unit 0");
        let mut kill = String::new();

        // Ctrl+W deletes whitespace-delimited token "0"
        let end = s.chars().count();
        let c = apply_line_edit_action(&mut s, end, &mut kill, LineEditAction::KillWordBackUnix);
        assert_eq!(s, "set interfaces ge-0/0/0 unit ");
        assert_eq!(kill, "0");

        // Ctrl+W deletes "unit "
        let c = apply_line_edit_action(&mut s, c, &mut kill, LineEditAction::KillWordBackUnix);
        assert_eq!(s, "set interfaces ge-0/0/0 ");
        assert_eq!(kill, "unit ");

        // Ctrl+Y yanks "unit " back at cursor
        let c = apply_line_edit_action(&mut s, c, &mut kill, LineEditAction::Yank);
        assert_eq!(s, "set interfaces ge-0/0/0 unit ");
        assert_eq!(c, s.chars().count());

        // Ctrl+U kills to start of line
        let c = apply_line_edit_action(&mut s, 4, &mut kill, LineEditAction::KillToLineStart);
        assert_eq!(s, "interfaces ge-0/0/0 unit ");
        assert_eq!(kill, "set ");
        assert_eq!(c, 0);

        // Alt+D kills first word forward ("interfaces")
        let c = apply_line_edit_action(&mut s, 0, &mut kill, LineEditAction::KillWordForward);
        assert_eq!(s, " ge-0/0/0 unit ");
        assert_eq!(kill, "interfaces");
        assert_eq!(c, 0);

        // Ctrl+K kills to end of line
        let _ = apply_line_edit_action(&mut s, 1, &mut kill, LineEditAction::KillToLineEnd);
        assert_eq!(s, " ");
        assert_eq!(kill, "ge-0/0/0 unit ");
    }

    #[test]
    fn test_ctrl_d_h_t_and_utf8_safety() {
        let mut s = String::from("shwo 汉字");
        let mut kill = String::new();

        // Ctrl+T fixes "shwo" -> "show" when cursor is at 3 ('o')
        let c = apply_line_edit_action(&mut s, 3, &mut kill, LineEditAction::TransposeChars);
        assert_eq!(s, "show 汉字");
        assert_eq!(c, 4);

        // Ctrl+T at end swaps last two UTF-8 chars cleanly
        let end = s.chars().count();
        let c = apply_line_edit_action(&mut s, end, &mut kill, LineEditAction::TransposeChars);
        assert_eq!(s, "show 字汉");
        assert_eq!(c, 7);

        // Ctrl+H deletes char before cursor (UTF-8 safe)
        let c = apply_line_edit_action(&mut s, c, &mut kill, LineEditAction::DeleteCharBack);
        assert_eq!(s, "show 字");
        assert_eq!(c, 6);

        // Ctrl+D at index 4 deletes space
        let c = apply_line_edit_action(&mut s, 4, &mut kill, LineEditAction::DeleteCharForward);
        assert_eq!(s, "show字");
        assert_eq!(c, 4);

        // Alt+Backspace deletes "show" at cursor 4
        let c = apply_line_edit_action(&mut s, 4, &mut kill, LineEditAction::KillWordBackWord);
        assert_eq!(s, "字");
        assert_eq!(c, 0);

        // Boundary safety on empty string
        let mut empty = String::new();
        assert_eq!(
            apply_line_edit_action(&mut empty, 0, &mut kill, LineEditAction::DeleteCharBack),
            0
        );
        assert_eq!(
            apply_line_edit_action(&mut empty, 0, &mut kill, LineEditAction::TransposeChars),
            0
        );
    }

    #[test]
    fn test_selection_aware_line_edits_and_utf8() {
        let mut kill = String::from("SAVED");

        // DeleteCharBack removes selected UTF-8 range without overwriting kill buffer
        let mut s = String::from("desc 汉字 ok");
        let c = apply_line_edit_action_with_selection(
            &mut s,
            7,
            Some((5, 7)),
            &mut kill,
            LineEditAction::DeleteCharBack,
        );
        assert_eq!(s, "desc  ok");
        assert_eq!(c, 5);
        assert_eq!(kill, "SAVED");

        // DeleteCharForward also removes reversed selection range cleanly
        let mut s = String::from("abcdef");
        let c = apply_line_edit_action_with_selection(
            &mut s,
            1,
            Some((4, 1)),
            &mut kill,
            LineEditAction::DeleteCharForward,
        );
        assert_eq!(s, "aef");
        assert_eq!(c, 1);
        assert_eq!(kill, "SAVED");

        // Kill actions kill only the active selection into kill_buffer
        for action in [
            LineEditAction::KillToLineEnd,
            LineEditAction::KillToLineStart,
            LineEditAction::KillWordBackUnix,
            LineEditAction::KillWordBackWord,
            LineEditAction::KillWordForward,
        ] {
            let mut line = String::from("alpha beta gamma");
            let mut kb = String::new();
            let pos = apply_line_edit_action_with_selection(
                &mut line,
                10,
                Some((6, 10)),
                &mut kb,
                action,
            );
            assert_eq!(line, "alpha  gamma", "failed for {action:?}");
            assert_eq!(kb, "beta", "failed for {action:?}");
            assert_eq!(pos, 6, "failed for {action:?}");
        }

        // Yank replaces active selection without overwriting kill_buffer
        let mut s = String::from("show X");
        let mut kb = String::from("vlans");
        let c = apply_line_edit_action_with_selection(
            &mut s,
            6,
            Some((5, 6)),
            &mut kb,
            LineEditAction::Yank,
        );
        assert_eq!(s, "show vlans");
        assert_eq!(c, 10);
        assert_eq!(kb, "vlans");

        // MoveCharBack/Forward collapse to selection boundaries
        let mut s = String::from("show vlans");
        assert_eq!(
            apply_line_edit_action_with_selection(
                &mut s,
                8,
                Some((2, 8)),
                &mut kb,
                LineEditAction::MoveCharBack,
            ),
            2
        );
        assert_eq!(
            apply_line_edit_action_with_selection(
                &mut s,
                2,
                Some((2, 8)),
                &mut kb,
                LineEditAction::MoveCharForward,
            ),
            8
        );

        // TransposeChars is a no-op when a selection is active
        let mut s = String::from("abcd");
        assert_eq!(
            apply_line_edit_action_with_selection(
                &mut s,
                3,
                Some((1, 3)),
                &mut kb,
                LineEditAction::TransposeChars,
            ),
            3
        );
        assert_eq!(s, "abcd");
    }

    #[test]
    fn test_ctrl_c_event_copy_and_selection_guard() {
        let ctx = egui::Context::default();
        let id = egui::Id::new("cli_test_copy");
        let mut input = String::from("set interfaces ge-0/0/0");
        let mut kill = String::new();
        let mut hist_idx = Some(0);
        let mut draft = Some(String::from("old draft"));

        // Event::Copy with no selection cancels the active line (Windows/Linux Ctrl+C path)
        let (out, rem) = run_shortcuts_frame(
            &ctx,
            id,
            true,
            vec![egui::Event::Copy],
            &mut input,
            (5, 5),
            &mut kill,
            &["show".into()],
            &mut hist_idx,
            &mut draft,
            true,
        );
        assert_eq!(out.cancel_line.as_deref(), Some("set interfaces ge-0/0/0"));
        assert!(input.is_empty());
        assert_eq!(hist_idx, None);
        assert_eq!(draft, None);
        assert!(rem.is_empty());

        // Event::Copy WITH active selection is NOT consumed (allows copying selected text)
        let mut input = String::from("show interfaces");
        let (out, rem) = run_shortcuts_frame(
            &ctx,
            id,
            true,
            vec![egui::Event::Copy],
            &mut input,
            (0, 4),
            &mut kill,
            &[],
            &mut hist_idx,
            &mut draft,
            true,
        );
        assert_eq!(out.cancel_line, None);
        assert_eq!(input, "show interfaces");
        assert_eq!(rem.len(), 1);
        assert!(matches!(rem[0], egui::Event::Copy));

        // Event::Copy when unfocused is NOT consumed
        let (out, rem) = run_shortcuts_frame(
            &ctx,
            id,
            false,
            vec![egui::Event::Copy],
            &mut input,
            (0, 0),
            &mut kill,
            &[],
            &mut hist_idx,
            &mut draft,
            true,
        );
        assert_eq!(out.cancel_line, None);
        assert_eq!(rem.len(), 1);
    }

    #[test]
    fn test_exact_modifiers_and_altgr_safety() {
        let ctx = egui::Context::default();
        let id = egui::Id::new("cli_test_mods");
        let history = vec!["show interfaces".to_string(), "show vlans".to_string()];
        let mut kill = String::new();
        let mut hist_idx = None;
        let mut draft = None;

        // Shift+Up must NOT trigger history navigation
        let mut input = String::from("draft");
        let (_, rem) = run_shortcuts_frame(
            &ctx,
            id,
            true,
            vec![key_event(Key::ArrowUp, Modifiers::SHIFT)],
            &mut input,
            (5, 5),
            &mut kill,
            &history,
            &mut hist_idx,
            &mut draft,
            false,
        );
        assert_eq!(input, "draft");
        assert_eq!(hist_idx, None);
        assert_eq!(rem.len(), 1);

        // Ctrl+Shift+B must NOT trigger MoveCharBack
        let (_, rem) = run_shortcuts_frame(
            &ctx,
            id,
            true,
            vec![key_event(Key::B, Modifiers::CTRL | Modifiers::SHIFT)],
            &mut input,
            (5, 5),
            &mut kill,
            &history,
            &mut hist_idx,
            &mut draft,
            false,
        );
        assert_eq!(rem.len(), 1);

        // AltGr+D (ctrl+alt+command) must NOT trigger Alt+D KillWordForward
        let (_, rem) = run_shortcuts_frame(
            &ctx,
            id,
            true,
            vec![key_event(Key::D, altgr_mods())],
            &mut input,
            (0, 0),
            &mut kill,
            &history,
            &mut hist_idx,
            &mut draft,
            false,
        );
        assert_eq!(input, "draft");
        assert_eq!(rem.len(), 1);

        // Ctrl+Shift+C must NOT cancel line
        let (out, rem) = run_shortcuts_frame(
            &ctx,
            id,
            true,
            vec![key_event(Key::C, Modifiers::CTRL | Modifiers::SHIFT)],
            &mut input,
            (5, 5),
            &mut kill,
            &history,
            &mut hist_idx,
            &mut draft,
            false,
        );
        assert_eq!(out.cancel_line, None);
        assert_eq!(rem.len(), 1);

        // Shift+Tab and Alt+Tab must NOT be consumed by exact Modifiers::NONE Tab check
        let raw = egui::RawInput {
            events: vec![
                key_event(Key::Tab, Modifiers::SHIFT),
                key_event(Key::Tab, Modifiers::ALT),
            ],
            ..Default::default()
        };
        let mut consumed = false;
        let mut left = 0;
        let _ = ctx.run(raw, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                consumed = consume_key_exact(ui, Modifiers::NONE, Key::Tab);
                left = ui.input(|i| i.events.len());
            });
        });
        assert!(!consumed);
        assert_eq!(left, 2);

        // Multiple Ctrl+B presses in a single frame step back multiple chars
        let (_, rem) = run_shortcuts_frame(
            &ctx,
            id,
            true,
            vec![
                key_event(Key::B, Modifiers::CTRL),
                key_event(Key::B, Modifiers::CTRL),
            ],
            &mut input,
            (4, 4),
            &mut kill,
            &history,
            &mut hist_idx,
            &mut draft,
            false,
        );
        assert!(rem.is_empty());
        let cursor = TextEditState::load(&ctx, id)
            .and_then(|s| s.cursor.char_range())
            .map(|r| r.primary.index);
        assert_eq!(cursor, Some(2));
    }

    #[test]
    fn test_history_draft_buffer() {
        let ctx = egui::Context::default();
        let id = egui::Id::new("cli_test_hist");
        let history = vec!["first".to_string(), "second".to_string()];
        let mut input = String::from("my draft");
        let mut kill = String::new();
        let mut hist_idx = None;
        let mut draft = None;

        // Up saves draft and recalls "second"
        run_shortcuts_frame(
            &ctx,
            id,
            true,
            vec![key_event(Key::ArrowUp, Modifiers::NONE)],
            &mut input,
            (8, 8),
            &mut kill,
            &history,
            &mut hist_idx,
            &mut draft,
            false,
        );
        assert_eq!(input, "second");
        assert_eq!(hist_idx, Some(1));
        assert_eq!(draft.as_deref(), Some("my draft"));

        // Up again recalls "first" without clobbering draft
        run_shortcuts_frame(
            &ctx,
            id,
            true,
            vec![key_event(Key::ArrowUp, Modifiers::NONE)],
            &mut input,
            (6, 6),
            &mut kill,
            &history,
            &mut hist_idx,
            &mut draft,
            false,
        );
        assert_eq!(input, "first");
        assert_eq!(hist_idx, Some(0));
        assert_eq!(draft.as_deref(), Some("my draft"));

        // Down twice returns to "my draft" and clears draft/idx
        run_shortcuts_frame(
            &ctx,
            id,
            true,
            vec![
                key_event(Key::ArrowDown, Modifiers::NONE),
                key_event(Key::ArrowDown, Modifiers::NONE),
            ],
            &mut input,
            (5, 5),
            &mut kill,
            &history,
            &mut hist_idx,
            &mut draft,
            false,
        );
        assert_eq!(input, "my draft");
        assert_eq!(hist_idx, None);
        assert_eq!(draft, None);
    }

    #[test]
    fn test_quote_loading_and_completion_guards() {
        assert!(!is_in_unclosed_quotes("show interfaces"));
        assert!(!is_in_unclosed_quotes(r#"set desc "hello world""#));
        assert!(is_in_unclosed_quotes(r#"set desc "hello"#));
        assert!(is_in_unclosed_quotes(r#"set desc "hello \""#));
        assert!(!is_in_unclosed_quotes(r#"set desc "hello \\""#));

        // Space completion guards
        assert!(should_trigger_space_completion(
            true, false, true, "sh", "sh ", true
        ));
        assert!(!should_trigger_space_completion(
            true, true, true, "sh", "sh ", true
        ));
        assert!(!should_trigger_space_completion(
            false, false, true, "sh", "sh ", true
        ));
        assert!(!should_trigger_space_completion(
            true, false, true, r#"desc "hi"#, r#"desc "hi "#, true
        ));
        assert!(!should_trigger_space_completion(
            true, false, true, "sh", "sh ", false
        ));
        assert!(!should_trigger_space_completion(
            true, false, false, "sh", "sh ", true
        ));

        // Tab completion guards
        assert!(should_trigger_tab_completion(true, false, true, "sh", true));
        assert!(!should_trigger_tab_completion(false, false, true, "sh", true));
        assert!(!should_trigger_tab_completion(true, true, true, "sh", true));
        assert!(!should_trigger_tab_completion(
            true,
            false,
            true,
            r#"desc "hi"#,
            true
        ));
        assert!(!should_trigger_tab_completion(true, false, true, "sh", false));

        // '?' help guards: loading, unfocused, !changed, mid-line, quotes, single '?', backspace shrink
        assert_eq!(
            extract_help_query(false, true, true, "show ", "show ?", true),
            Some("show ".to_string())
        );
        assert_eq!(
            extract_help_query(false, true, true, "show ?", "show ??", true),
            Some("show ?".to_string())
        );
        assert_eq!(
            extract_help_query(true, true, true, "show ", "show ?", true),
            None
        );
        assert_eq!(
            extract_help_query(false, true, false, "show ", "show ?", true),
            None
        );
        assert_eq!(
            extract_help_query(false, true, true, "show ", "show ?", false),
            None
        );
        assert_eq!(
            extract_help_query(
                false,
                true,
                true,
                r#"desc "Ready"#,
                r#"desc "Ready?"#,
                true
            ),
            None
        );
        assert_eq!(
            extract_help_query(false, true, true, "show ?a", "show ?", true),
            None
        );
    }
}
