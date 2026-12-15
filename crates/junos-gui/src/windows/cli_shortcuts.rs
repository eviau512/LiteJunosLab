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

pub fn apply_line_edit_action(
    input: &mut String,
    cursor: usize,
    kill_buffer: &mut String,
    action: LineEditAction,
) -> usize {
    let mut chars: Vec<char> = input.chars().collect();
    let cur = cursor.min(chars.len());

    match action {
        LineEditAction::MoveLineStart => 0,
        LineEditAction::MoveLineEnd => chars.len(),
        LineEditAction::MoveCharBack => cur.saturating_sub(1),
        LineEditAction::MoveCharForward => (cur + 1).min(chars.len()),
        LineEditAction::MoveWordBack => prev_word_pos(&chars, cur),
        LineEditAction::MoveWordForward => next_word_pos(&chars, cur),
        LineEditAction::DeleteCharForward => {
            if cur < chars.len() {
                let s = char_to_byte_idx(input, cur);
                let e = char_to_byte_idx(input, cur + 1);
                input.drain(s..e);
            }
            cur
        }
        LineEditAction::DeleteCharBack => {
            if cur > 0 {
                let s = char_to_byte_idx(input, cur - 1);
                let e = char_to_byte_idx(input, cur);
                input.drain(s..e);
                cur - 1
            } else {
                0
            }
        }
        LineEditAction::KillToLineEnd => {
            drain_char_range_into_kill(input, cur, chars.len(), kill_buffer);
            cur
        }
        LineEditAction::KillToLineStart => {
            drain_char_range_into_kill(input, 0, cur, kill_buffer);
            0
        }
        LineEditAction::KillWordBackUnix => {
            let start = prev_unix_word_pos(&chars, cur);
            drain_char_range_into_kill(input, start, cur, kill_buffer);
            start
        }
        LineEditAction::KillWordBackWord => {
            let start = prev_word_pos(&chars, cur);
            drain_char_range_into_kill(input, start, cur, kill_buffer);
            start
        }
        LineEditAction::KillWordForward => {
            let end = next_word_pos(&chars, cur);
            drain_char_range_into_kill(input, cur, end, kill_buffer);
            cur
        }
        LineEditAction::Yank => {
            if !kill_buffer.is_empty() {
                let b = char_to_byte_idx(input, cur);
                input.insert_str(b, kill_buffer);
                cur + kill_buffer.chars().count()
            } else {
                cur
            }
        }
        LineEditAction::TransposeChars => {
            if chars.len() < 2 || cur == 0 {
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

pub fn set_cursor_pos(ctx: &egui::Context, input_id: egui::Id, char_idx: usize) {
    if let Some(mut state) = TextEditState::load(ctx, input_id) {
        state
            .cursor
            .set_char_range(Some(CCursorRange::one(CCursor::new(char_idx))));
        state.store(ctx, input_id);
    }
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
    let mut outcome = TerminalShortcutResult::default();
    if !ctx.memory(|m| m.has_focus(input_id)) {
        return outcome;
    }

    let char_len = input.chars().count();
    let (cur_pos, has_selection) = TextEditState::load(ctx, input_id)
        .and_then(|s| s.cursor.char_range())
        .map(|r| {
            (
                r.primary.index.min(char_len),
                r.primary.index != r.secondary.index,
            )
        })
        .unwrap_or((char_len, false));

    // Ctrl+C: cancel active command line (unless user has selected text to copy)
    if !has_selection && ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::C)) {
        outcome.cancel_line = Some(std::mem::take(input));
        *history_idx = None;
        set_cursor_pos(ctx, input_id, 0);
        return outcome;
    }

    // Ctrl+L: clear terminal scrollback
    if ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::L)) {
        outcome.clear_screen = true;
        return outcome;
    }

    // Ctrl+R: redraw active prompt line
    if ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::R)) {
        outcome.redraw_line = true;
        return outcome;
    }

    // Ctrl+D on empty input during `load set terminal` submits EOF (^D)
    if input.is_empty()
        && allow_eof_on_empty
        && ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::D))
    {
        outcome.submit_eof = true;
        return outcome;
    }

    // History navigation: ArrowUp / Ctrl+P and ArrowDown / Ctrl+N
    let prev_hist = ui.input_mut(|i| {
        i.consume_key(Modifiers::NONE, Key::ArrowUp)
            || i.consume_key(Modifiers::CTRL, Key::P)
    });
    if prev_hist && !history.is_empty() {
        let next = match *history_idx {
            None => history.len() - 1,
            Some(idx) => idx.saturating_sub(1),
        };
        *history_idx = Some(next);
        *input = history[next].clone();
        set_cursor_pos(ctx, input_id, input.chars().count());
        return outcome;
    }

    let next_hist = ui.input_mut(|i| {
        i.consume_key(Modifiers::NONE, Key::ArrowDown)
            || i.consume_key(Modifiers::CTRL, Key::N)
    });
    if next_hist {
        if let Some(idx) = *history_idx {
            if idx + 1 < history.len() {
                *history_idx = Some(idx + 1);
                *input = history[idx + 1].clone();
            } else {
                *history_idx = None;
                input.clear();
            }
            set_cursor_pos(ctx, input_id, input.chars().count());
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

    for (mods, key, action) in bindings {
        if ui.input_mut(|i| i.consume_key(mods, key)) {
            let new_cur = apply_line_edit_action(input, cur_pos, kill_buffer, action);
            set_cursor_pos(ctx, input_id, new_cur);
            break;
        }
    }

    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // Ctrl+W deletes whitespace-delimited token "unit " when trailing or "0"
        let end = s.len();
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
        assert_eq!(c, s.len());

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
}
