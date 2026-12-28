//! Escapes strings from the APK before they reach the terminal.

use std::fmt::{self, Write as _};

/// Text from the APK, with control characters, default-ignorable characters
/// and line and paragraph separators printed as escapes such as `\u{1b}`:
///
/// - Control characters can drive the terminal.
/// - Direction marks can reorder what the line shows.
/// - Invisible characters can make two different names look the same.
///
/// Look-alike letters, such as Cyrillic `а` and Latin `a`, are not escaped.
pub struct Safe<'a>(pub &'a str);

impl fmt::Display for Safe<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.0.chars() {
            if c.is_control() || is_ignorable(c) {
                write!(f, "{}", c.escape_unicode())?;
            } else {
                f.write_char(c)?;
            }
        }
        Ok(())
    }
}

/// The characters Unicode 18.0 lists as `Default_Ignorable_Code_Point`, which
/// a font shows as nothing, plus the line and paragraph separators (U+2028 and
/// U+2029). Source:
/// <https://www.unicode.org/Public/18.0.0/ucd/DerivedCoreProperties.txt>
fn is_ignorable(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
        | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
        | '\u{ffa0}' | '\u{fff0}'..='\u{fff8}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_control_and_invisible_characters_only() {
        let shown = |s| Safe(s).to_string();
        assert_eq!(shown("com.example.Main$1"), "com.example.Main$1");
        assert_eq!(shown("Настройки 設定"), "Настройки 設定");
        assert_eq!(shown("a\u{1b}[2Jb\n"), "a\\u{1b}[2Jb\\u{a}");
        assert_eq!(shown("a\u{202e}b\u{3164}"), "a\\u{202e}b\\u{3164}");
    }
}
