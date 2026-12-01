use std::{borrow::Cow, ops::Range};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Platform {
    Windows,
    Unix,
}

impl Platform {
    pub(super) fn host() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else {
            Self::Unix
        }
    }

    pub(super) fn comparison_key(self, name: &str) -> Cow<'_, str> {
        match self {
            Self::Windows => Cow::Owned(name.to_ascii_lowercase()),
            Self::Unix => Cow::Borrowed(name),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Notation {
    Dollar,
    BracedDollar,
    Percent,
    BracedPercent,
    Home,
}

impl Notation {
    pub(super) fn expandable(self, platform: Platform) -> bool {
        !matches!(self, Self::Percent | Self::BracedPercent) || platform == Platform::Windows
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct VariableUse<'a> {
    pub(super) name: &'a str,
    pub(super) notation: Notation,
    pub(super) range: Range<usize>,
}

fn name_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn delimited_byte(byte: u8) -> bool {
    matches!(byte, b' '..=b'~') && !matches!(byte, b'$' | b'%' | b'{' | b'}' | b'/' | b'\\' | b'=')
}

fn variable_at(value: &str, start: usize, platform: Platform) -> Option<VariableUse<'_>> {
    let tail = &value.as_bytes()[start..];
    let (notation, opening, closing): (_, usize, &[u8]) = match tail {
        [b'~', b'/' | b'\\', ..] if start == 0 && platform == Platform::Unix => {
            return Some(VariableUse {
                name: "HOME",
                notation: Notation::Home,
                range: 0..1,
            });
        }
        [b'$', b'{', ..] => (Notation::BracedDollar, 2, b"}"),
        [b'%', b'{', ..] => (Notation::BracedPercent, 2, b"}%"),
        [b'%', ..] => (Notation::Percent, 1, b"%"),
        [b'$', ..] => (Notation::Dollar, 1, b""),
        _ => return None,
    };
    let name = &tail[opening..];
    if !name_start(*name.first()?) {
        return None;
    }
    let len = if notation == Notation::Dollar {
        name.iter()
            .take_while(|&&b| name_start(b) || b.is_ascii_digit())
            .count()
    } else {
        name.iter().take_while(|&&b| delimited_byte(b)).count()
    };
    if !name[len..].starts_with(closing) {
        return None;
    }
    let name_start = start + opening;
    let name_end = name_start + len;
    Some(VariableUse {
        name: &value[name_start..name_end],
        notation,
        range: start..name_end + closing.len(),
    })
}

pub(super) fn scan(value: &str, platform: Platform) -> Vec<VariableUse<'_>> {
    let mut uses = Vec::new();
    let mut offset = 0;
    while offset < value.len() {
        if let Some(variable) = variable_at(value, offset, platform) {
            offset = variable.range.end;
            uses.push(variable);
        } else {
            offset += 1;
        }
    }
    uses
}
