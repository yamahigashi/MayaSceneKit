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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScenePathVariables(std::sync::Arc<std::collections::BTreeMap<String, String>>);

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ScenePathVariableError {
    #[error("invalid scene path variable name {0:?}")]
    InvalidName(String),
    #[error("scene path variable {0:?} has an empty value")]
    EmptyValue(String),
    #[error("scene path variable {0:?} contains NUL")]
    NulValue(String),
    #[error("scene path variable {0:?} contains a variable use")]
    NestedVariable(String),
    #[error("duplicate scene path variable {0:?}")]
    DuplicateName(String),
}

impl ScenePathVariables {
    pub fn new<N: AsRef<str>, V: AsRef<str>>(
        pairs: impl IntoIterator<Item = (N, V)>,
    ) -> Result<Self, ScenePathVariableError> {
        Self::for_platform(pairs, Platform::host())
    }

    pub(super) fn for_platform<N: AsRef<str>, V: AsRef<str>>(
        pairs: impl IntoIterator<Item = (N, V)>,
        platform: Platform,
    ) -> Result<Self, ScenePathVariableError> {
        let mut entries = std::collections::BTreeMap::new();
        for (name, value) in pairs {
            let name = name.as_ref();
            let value = value.as_ref();
            if !name.bytes().next().is_some_and(name_start) || !name.bytes().all(delimited_byte) {
                return Err(ScenePathVariableError::InvalidName(name.into()));
            }
            if value.is_empty() {
                return Err(ScenePathVariableError::EmptyValue(name.into()));
            }
            if value.contains('\0') {
                return Err(ScenePathVariableError::NulValue(name.into()));
            }
            if !scan(value, platform).is_empty() {
                return Err(ScenePathVariableError::NestedVariable(name.into()));
            }
            if entries
                .insert(platform.comparison_key(name).into_owned(), value.into())
                .is_some()
            {
                return Err(ScenePathVariableError::DuplicateName(name.into()));
            }
        }
        Ok(Self(entries.into()))
    }

    pub(super) fn expand(
        &self,
        raw: &str,
        uses: &[VariableUse<'_>],
        platform: Platform,
        start: usize,
    ) -> Result<String, crate::scene::paths::ScenePathUnresolvedReason> {
        use std::collections::BTreeMap;

        use crate::scene::paths::ScenePathUnresolvedReason;
        let mut undefined = BTreeMap::new();
        let mut multiple = BTreeMap::new();
        let mut unsupported = false;
        let mut result = String::new();
        let mut cursor = start;
        let separator = match platform {
            Platform::Windows => ';',
            Platform::Unix => ':',
        };
        for variable in uses {
            let key = platform.comparison_key(variable.name);
            if !variable.notation.expandable(platform) {
                unsupported = true;
                continue;
            }
            let Some(value) = self.0.get(key.as_ref()) else {
                undefined
                    .entry(key)
                    .or_insert_with(|| variable.name.to_owned());
                continue;
            };
            if value.contains(separator) {
                multiple
                    .entry(key)
                    .or_insert_with(|| variable.name.to_owned());
                continue;
            }
            if variable.range.start < start {
                continue;
            }
            let literal = &raw[cursor..variable.range.start];
            result.push_str(literal);
            let replacement = if literal.ends_with(['/', '\\']) && value.starts_with(['/', '\\']) {
                &value[1..]
            } else {
                value
            };
            result.push_str(replacement);
            cursor = variable.range.end;
            if value.ends_with(['/', '\\']) && raw[cursor..].starts_with(['/', '\\']) {
                cursor += 1;
            }
        }
        if !undefined.is_empty() {
            return Err(ScenePathUnresolvedReason::UndefinedVariables {
                names: undefined.into_values().collect(),
            });
        }
        if unsupported {
            return Err(ScenePathUnresolvedReason::NotationNotExpandedOnThisPlatform);
        }
        if !multiple.is_empty() {
            return Err(ScenePathUnresolvedReason::MultiLocationVariable {
                names: multiple.into_values().collect(),
            });
        }
        result.push_str(&raw[cursor..]);
        Ok(result)
    }
}
