use std::fmt;

use serde::{Deserialize, Serialize};

pub const MAX_OS_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the operating system needs a name, and its name and version must be at most {MAX_OS_LEN} \
     printable ASCII characters each"
)]
pub struct OsError;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Os {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl Os {
    pub fn new(name: &str, version: Option<&str>) -> Self {
        let name = clean(name);
        Self {
            name: if name.is_empty() {
                "unknown".to_owned()
            } else {
                name
            },
            version: version.map(clean).filter(|version| !version.is_empty()),
        }
    }

    pub fn check(&self) -> Result<(), OsError> {
        let valid = |value: &str| {
            !value.is_empty()
                && value.len() <= MAX_OS_LEN
                && value.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
        };

        if valid(&self.name) && self.version.as_deref().is_none_or(valid) {
            Ok(())
        } else {
            Err(OsError)
        }
    }
}

impl fmt::Display for Os {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.version {
            Some(version) => write!(f, "{} ({version})", self.name),
            None => f.write_str(&self.name),
        }
    }
}

fn clean(value: &str) -> String {
    let printable: String = value
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { ' ' })
        .collect();
    let words: Vec<&str> = printable.split_whitespace().collect();
    let mut joined = words.join(" ");
    joined.truncate(MAX_OS_LEN);
    joined.trim_end().to_owned()
}
