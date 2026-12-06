//! The configuration file of `nilperit run`.
//!
//! The file is TOML. It names the journal and the sources that the process backs up, and how
//! often:
//!
//! ```toml
//! journal = "/srv/nilperit/journal"   # made with `nilperit init`
//! interval = "1h"                     # the default time between two runs of a source
//!
//! [[source]]
//! folder = "/home/me/Documents"
//!
//! [[source]]
//! name = "photos"                     # the name of the source (see `sync --name`)
//! folder = "/home/me/Pictures"
//! interval = "30m"
//! follow_symlinks = false
//! ```
//!
//! Reading is strict: an unknown key, a path that is not absolute, an interval that is not a
//! number and a unit, or two sources with one name is an error. An error message names the
//! key and never repeats a value: a path or a name can say a lot about its owner (AGENTS.md).

use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The time between two runs of a source when the file names none.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// The shortest allowed interval. A run takes the writer lock and reads the whole folder, so a
/// shorter interval would only keep the disk busy.
pub const MIN_INTERVAL: Duration = Duration::from_secs(10);
/// A configuration file is small. A larger file is not one.
const MAX_SIZE: u64 = 1 << 20;

/// The configuration cannot be used. The text says what is wrong, and never repeats a value.
#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The file cannot be read.
    Unreadable(std::io::ErrorKind),
    /// The file is too large to be a configuration.
    TooLarge,
    /// The file is not valid TOML, or it has a key that is not known or a value of the wrong
    /// type. The text is the message of the parser, without the lines of the file.
    Syntax(String),
    /// A key has a value that is not allowed. The text names the key and the rule.
    Value(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(kind) => write!(f, "the configuration file cannot be read ({kind:?})"),
            Self::TooLarge => f.write_str("the configuration file is too large"),
            Self::Syntax(why) => write!(f, "the configuration file is not valid: {why}"),
            Self::Value(why) => write!(f, "the configuration is not valid: {why}"),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    journal: PathBuf,
    interval: Option<String>,
    #[serde(default)]
    source: Vec<RawSource>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    name: Option<String>,
    folder: PathBuf,
    interval: Option<String>,
    follow_symlinks: Option<bool>,
}

/// One source: a folder that the process backs up into the journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceConfig {
    /// The name of the source, or `None` for the full path of the folder.
    pub name: Option<String>,
    /// The folder to back up. The path is absolute.
    pub folder: PathBuf,
    /// The time from the end of a run to the start of the next one.
    pub interval: Duration,
    /// Whether to follow symbolic links.
    pub follow_symlinks: bool,
}

/// The configuration of `nilperit run`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The folder of the journal. The path is absolute.
    pub journal: PathBuf,
    /// The sources, in the order of the file. There is at least one.
    pub sources: Vec<SourceConfig>,
}

/// Reads a configuration file.
pub fn load(path: &Path) -> Result<Config, ConfigError> {
    let meta = std::fs::metadata(path).map_err(|e| ConfigError::Unreadable(e.kind()))?;
    if meta.len() > MAX_SIZE {
        return Err(ConfigError::TooLarge);
    }
    let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Unreadable(e.kind()))?;
    parse(&text)
}

/// Reads the text of a configuration file.
pub fn parse(text: &str) -> Result<Config, ConfigError> {
    let raw: RawConfig = toml::from_str(text).map_err(|e| ConfigError::Syntax(syntax(&e)))?;
    if !raw.journal.is_absolute() {
        return Err(ConfigError::Value("`journal` is not an absolute path"));
    }
    if raw.source.is_empty() {
        return Err(ConfigError::Value("there is no [[source]]"));
    }
    let default = match &raw.interval {
        Some(text) => interval(text)?,
        None => DEFAULT_INTERVAL,
    };
    let mut names = BTreeSet::new();
    let mut sources = Vec::new();
    for source in raw.source {
        if !source.folder.is_absolute() {
            return Err(ConfigError::Value(
                "`folder` of a source is not an absolute path",
            ));
        }
        if source.name.as_deref() == Some("") {
            return Err(ConfigError::Value("`name` of a source is empty"));
        }
        // The name of a source is its identity in the journal: the full path of the folder when
        // there is no name (format.md 5.4.5.1). Two sources with one name are one source.
        let identity = source
            .name
            .clone()
            .unwrap_or_else(|| source.folder.to_string_lossy().into_owned());
        if !names.insert(identity) {
            return Err(ConfigError::Value(
                "two sources have the same name or folder",
            ));
        }
        sources.push(SourceConfig {
            name: source.name,
            folder: source.folder,
            interval: match &source.interval {
                Some(text) => interval(text)?,
                None => default,
            },
            follow_symlinks: source.follow_symlinks.unwrap_or(false),
        });
    }
    Ok(Config {
        journal: raw.journal,
        sources,
    })
}

/// The message of the parser, without the text of the file that it quotes. The parser quotes
/// the lines of the file, which can hold paths and names.
fn syntax(error: &toml::de::Error) -> String {
    error.message().lines().next().unwrap_or("").to_string()
}

/// A time as a whole number and a unit: `s` (seconds), `m`, `h` or `d`. At least
/// [`MIN_INTERVAL`], and at most a year.
pub fn interval(text: &str) -> Result<Duration, ConfigError> {
    let bad = ConfigError::Value(
        "an interval is a whole number and a unit (s, m, h or d), for example \"30m\"",
    );
    let Some(unit_at) = text.len().checked_sub(1) else {
        return Err(bad);
    };
    // A unit is one ASCII letter. Anything else (also a letter that is not ASCII) is not one.
    let Some((number, unit)) = text.split_at_checked(unit_at) else {
        return Err(bad);
    };
    let factor: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(bad),
    };
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad);
    }
    let seconds = number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .filter(|s| *s <= 366 * 86_400)
        .ok_or(ConfigError::Value("an interval is longer than a year"))?;
    let duration = Duration::from_secs(seconds);
    if duration < MIN_INTERVAL {
        return Err(ConfigError::Value("an interval is shorter than 10 seconds"));
    }
    Ok(duration)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn abs(path: &str) -> String {
        // A path that is absolute on every system the tests run on.
        std::env::temp_dir()
            .join(path)
            .to_string_lossy()
            .replace('\\', "/")
    }

    fn valid() -> String {
        format!(
            "journal = \"{}\"\n\n[[source]]\nfolder = \"{}\"\n",
            abs("journal"),
            abs("data")
        )
    }

    #[test]
    fn a_minimal_file_has_the_defaults() {
        let config = parse(&valid()).unwrap();
        assert_eq!(config.sources.len(), 1);
        let source = &config.sources[0];
        assert_eq!(source.name, None);
        assert_eq!(source.interval, DEFAULT_INTERVAL);
        assert!(!source.follow_symlinks);
    }

    #[test]
    fn every_key_is_read() {
        let text = format!(
            "journal = \"{j}\"\ninterval = \"2h\"\n\n[[source]]\nfolder = \"{a}\"\n\n[[source]]\nname = \"photos\"\nfolder = \"{b}\"\ninterval = \"30m\"\nfollow_symlinks = true\n",
            j = abs("journal"),
            a = abs("a"),
            b = abs("b")
        );
        let config = parse(&text).unwrap();
        assert_eq!(config.sources[0].interval, Duration::from_secs(7200));
        let photos = &config.sources[1];
        assert_eq!(photos.name.as_deref(), Some("photos"));
        assert_eq!(photos.interval, Duration::from_secs(1800));
        assert!(photos.follow_symlinks);
    }

    #[test]
    fn intervals_are_a_number_and_a_unit() {
        let ok = |t: &str| interval(t).unwrap();
        assert_eq!(ok("10s"), Duration::from_secs(10));
        assert_eq!(ok("90m"), Duration::from_secs(5400));
        assert_eq!(ok("1h"), Duration::from_secs(3600));
        assert_eq!(ok("7d"), Duration::from_secs(7 * 86_400));
        for bad in [
            "",
            "s",
            "h",
            "10",
            "1.5h",
            "-1h",
            "+1h",
            " 1h",
            "1h ",
            "1 h",
            "1H",
            "1w",
            "9s",
            "0m",
            "367d",
            "99999999999999999999d",
            "1é",
            "é",
        ] {
            assert!(interval(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn what_is_not_allowed_is_an_error_that_names_the_key_and_not_the_value() {
        let secret = "/home/secret-owner/private-photos";
        let cases = [
            // An unknown key.
            format!("{}extra = 1\n", valid()),
            // Relative paths.
            valid().replace(&abs("journal"), "journal"),
            valid().replace(&abs("data"), "data"),
            // No source.
            format!("journal = \"{}\"\n", abs("journal")),
            // An interval that is not valid, for the file and for a source.
            format!("interval = \"soon\"\n{}", valid()),
            format!("{}interval = \"1\"\n", valid()),
            // An empty name, and two sources that are one.
            format!("{}name = \"\"\n", valid()),
            format!("{}\n[[source]]\nfolder = \"{}\"\n", valid(), abs("data")),
            format!(
                "{}name = \"x\"\n\n[[source]]\nname = \"x\"\nfolder = \"{}\"\n",
                valid(),
                abs("other")
            ),
            // Not TOML.
            "this is not toml".into(),
            String::new(),
        ];
        for text in cases {
            let error = parse(&text).unwrap_err();
            let shown = error.to_string();
            assert!(!shown.contains(secret), "{shown}");
        }
        // A value in the file never comes back in the message.
        let leaking =
            format!("journal = \"{secret}\"\n[[source]]\nfolder = \"{secret}\"\nname = 5\n");
        let shown = parse(&leaking).unwrap_err().to_string();
        assert!(!shown.contains("secret-owner"), "{shown}");
        let relative = parse(&format!(
            "journal = \"{secret}x\"\n[[source]]\nfolder = \"rel/{secret}\"\n"
        ));
        assert!(!relative.unwrap_err().to_string().contains("secret-owner"));
    }

    #[test]
    fn the_same_folder_twice_is_one_source_and_is_refused() {
        let text = format!(
            "journal = \"{}\"\n[[source]]\nfolder = \"{d}\"\n[[source]]\nfolder = \"{d}\"\n",
            abs("journal"),
            d = abs("data")
        );
        assert_eq!(
            parse(&text).unwrap_err(),
            ConfigError::Value("two sources have the same name or folder")
        );
    }

    #[test]
    fn a_missing_or_large_file_is_an_error() {
        let dir = std::env::temp_dir().join(format!("nilperit-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(matches!(
            load(&dir.join("nothing")),
            Err(ConfigError::Unreadable(_))
        ));
        let large = dir.join("large");
        std::fs::write(&large, vec![b'#'; (MAX_SIZE + 1) as usize]).unwrap();
        assert_eq!(load(&large), Err(ConfigError::TooLarge));
        let good = dir.join("good");
        std::fs::write(&good, valid()).unwrap();
        assert!(load(&good).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
