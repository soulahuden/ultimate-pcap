//! Saved preferences.

use crate::i18n::Lang;
use crate::Options;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub language: Lang,
    pub formats: Vec<String>,
    pub xor: bool,
    /// `auto`, `light`, or `dark`.
    pub theme: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { language: Lang::En, formats: vec![], xor: false, theme: "auto".into() }
    }
}

impl Settings {
    fn path() -> Option<PathBuf> {
        let var = |n: &str| std::env::var_os(n).filter(|v| !v.is_empty()).map(PathBuf::from);
        let base = var("UPCAP_CONFIG_DIR").or_else(|| {
            let system = if cfg!(windows) { var("APPDATA") } else { var("XDG_CONFIG_HOME").or_else(|| var("HOME").map(|h| h.join(".config"))) };
            system.map(|b| b.join("ultimate-pcap"))
        })?;
        Some(base.join("settings.json"))
    }

    /// Missing or damaged settings fall back to the defaults.
    pub fn load() -> Self {
        Self::path().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        let path = Self::path().ok_or_else(|| std::io::Error::other("no home directory"))?;
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(path, serde_json::to_vec_pretty(self)?)
    }

    pub fn options(&self) -> Options {
        Options { formats: self.formats.iter().map(|f| f.trim().to_string()).filter(|f| !f.is_empty()).collect(), xor: self.xor }
    }
}
