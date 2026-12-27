use serde::{Deserialize, Serialize};

/// Linux distribution family classified from `/etc/os-release`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxDistro {
    NixOs,
    Fedora,
    Arch,
    OpenSuse,
    DebianUbuntu,
    Other,
}

impl LinuxDistro {
    /// Human-readable display label for the distribution family.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::NixOs => "NixOS",
            Self::Fedora => "Fedora",
            Self::Arch => "Arch Linux",
            Self::OpenSuse => "openSUSE",
            Self::DebianUbuntu => "Debian / Ubuntu",
            Self::Other => "Linux",
        }
    }
}

/// Parsed fields from freedesktop `os-release` (`/etc/os-release` or `/usr/lib/os-release`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsReleaseInfo {
    pub id: Option<String>,
    pub id_like: Vec<String>,
    pub variant_id: Option<String>,
    pub pretty_name: Option<String>,
}

impl OsReleaseInfo {
    fn unquote_and_unescape(raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
            let inner = &trimmed[1..trimmed.len() - 1];
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    if let Some(next) = chars.next() {
                        match next {
                            '"' | '\\' | '$' | '`' => out.push(next),
                            other => {
                                out.push('\\');
                                out.push(other);
                            }
                        }
                    } else {
                        out.push('\\');
                    }
                } else {
                    out.push(ch);
                }
            }
            out
        } else if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
            trimmed[1..trimmed.len() - 1].to_string()
        } else {
            trimmed.to_string()
        }
    }

    /// Parses freedesktop `os-release` text into [`OsReleaseInfo`].
    pub fn parse(content: &str) -> Self {
        let mut info = Self::default();

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((key, raw_val)) = trimmed.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let val = Self::unquote_and_unescape(raw_val);
            if val.is_empty() {
                continue;
            }

            match key {
                "ID" => info.id = Some(val.to_ascii_lowercase()),
                "ID_LIKE" => {
                    info.id_like = val
                        .split_whitespace()
                        .map(|tok| tok.to_ascii_lowercase())
                        .collect();
                }
                "VARIANT_ID" => info.variant_id = Some(val.to_ascii_lowercase()),
                "PRETTY_NAME" => info.pretty_name = Some(val),
                _ => {}
            }
        }

        info
    }

    /// Classifies the host [`LinuxDistro`] from `ID` with `ID_LIKE` fallback.
    pub fn classify_distro(&self) -> LinuxDistro {
        if let Some(id) = self.id.as_deref() {
            match id {
                "nixos" => return LinuxDistro::NixOs,
                "fedora" | "rhel" | "centos" | "rocky" | "almalinux" | "nobara" | "bazzite"
                | "ultramarine" => return LinuxDistro::Fedora,
                "arch" | "cachyos" | "endeavouros" | "manjaro" | "garuda" | "artix" | "archarm" => {
                    return LinuxDistro::Arch;
                }
                "opensuse-tumbleweed"
                | "opensuse-slowroll"
                | "opensuse-leap"
                | "opensuse-microos"
                | "opensuse-aeon"
                | "opensuse-kalpa"
                | "opensuse"
                | "sles"
                | "sled" => return LinuxDistro::OpenSuse,
                "debian" | "ubuntu" | "pop" | "linuxmint" | "elementary" | "kali" | "raspbian" => {
                    return LinuxDistro::DebianUbuntu;
                }
                _ => {}
            }
        }

        for like in &self.id_like {
            match like.as_str() {
                "nixos" => return LinuxDistro::NixOs,
                "fedora" | "rhel" | "centos" => return LinuxDistro::Fedora,
                "arch" | "archlinux" => return LinuxDistro::Arch,
                "opensuse" | "suse" | "suse-linux" => return LinuxDistro::OpenSuse,
                "debian" | "ubuntu" => return LinuxDistro::DebianUbuntu,
                _ => {}
            }
        }

        LinuxDistro::Other
    }
}
