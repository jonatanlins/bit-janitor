use crate::core::safety::resolve_safe_user_clean_dirs;
use crate::core::types::ScanContext;
use std::path::PathBuf;

pub(super) struct AllowlistedTarget {
    pub(super) id_suffix: &'static str,
    pub(super) title: &'static str,
    pub(super) description: &'static str,
    pub(super) rel_paths: &'static [&'static str],
}

/// Strictly allowlisted macOS browser, editor, app, and log cache leaves.
/// Never contains `~/Library/Caches`, `~/Library/Logs`, `com.apple.Safari`, wildcards,
/// or paths managed by `dev_caches`, `homebrew`, or `xcode`.
pub(super) const ALLOWLISTED_TARGETS: &[AllowlistedTarget] = &[
    AllowlistedTarget {
        id_suffix: "chrome",
        title: "Google Chrome cache",
        description: "HTTP and compiled shader/code caches under ~/Library/Caches/Google/Chrome",
        rel_paths: &[
            "Library/Caches/Google/Chrome/Default/Cache",
            "Library/Caches/Google/Chrome/Default/Code Cache",
        ],
    },
    AllowlistedTarget {
        id_suffix: "brave",
        title: "Brave Browser cache",
        description: "HTTP and code caches under ~/Library/Caches/BraveSoftware/Brave-Browser",
        rel_paths: &[
            "Library/Caches/BraveSoftware/Brave-Browser/Default/Cache",
            "Library/Caches/BraveSoftware/Brave-Browser/Default/Code Cache",
        ],
    },
    AllowlistedTarget {
        id_suffix: "firefox",
        title: "Firefox cache",
        description: "Firefox disk cache under ~/Library/Caches/Firefox",
        rel_paths: &["Library/Caches/Firefox"],
    },
    AllowlistedTarget {
        id_suffix: "edge",
        title: "Microsoft Edge cache",
        description: "HTTP and code caches under ~/Library/Caches/Microsoft Edge",
        rel_paths: &[
            "Library/Caches/Microsoft Edge/Default/Cache",
            "Library/Caches/Microsoft Edge/Default/Code Cache",
        ],
    },
    AllowlistedTarget {
        id_suffix: "vivaldi",
        title: "Vivaldi cache",
        description: "HTTP and code caches under ~/Library/Caches/Vivaldi",
        rel_paths: &[
            "Library/Caches/Vivaldi/Default/Cache",
            "Library/Caches/Vivaldi/Default/Code Cache",
        ],
    },
    AllowlistedTarget {
        id_suffix: "arc",
        title: "Arc Browser cache",
        description: "HTTP and code caches under ~/Library/Caches/company.thebrowser.Browser",
        rel_paths: &[
            "Library/Caches/company.thebrowser.Browser/Default/Cache",
            "Library/Caches/company.thebrowser.Browser/Default/Code Cache",
        ],
    },
    AllowlistedTarget {
        id_suffix: "vscode",
        title: "Visual Studio Code cache",
        description: "VS Code GPU/CachedData/updater caches (preserves extensions and settings)",
        rel_paths: &[
            "Library/Application Support/Code/Cache",
            "Library/Application Support/Code/CachedData",
            "Library/Application Support/Code/Code Cache",
            "Library/Caches/com.microsoft.VSCode.ShipIt",
        ],
    },
    AllowlistedTarget {
        id_suffix: "jetbrains",
        title: "JetBrains IDEs cache & logs",
        description: "JetBrains index caches and logs in ~/Library/Caches/JetBrains and ~/Library/Logs/JetBrains",
        rel_paths: &["Library/Caches/JetBrains", "Library/Logs/JetBrains"],
    },
    AllowlistedTarget {
        id_suffix: "zed",
        title: "Zed editor cache",
        description: "Zed cache files in ~/Library/Caches/Zed",
        rel_paths: &["Library/Caches/Zed"],
    },
    AllowlistedTarget {
        id_suffix: "slack",
        title: "Slack desktop cache",
        description: "Slack Electron/updater caches in ~/Library/Caches/com.tinyspeck.slackmacgap*",
        rel_paths: &[
            "Library/Caches/com.tinyspeck.slackmacgap",
            "Library/Caches/com.tinyspeck.slackmacgap.ShipIt",
        ],
    },
    AllowlistedTarget {
        id_suffix: "discord",
        title: "Discord desktop cache",
        description: "Discord Electron caches in ~/Library/Application Support/discord/{Cache,Code Cache}",
        rel_paths: &[
            "Library/Application Support/discord/Cache",
            "Library/Application Support/discord/Code Cache",
        ],
    },
    AllowlistedTarget {
        id_suffix: "spotify",
        title: "Spotify audio/image cache",
        description: "Offline media cache in ~/Library/Caches/com.spotify.client",
        rel_paths: &["Library/Caches/com.spotify.client"],
    },
    AllowlistedTarget {
        id_suffix: "logs",
        title: "Safe developer & diagnostic logs",
        description: "Allowlisted logs in ~/Library/Logs/{Homebrew,DiagnosticReports,CoreSimulator}",
        rel_paths: &[
            "Library/Logs/Homebrew",
            "Library/Logs/DiagnosticReports",
            "Library/Logs/CoreSimulator",
        ],
    },
];

pub(super) fn find_target(suffix: &str) -> Option<&'static AllowlistedTarget> {
    ALLOWLISTED_TARGETS.iter().find(|t| t.id_suffix == suffix)
}

pub(super) fn resolve_target_dirs(
    ctx: &ScanContext,
    target: &AllowlistedTarget,
    warnings: &mut Vec<String>,
) -> Vec<PathBuf> {
    let candidates: Vec<PathBuf> = target
        .rel_paths
        .iter()
        .map(|rel| ctx.paths.home_dir.join(rel))
        .collect();
    resolve_safe_user_clean_dirs(
        &candidates,
        &ctx.paths.home_dir,
        "allowlisted cache",
        warnings,
    )
}
