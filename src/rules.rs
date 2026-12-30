//! Cleanup rule table. Deny by default: a path is touched only if a rule here names it.
//! Ratings and targets follow vendor documentation and open cleaners such as Mole and BleachBit.

use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Rating {
    /// Rebuilds by itself; only time or a re-download is lost.
    Safe,
    /// Fine to remove, but check the list first.
    Confirm,
    /// Size shown so you can decide; the tool will not remove it.
    Report,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// Delete what is inside each target; the target folder stays.
    Contents,
    /// Like Contents, but a target with anything recent in it is left out whole.
    WholeFolders,
    /// Delete inside each child of the target except the newest N.
    KeepNewest(usize),
    /// Run the owner's own command.
    Command(&'static [&'static str]),
    /// Sweep each child of ~/Library/Caches, minus the deny list.
    CacheSweep,
    /// Installer images; these go to the Trash.
    Installers,
    /// Stale project build folders.
    Artifacts,
    /// Measure only.
    Report,
}

pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub group: &'static str,
    pub rating: Rating,
    pub kind: Kind,
    pub targets: &'static [&'static str],
    /// Substrings of running process paths. If any match, the rule waits.
    pub guards: &'static [&'static str],
    /// A dry run of the command. What it reports replaces the size and paths shown.
    pub preview: &'static [&'static str],
    pub min_age_days: u32,
    pub regenerates: &'static str,
    pub advice: &'static str,
}

const BASE: Rule = Rule {
    id: "",
    title: "",
    group: "",
    rating: Rating::Safe,
    kind: Kind::Contents,
    targets: &[],
    guards: &[],
    preview: &[],
    min_age_days: 0,
    regenerates: "",
    advice: "",
};

#[cfg(not(windows))]
const XCODE: &[&str] = &["Xcode.app", "Simulator.app", "xcodebuild", "CoreSimulatorService"];
#[cfg(not(windows))]
const CHROMIUM_LEAVES: &[&str] = &[
    "~/Library/Application Support/Google/Chrome/*/Code Cache",
    "~/Library/Application Support/Google/Chrome/*/GPUCache",
    "~/Library/Application Support/Google/Chrome/*/DawnCache",
    "~/Library/Application Support/Google/Chrome/GrShaderCache",
    "~/Library/Application Support/Google/Chrome/ShaderCache",
    "~/Library/Caches/Google/Chrome",
];

#[cfg(not(windows))]
pub static RULES: &[Rule] = &[
    // Apps and updates
    Rule { id: "app_updates", title: "Downloaded app updates", group: "Apps", kind: Kind::WholeFolders,
        targets: &["~/Library/Caches/*.ShipIt", "~/Library/Caches/@*-updater"], min_age_days: 1,
        regenerates: "Update installers. The app downloads them again next time it updates. A folder with anything from the last day stays whole, in case an update is waiting.", ..BASE },
    Rule { id: "app_caches", title: "App caches", group: "Apps", rating: Rating::Confirm, kind: Kind::CacheSweep,
        targets: &["~/Library/Caches"], min_age_days: 2,
        regenerates: "Apps rebuild these as you use them. Files touched in the last 2 days are left alone.", ..BASE },
    Rule { id: "logs", title: "Old app logs", group: "Apps", targets: &["~/Library/Logs"], min_age_days: 7,
        regenerates: "Diagnostics only. Logs from the last 7 days stay.", ..BASE },
    Rule { id: "chrome", title: "Chrome caches", group: "Apps", targets: CHROMIUM_LEAVES, guards: &["Google Chrome.app"],
        regenerates: "Rebuilt while browsing. Logins, history and bookmarks are not touched.", ..BASE },
    Rule { id: "brave", title: "Brave caches", group: "Apps", guards: &["Brave Browser.app"],
        targets: &["~/Library/Caches/BraveSoftware", "~/Library/Application Support/BraveSoftware/Brave-Browser/*/Code Cache", "~/Library/Application Support/BraveSoftware/Brave-Browser/*/GPUCache"],
        regenerates: "Rebuilt while browsing. Logins and history are not touched.", ..BASE },
    Rule { id: "edge", title: "Edge caches", group: "Apps", guards: &["Microsoft Edge.app"],
        targets: &["~/Library/Caches/Microsoft Edge", "~/Library/Application Support/Microsoft Edge/*/Code Cache", "~/Library/Application Support/Microsoft Edge/*/GPUCache"],
        regenerates: "Rebuilt while browsing. Logins and history are not touched.", ..BASE },
    Rule { id: "firefox", title: "Firefox cache", group: "Apps", guards: &["Firefox.app"],
        targets: &["~/Library/Caches/Firefox", "~/Library/Caches/Mozilla"],
        regenerates: "Rebuilt while browsing.", ..BASE },
    Rule { id: "slack", title: "Slack cache", group: "Apps", guards: &["Slack.app"],
        targets: &["~/Library/Application Support/Slack/Cache", "~/Library/Application Support/Slack/Code Cache"],
        regenerates: "Rebuilt when Slack runs. Messages stay in Slack.", ..BASE },
    Rule { id: "discord", title: "Discord cache", group: "Apps", guards: &["Discord.app"],
        targets: &["~/Library/Application Support/discord/Cache", "~/Library/Application Support/discord/Code Cache"],
        regenerates: "Rebuilt when Discord runs.", ..BASE },
    Rule { id: "teams", title: "Teams cache", group: "Apps", guards: &["Microsoft Teams"],
        targets: &["~/Library/Caches/com.microsoft.teams2"],
        regenerates: "Rebuilt when Teams runs.", ..BASE },
    Rule { id: "vscode", title: "VS Code caches", group: "Apps", guards: &["Visual Studio Code.app"],
        targets: &["~/Library/Application Support/Code/Cache", "~/Library/Application Support/Code/CachedData", "~/Library/Application Support/Code/CachedExtensionVSIXs", "~/Library/Application Support/Code/logs"],
        regenerates: "Rebuilt on next launch. Settings and extensions stay.", ..BASE },
    Rule { id: "cursor", title: "Cursor caches", group: "Apps", guards: &["Cursor.app"],
        targets: &["~/Library/Application Support/Cursor/Cache", "~/Library/Application Support/Cursor/CachedData", "~/Library/Application Support/Cursor/CachedExtensionVSIXs"],
        regenerates: "Rebuilt on next launch.", ..BASE },
    Rule { id: "claude_cache", title: "Claude desktop cache", group: "Apps", guards: &["Claude.app"],
        targets: &["~/Library/Caches/com.anthropic.claudefordesktop"],
        regenerates: "Rebuilt on next launch. Your sessions and memory are elsewhere and are not touched.", ..BASE },

    // Developer tools
    Rule { id: "yarn", title: "Yarn cache", group: "Developer", kind: Kind::Command(&["yarn", "cache", "clean"]),
        targets: &["~/Library/Caches/Yarn"], guards: &["yarn"], regenerates: "Packages download again on the next install.", ..BASE },
    Rule { id: "homebrew", title: "Homebrew old versions and downloads", group: "Developer", rating: Rating::Confirm, kind: Kind::Command(&["brew", "cleanup"]),
        targets: &["~/Library/Caches/Homebrew"], preview: &["brew", "cleanup", "--dry-run"],
        regenerates: "Old versions of installed tools and outdated downloads. Current versions and your Homebrew settings stay, but anything tied to an old version can stop working.", ..BASE },
    Rule { id: "npm", title: "npm cache", group: "Developer", kind: Kind::Command(&["npm", "cache", "clean", "--force"]),
        targets: &["~/.npm/_cacache"], guards: &["npx"], regenerates: "Packages download again on the next install.", ..BASE },
    Rule { id: "pnpm", title: "pnpm unused packages", group: "Developer", kind: Kind::Command(&["pnpm", "store", "prune"]),
        targets: &["~/Library/pnpm/store"], guards: &["pnpm"], regenerates: "Only packages no project uses. Shown size is the whole store, so expect less.", ..BASE },
    Rule { id: "pip", title: "pip cache", group: "Developer", kind: Kind::Command(&["pip3", "cache", "purge"]),
        targets: &["~/Library/Caches/pip"], regenerates: "Packages download again on the next install.", ..BASE },
    Rule { id: "uv", title: "uv unused cache", group: "Developer", kind: Kind::Command(&["uv", "cache", "prune"]),
        targets: &["~/.cache/uv"], regenerates: "Only entries no environment uses.", ..BASE },
    Rule { id: "go_build", title: "Go build cache", group: "Developer", kind: Kind::Command(&["go", "clean", "-cache"]),
        targets: &["~/Library/Caches/go-build"], regenerates: "Rebuilt on the next compile.", ..BASE },
    Rule { id: "go_mod", title: "Go module downloads", group: "Developer", rating: Rating::Confirm, kind: Kind::Command(&["go", "clean", "-modcache"]),
        targets: &["~/go/pkg/mod"], regenerates: "All module source downloads again; offline builds stop until then.", ..BASE },
    Rule { id: "cargo_cache", title: "Cargo crate downloads", group: "Developer", targets: &["~/.cargo/registry/cache"],
        guards: &["cargo", "rust-analyzer"], regenerates: "Compressed crates download again. Unpacked sources stay.", ..BASE },
    Rule { id: "rustup_dl", title: "Rustup downloads", group: "Developer", targets: &["~/.rustup/downloads", "~/.rustup/tmp"],
        regenerates: "Installer leftovers. Toolchains stay.", ..BASE },
    Rule { id: "small_dev", title: "Linter and bundler caches", group: "Developer",
        targets: &["~/.cache/ruff", "~/.cache/mypy", "~/.cache/pre-commit", "~/.cache/node-gyp", "~/.cache/electron", "~/.turbo/cache", "~/.vite/cache", "~/.cache/webpack"],
        regenerates: "Rebuilt the next time each tool runs.", ..BASE },
    Rule { id: "artifacts", title: "Old project build folders", group: "Developer", rating: Rating::Confirm, kind: Kind::Artifacts, min_age_days: 7,
        regenerates: "node_modules, target and similar, untouched for 7 days, not tracked by Git. Reinstall or rebuild to get them back.", ..BASE },

    // Xcode
    Rule { id: "derived_data", title: "Xcode DerivedData", group: "Xcode", targets: &["~/Library/Developer/Xcode/DerivedData"], guards: XCODE,
        regenerates: "Build output and indexes. Projects rebuild.", ..BASE },
    Rule { id: "xcode_caches", title: "Xcode caches", group: "Xcode", guards: XCODE,
        targets: &["~/Library/Caches/com.apple.dt.Xcode", "~/Library/Developer/Xcode/Products", "~/Library/Developer/CoreSimulator/Caches", "~/Library/Developer/XCTestDevices"],
        regenerates: "Rebuilt by Xcode.", ..BASE },
    Rule { id: "device_support", title: "Old device symbols", group: "Xcode", rating: Rating::Confirm, kind: Kind::KeepNewest(2), guards: XCODE,
        targets: &["~/Library/Developer/Xcode/iOS DeviceSupport", "~/Library/Developer/Xcode/watchOS DeviceSupport", "~/Library/Developer/Xcode/tvOS DeviceSupport"],
        regenerates: "Symbols come back when that device version reconnects. The newest two stay.", ..BASE },
    Rule { id: "sim_unavailable", title: "Simulators with no runtime", group: "Xcode", kind: Kind::Command(&["xcrun", "simctl", "delete", "unavailable"]), guards: XCODE,
        targets: &[], regenerates: "Only simulators that can no longer run.", ..BASE },
    Rule { id: "archives", title: "Xcode archives", group: "Xcode", rating: Rating::Report, kind: Kind::Report,
        targets: &["~/Library/Developer/Xcode/Archives"], advice: "These hold shipped builds and cannot be regenerated. Remove them one at a time in Xcode Organizer.", ..BASE },

    // Containers and AI models
    Rule { id: "docker_build", title: "Docker build cache", group: "Containers and models", kind: Kind::Command(&["docker", "builder", "prune", "-f"]),
        regenerates: "Layers rebuild on the next image build. Docker must be running.", ..BASE },
    Rule { id: "docker_prune", title: "Stopped Docker containers and dangling images", group: "Containers and models", rating: Rating::Confirm, kind: Kind::Command(&["docker", "system", "prune", "-f"]),
        regenerates: "Stopped containers and unused networks go. Named volumes stay. Measure free space afterwards, because Docker returns it slowly.", ..BASE },
    Rule { id: "docker_disk", title: "Docker disk image", group: "Containers and models", rating: Rating::Report, kind: Kind::Report,
        targets: &["~/Library/Containers/com.docker.docker/Data/vms/0/data"], advice: "Never delete Docker.raw. Use the Docker rules here, or Docker Desktop's own settings.", ..BASE },
    Rule { id: "orbstack", title: "OrbStack data", group: "Containers and models", rating: Rating::Report, kind: Kind::Report,
        targets: &["~/Library/Group Containers/HUAQ24HBR6.dev.orbstack/data", "~/.orbstack"], advice: "Prune inside OrbStack. Never delete data.img.", ..BASE },
    Rule { id: "ollama", title: "Ollama models", group: "Containers and models", rating: Rating::Report, kind: Kind::Report,
        targets: &["~/.ollama/models"], advice: "Run `ollama list`, then `ollama rm <model>` for ones you no longer use.", ..BASE },
    Rule { id: "huggingface", title: "Hugging Face models", group: "Containers and models", rating: Rating::Report, kind: Kind::Report,
        targets: &["~/.cache/huggingface/hub"], advice: "Run `hf cache ls`, then `hf cache rm --dry-run`.", ..BASE },
    Rule { id: "lmstudio", title: "LM Studio models", group: "Containers and models", rating: Rating::Report, kind: Kind::Report,
        targets: &["~/.lmstudio/models"], advice: "Remove models inside LM Studio.", ..BASE },
    Rule { id: "claude_vm", title: "Claude desktop VM", group: "Containers and models", rating: Rating::Report, kind: Kind::Report,
        targets: &["~/Library/Application Support/Claude/vm_bundles"],
        advice: "Used by Claude's Cowork feature. If you don't use it, quit Claude and delete this folder yourself. It re-downloads about 10 GB on next use and any session state inside is lost.", ..BASE },

    // Personal files
    Rule { id: "installers", title: "Installer files", group: "Your files", rating: Rating::Confirm, kind: Kind::Installers,
        targets: &["~/Downloads", "~/Desktop"], regenerates: "Disk images and packages. They go to the Trash, so check each one and download again if needed.", ..BASE },
    Rule { id: "trash", title: "Trash", group: "Your files", rating: Rating::Report, kind: Kind::Report, targets: &["~/.Trash"],
        advice: "Nothing here is freed until the Trash is emptied. Review it, then use Finder > Empty Trash.", ..BASE },
    Rule { id: "ios_backups", title: "iPhone and iPad backups", group: "Your files", rating: Rating::Report, kind: Kind::Report,
        targets: &["~/Library/Application Support/MobileSync/Backup"], advice: "A deleted backup cannot be recovered. Manage them in Finder > your device > Manage Backups.", ..BASE },
    Rule { id: "mail_downloads", title: "Mail attachment copies", group: "Your files", rating: Rating::Report, kind: Kind::Report,
        targets: &["~/Library/Containers/com.apple.mail/Data/Library/Mail Downloads"], advice: "Copies of opened attachments. The originals stay in Mail.", ..BASE },
    Rule { id: "messages", title: "Messages attachments", group: "Your files", rating: Rating::Report, kind: Kind::Report,
        targets: &["~/Library/Messages/Attachments"], advice: "Manage in Messages > Settings. Deleting files directly breaks conversations.", ..BASE },
];

#[cfg(windows)]
pub static RULES: &[Rule] = &[
    Rule { id: "temp", title: "Temporary files", group: "Windows", targets: &["%TEMP%"], min_age_days: 7,
        regenerates: "Files unused for 7 days. In-use files are skipped.", ..BASE },
    Rule { id: "wer", title: "Error reports", group: "Windows",
        targets: &["%LOCALAPPDATA%/Microsoft/Windows/WER/ReportArchive", "%LOCALAPPDATA%/Microsoft/Windows/WER/ReportQueue"],
        regenerates: "Crash reports already stored or not yet sent.", ..BASE },
    Rule { id: "crash_dumps", title: "App crash dumps", group: "Windows", rating: Rating::Confirm, targets: &["%LOCALAPPDATA%/CrashDumps"],
        regenerates: "Debugging evidence for past crashes.", ..BASE },
    Rule { id: "chrome", title: "Chrome caches", group: "Browsers", guards: &["chrome"],
        targets: &["%LOCALAPPDATA%/Google/Chrome/User Data/*/Cache", "%LOCALAPPDATA%/Google/Chrome/User Data/*/Code Cache", "%LOCALAPPDATA%/Google/Chrome/User Data/*/GPUCache", "%LOCALAPPDATA%/Google/Chrome/User Data/ShaderCache"],
        regenerates: "Rebuilt while browsing. Logins and history are not touched.", ..BASE },
    Rule { id: "edge", title: "Edge caches", group: "Browsers", guards: &["msedge"],
        targets: &["%LOCALAPPDATA%/Microsoft/Edge/User Data/*/Cache", "%LOCALAPPDATA%/Microsoft/Edge/User Data/*/Code Cache", "%LOCALAPPDATA%/Microsoft/Edge/User Data/*/GPUCache"],
        regenerates: "Rebuilt while browsing.", ..BASE },
    Rule { id: "firefox", title: "Firefox cache", group: "Browsers", guards: &["firefox"],
        targets: &["%LOCALAPPDATA%/Mozilla/Firefox/Profiles/*/cache2"], regenerates: "Rebuilt while browsing.", ..BASE },
    Rule { id: "npm", title: "npm cache", group: "Developer", kind: Kind::Command(&["npm", "cache", "clean", "--force"]),
        targets: &["%LOCALAPPDATA%/npm-cache"], regenerates: "Packages download again.", ..BASE },
    Rule { id: "pip", title: "pip cache", group: "Developer", kind: Kind::Command(&["pip", "cache", "purge"]),
        targets: &["%LOCALAPPDATA%/pip/Cache"], regenerates: "Packages download again.", ..BASE },
    Rule { id: "nuget", title: "NuGet caches", group: "Developer", rating: Rating::Confirm, kind: Kind::Command(&["dotnet", "nuget", "locals", "all", "--clear"]),
        targets: &["%USERPROFILE%/.nuget/packages", "%LOCALAPPDATA%/NuGet/v3-cache"], guards: &["devenv"], regenerates: "Packages restore on the next build. Close Visual Studio first.", ..BASE },
    Rule { id: "artifacts", title: "Old project build folders", group: "Developer", rating: Rating::Confirm, kind: Kind::Artifacts, min_age_days: 7,
        regenerates: "node_modules, target and similar, untouched for 7 days, not tracked by Git.", ..BASE },
    Rule { id: "docker_prune", title: "Stopped Docker containers and dangling images", group: "Developer", rating: Rating::Confirm, kind: Kind::Command(&["docker", "system", "prune", "-f"]),
        regenerates: "Stopped containers and unused networks go. Named volumes stay.", ..BASE },
    Rule { id: "installers", title: "Installer files", group: "Your files", rating: Rating::Confirm, kind: Kind::Installers,
        targets: &["%USERPROFILE%/Downloads"], regenerates: "Goes to the Recycle Bin, so check each one.", ..BASE },
    Rule { id: "winsxs", title: "Windows component store", group: "Explained", rating: Rating::Report, kind: Kind::Report,
        advice: "Never delete from WinSxS. In an administrator terminal run: Dism /Online /Cleanup-Image /AnalyzeComponentStore, then /StartComponentCleanup.", ..BASE },
    Rule { id: "windows_old", title: "Previous Windows install", group: "Explained", rating: Rating::Report, kind: Kind::Report, targets: &["C:/Windows.old"],
        advice: "Remove it through Settings > System > Storage > Cleanup recommendations. You lose the option to go back.", ..BASE },
    Rule { id: "hiberfil", title: "Hibernation file", group: "Explained", rating: Rating::Report, kind: Kind::Report,
        advice: "Never delete hiberfil.sys. To remove it, run powercfg /hibernate off as administrator; you lose hibernation.", ..BASE },
    Rule { id: "wsl", title: "WSL disks", group: "Explained", rating: Rating::Report, kind: Kind::Report, targets: &["%LOCALAPPDATA%/wsl"],
        advice: "Live distro disks. Run wsl --shutdown, then compact with wsl --manage <distro> --compact if your version has it.", ..BASE },
    Rule { id: "docker_disk", title: "Docker disk", group: "Explained", rating: Rating::Report, kind: Kind::Report, targets: &["%LOCALAPPDATA%/Docker/wsl/disk"],
        advice: "Never delete docker_data.vhdx. Prune inside Docker, then compact with Docker stopped.", ..BASE },
    Rule { id: "recycle", title: "Recycle Bin", group: "Your files", rating: Rating::Report, kind: Kind::Report,
        advice: "Nothing there is freed until you empty it from the desktop icon.", ..BASE },
];

/// Children of ~/Library/Caches that break macOS features or belong to something live.
pub const CACHE_DENY: &[&str] = &[
    "com.apple.FontRegistry*",
    "com.apple.Spotlight*",
    "CloudKit*",
    "com.apple.containermanagerd*",
    "com.apple.homed*",
    "com.apple.HomeKit*",
    "FamilyCircle*",
    "com.apple.bird*",
    "com.apple.ap.*",
    "com.apple.nsurlsessiond*",
    "com.apple.parsecd*",
    "com.apple.Safari*",
    "pypoetry*",
    "pnpm*",
    "ms-playwright*",
    "Homebrew",
    "Yarn",
    "pip",
    "uv",
    "go-build",
    "*.ShipIt",
    "@*-updater",
    "Google",
    "BraveSoftware",
    "Microsoft Edge",
    "Firefox",
    "Mozilla",
    "com.anthropic.claudefordesktop",
    "claude-cli-nodejs",
    "com.apple.dt.Xcode",
    "com.microsoft.teams2",
    "ollama",
    "huggingface",
    "SentryCrash",
    "com.apple.*d",
    "com.apple.*agent*",
];

/// Absolute last line of defence, checked at the moment of deletion even for named rules.
pub const NEVER_CLEAN: &[&str] = &[
    "~/.claude",
    "~/.codex",
    "~/.ssh",
    "~/.gnupg",
    "~/.aws/credentials",
    "~/.kube/config",
    "~/Library/Keychains",
    "~/Library/Mail",
    "~/Library/Messages",
    "~/Library/Containers",
    "~/Library/Group Containers",
    "~/Library/Mobile Documents",
    "~/Library/CloudStorage",
    "~/Library/Autosave Information",
    "~/Library/Preferences",
];
