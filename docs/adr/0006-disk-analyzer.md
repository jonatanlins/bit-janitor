# ADR-0006: Read-Only Disk Space Analyzer, Observational Insights, and Interactive GUI/CLI Exploration

- **Status:** Accepted, GUI palette, fonts, and layout superseded by [ADR-0008](./0008-clean-tiers-and-capsule-ui.md) (extends [ADR-0001](./0001-initial-architecture.md), [ADR-0002](./0002-cross-distro-linux-and-privilege-escalation.md), [ADR-0003](./0003-macos-support-and-cross-platform-privileges.md), and [ADR-0004](./0004-multi-os-module-registry-and-resilient-batching.md))
- **Date:** 2026-12-29

## Context

BitJanitor's cleaner modules ([ADR-0001](./0001-initial-architecture.md)–[ADR-0004](./0004-multi-os-module-registry-and-resilient-batching.md)) intentionally target only well-understood, low-risk caches, package stores, logs, and snapshots where automated cleanup or official tool delegation is safe. However, most disk exhaustion on Linux and macOS workstations originates outside targeted cleaner modules—inside project dependency trees (`node_modules`, `.venv`, `.cargo`), build directories (`target`, `DerivedData`), VM/container images, large archives/ISOs, or forgotten media folders.

The GUI sidebar previously exposed `NavPage::DiskAnalyzer` as a roadmap placeholder (`src/gui/views/roadmap/analyzer.rs`). Promoting Disk Analyzer into a first-class feature requires answering four architectural questions:

1. **Strict Read-Only Safety Boundary:** Allowing arbitrary directory deletion inside a general disk analyzer would directly undermine BitJanitor's safety model (curated targets, hard path guards, and official tool delegation). Users need clear visibility into *where* disk space is concentrated while retaining full manual agency outside BitJanitor for arbitrary files.
2. **Accurate, Bounded, Cross-Platform Traversal:** Scanning `$HOME` or `/` across Linux and macOS must avoid symlink loops, hardlink double-counting, virtual pseudo-filesystems (`/proc`, `/sys`, `/dev`, `/run`), macOS APFS firmlink double-counting (`/System/Volumes/Data` under `/`), unbounded memory growth on million-file trees, and whole-scan aborts on macOS TCC or root-owned permission errors.
3. **Honest Space Measurement:** Sparse files (e.g., VM disks, container layers) can report tens of gigabytes of logical size while occupying a fraction of that on disk, whereas exact byte-length comparisons are also useful for auditing and deterministic testing.
4. **Zero-Dependency Core & Responsive UX:** `src/core/` must remain free of `clap`, `iced`, and `tokio`, support immediate cooperative cancellation (`CancelToken`), stream live progress to the Iced GUI, and enable instant directory drill-down without re-scanning the filesystem.

## Decision

### 1. Explicit Read-Only Boundary & Non-Goals

Disk Analyzer is **strictly informational and read-only** across Core, CLI, and GUI:

- **Zero Filesystem Mutation:** `src/core/analyzer/` performs only read-only descriptor-relative directory/metadata queries (`src/core/analyzer/dir_walk.rs`: `openat` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, `fstatat` with `AT_SYMLINK_NOFOLLOW`, `fdopendir`/`readdir`, `fstat`, and `core::sys::disk_usage`). It never imports `core::safety::remove`, `CommandRunner`, or privilege escalation.
- **Zero Deletion Controls:** Neither `bit-janitor analyze` nor the GUI Disk Analyzer view exposes delete, trash, clean, or bulk-selection controls for analyzed paths.
- **Neutral, Non-Prescriptive Insights:** Analytical insights report factual space-impact metrics (byte totals, share percentages, recognized footprint categories, unreadable-path counts) and **must never instruct or recommend deleting or removing any path**. Copy such as *"Delete this folder"*, *"Consider removing X"*, or *"Safe to delete"* is forbidden; the user evaluates the data and acts manually outside BitJanitor (optionally using read-only `"Copy Path"` or `"Reveal"` helpers to inspect a folder in their OS file manager).
- **Non-Goals:** Replacing targeted cleaner modules, performing privileged root-elevated filesystem walks, or providing interactive file editing/deletion.

### 2. Core Engine (`src/core/analyzer/`)

#### Arena-Backed Tree & Bounded Memory

- Represent the analyzed hierarchy as a flat arena (`AnalysisTree` owning `Vec<AnalyzerNode>` indexed by newtype `NodeId(usize)`, with root at `NodeId::ROOT = NodeId(0)`).
- Traverse iteratively using an explicit FIFO work queue (`VecDeque<NodeId>`, with an incremental, open-handle-bounded stack for overflow subtrees) rather than recursion, avoiding call-stack overflow on deep trees and unbounded pending-path growth on wide overflow directories. Because every child is allocated strictly after its parent (`parent.0 < child.0`), a single reverse linear pass (`for idx in (1..nodes.len()).rev()`) rolls up exact totals bottom-up in `O(N)` time.
- **Memory Bounds Without Undercounting:**
  - Every directory maintains a streaming, bounded direct-file buffer (`O(max_files_per_dir)` transient memory, default `50`) using dual-metric retention (prioritizing the primary metric while reserving slots for the complementary metric so sparse large files survive instant metric toggles); evicted direct files fold immediately into `omitted_file_count`, `omitted_allocated_bytes`, `omitted_apparent_bytes`, and bounded per-category aggregates (`OmittedCategoryTotal`) so both byte totals and category insights remain exact.
  - A global arena ceiling (`max_nodes`, default `500_000`) bounds worst-case memory. If reached, remaining subtrees are measured via an incremental, descriptor-capped overflow walk and folded into the deepest retained ancestor with `truncated = true`, preserving exact byte totals and category roll-ups.
  - A global dual-metric top-K tracker (`largest_files`, default `20` per metric) tracks the heaviest non-zero individual files independently by `Allocated` and by `Apparent` and merges/deduplicates them by path so switching metrics never drops sparse disk images regardless of depth or per-directory file caps.
- Wrap `AnalysisReport` in `Arc<AnalysisReport>` in GUI state so `Message` clones stay `O(1)` and drill-down navigation (`tree.node(id)`, `tree.breadcrumbs(id)`, `tree.children_sorted(id, metric)`) is instant with zero filesystem I/O.

#### Traversal Safety & Cross-Platform Semantics

- **Root Validation:** Validate the target path up front (`fs::metadata` on the root itself so symlinks like macOS `/tmp -> /private/tmp` resolve cleanly); fail loudly (`CleanerError::Io` / `CleanerError::InvalidConfig`) if the path does not exist or is not a directory.
- **No Symlink Following (`src/core/analyzer/dir_walk.rs`):** Anchor traversal at an open root directory descriptor (`DirFd`) and inspect/descend all child entries strictly descriptor-relatively via `fstatat(..., AT_SYMLINK_NOFOLLOW)` and component-by-component `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` so directory and file symlinks are never followed—even if a queued directory is replaced with a symlink before traversal.
- **Hardlink Deduplication:** On Unix, when `st_nlink > 1`, track `(st_dev, st_ino)` in a `HashSet<(u64, u64)>` and count each inode once (`hardlink_duplicates_skipped` records skipped duplicates). Checking `nlink > 1` avoids hashing overhead for normal single-linked files.
- **Same-Filesystem Default (`one_file_system: bool`, default `true`):** Record the root's `st_dev` on Unix and skip descending into directories on other devices (`skipped_other_fs_count`, applied specifically to directory entries so ordinary files on overlayfs upper/lower layers are counted), avoiding accidental traversal into network shares, external drives, or container overlay mounts unless the caller explicitly enables `--cross-devices`.
- **Virtual Pseudo-Filesystems & macOS APFS Firmlinks (`src/core/analyzer/classify.rs`):** Always skip kernel pseudo-filesystems and APFS firmlinks/system volumes (`is_virtual_or_firmlink_path`: `/proc`, `/sys`, `/dev`, `/run` on Linux; `/dev`, `/Volumes`, `/System/Volumes/Data`, `/System/Volumes/Data/Volumes`, `/System/Volumes/VM`, `/System/Volumes/Preboot`, `/System/Volumes/Recovery`, `/System/Volumes/Update` on macOS) when descending from an ancestor directory—even with `--cross-devices`—while still allowing explicit scans when `path == root`.
- **Hidden Entries Included by Default (`include_hidden: bool`, default `true`):** Dot-prefixed directories (`.cache`, `.cargo`, `.local`, `.npm`, `.docker`, `.git`, `.Trash`) are primary space consumers and are included unless `--exclude-hidden` is passed.
- **Non-Fatal Permission Handling (Linux & macOS TCC):** Unlike `nix_store`'s `$HOME` GC-root finder (which prunes `Desktop`/`Documents`/`Library`), Disk Analyzer scans user folders normally so heavy user data is visible. Any `PermissionDenied` or read error (e.g., macOS TCC-protected app containers or root-only directories) increments `unreadable_count` / `unreadable_entries` and stores bounded sample paths (`max_error_samples = 20`) without failing the scan.

#### Dual Size Measurement Semantics

- Record **both** `allocated_bytes` (`MetadataExt::blocks().saturating_mul(512)` on Unix, falling back to `meta.len()` on non-Unix) and `apparent_bytes` (`meta.len()`) on every `AnalyzerNode`, `LargeFileEntry`, and `AnalysisSummary`.
- Default to **`SizeMetric::Allocated`** (matching `du`, `ncdu`, and `df`), ensuring sparse VM/container disk images reflect true disk consumption rather than inflated logical sizes.
- Expose **`SizeMetric::Apparent`** via CLI `--apparent-size` and an instant zero-rescan GUI metric toggle, and emit both fields in CLI JSON output.
- Directory totals equal the exact sum of contained deduplicated non-directory entries (regular files and symlinks), excluding directory inode metadata blocks so `parent_size == sum(children) + omitted_files` holds exactly and empty directories report `0 B`.

#### Cooperative Cancellation & Incremental Progress

- Accept `&CancelToken` and check `cancel.check()?` periodically (every 256 entries and on directory entry) to abort promptly with `CleanerError::Cancelled`.
- Accept `&mut dyn FnMut(&AnalyzeProgress)` throttled by elapsed wall-clock interval (`~75ms`) so `src/core/analyzer/` stays completely decoupled from async runtimes while delivering smooth live progress to the GUI.

#### Space-Impact Insights Engine (`src/core/analyzer/insights.rs`)

- Compute prioritized, purely observational `AnalyzerInsight` items for any focal `NodeId` (`compute_insights(tree, focus, metric)`), enabling dynamic insights both at scan root (CLI) and as the user drills into subdirectories (GUI).
- Recognize factual directory/file footprint categories (`FootprintCategory`: `BuildArtifacts`, `Dependencies`, `Caches`, `ContainersAndVms`, `VersionControl`, `LogsAndCrashData`, `MediaAndArchives`, `AppOrPackageStore`) without double-counting nested matches inside an already-categorized directory.
- Five insight kinds with deterministic thresholds (`InsightThresholds`):
  1. `DominantEntry`: single child holds `>= 35%` of focused directory (when focused directory has `>= 2` children).
  2. `TopConcentration`: top 3 children hold `>= 70%` of focused directory (when `>= 4` children).
  3. `CategoryFootprint`: recognized category totals `>= 10%` of focused directory (top 2 categories, linking `target_node` to the largest matching directory).
  4. `LargeSingleFile`: single file holds `>= 15%` of focused directory and `>= 50 MiB` (linking `target_node` to its parent directory).
  5. `UnreadablePaths`: emitted whenever `unreadable_count > 0` in the focused subtree to disclose partial visibility honestly.

### 3. CLI Interface (`bit-janitor analyze [PATH]`)

- Add `Commands::Analyze(AnalyzeArgs)` to `src/cli/args.rs` and `run_analyze` to `src/cli/commands.rs`:
  - `path: Option<PathBuf>` (defaults to `$HOME`).
  - `--top <N>` (default `15`, validated `>= 1`).
  - `--depth <N>` (default `1`, validated `1..=16`; controls displayed nesting depth while traversal always computes exact recursive totals).
  - `--min-percent <PCT>` (default `0.0`, validated `0.0..=100.0`).
  - `--apparent-size`, `--cross-devices`, `--exclude-hidden`, `--json`.
- Render human output (`src/cli/output/human.rs`) with header metadata, optional volume usage, ranked ASCII-safe proportional bar table (`[######..........]`), observational Space Insights section, notes (truncation, unreadable sample paths, skipped mounts, hardlink deduplication), terminal control-character escaping on all filesystem-derived text, and an explicit read-only footer.
- Render structured JSON (`src/cli/output/json.rs`) with `read_only: true`, `root_path`, `metric`, `one_file_system`, `include_hidden`, `disk_usage`, `summary` (`size_bytes`, `allocated_bytes`, `apparent_bytes`, `file_count`, `dir_count`, `unreadable_entries`, `unreadable_samples`, `skipped_other_fs_count`, `hardlink_duplicates_skipped`, `truncated`, `duration_ms`), bounded `entries` tree up to `depth`/`top`, and `insights` (non-UTF-8 Unix path bytes are lossily encoded with `U+FFFD` so JSON always remains valid UTF-8).

### 4. GUI Interface (`src/gui/views/analyzer/` & `src/gui/app/analyzer.rs`)

- Promote `NavPage::DiskAnalyzer` out of `src/gui/views/roadmap/` (delete `roadmap/analyzer.rs` and remove the sidebar `"Soon"` badge; retain `"Soon"` only on `ScheduledClean`).
- Modularize the feature across `src/gui/app/analyzer.rs` and `src/gui/views/analyzer/{mod,controls,summary,insights,table}.rs`.
- Store analyzer state in a dedicated `AnalyzerState` field on `App`, keeping analyzer runs independent of `AppPhase` (`Idle | Scanning | Cleaning`) while participating in `App::subscription()` animation frames, `Drop`, `CloseRequested`, and `ForceClose` cancellation, with a monotonic `run_id` guard matching `scan_id`.
- Stream live `AnalyzeProgress` from an OS worker thread (`bit-janitor-analyze`) via `iced::futures::channel::mpsc::unbounded` + `Task::stream`, preserving zero async dependencies in `src/core/`.
- Preserve BitJanitor's **Midnight Utility** palette, bundled static IBM Plex fonts (`assets/fonts/`), and `#FFFFFF`-stroked inline SVGs (`src/gui/icons.rs`: `DONUT_LARGE`, `CHEVRON_RIGHT`, `ARROW_UP`, `COPY`, `EXTERNAL_LINK`, `HARD_DRIVE`, `INFO`, `VERIFIED_USER`, `FOLDER`, `DESCRIPTION`, `WARNING`, `CHECK_CIRCLE`):
  - Top bar with `"Read-Only"` pill badge and `"Analyze"` / `"Cancel"` / `"Refresh"` controls.
  - Target preset pills (`"Home (~)"`, plus `"Root (/)"` on Linux or `"Data Volume"` on macOS when `primary_disk_path()` is `/System/Volumes/Data`) + editable path `text_input` + instant `"Metric"` toggle (`"Disk Size"` / `"Apparent"`) + `"Stay on same filesystem"` checkbox.
  - Interactive drill-down explorer: `"Up"` button, clickable breadcrumbs, `"Copy Path"` (`iced::clipboard::write`), read-only `"Reveal"` (`open -R` in Finder on macOS, `xdg-open` on directory or parent directory on Linux), summary metrics + `canvas` segmented horizontal breakdown bar (`src/gui/widgets/breakdown.rs`), observational Space Insights cards with `"Inspect"` navigation, and a filterable ranked table (`All | Folders | Files`) with proportional bars, bounded visible row cap (`MAX_VISIBLE_ENTRIES`), and omitted-file disclosure.

### 5. Testing & Verification Strategy

- Unit tests in `src/core/analyzer/tests.rs` covering exact recursive totals, `Allocated` vs `Apparent` (including Unix sparse files), symlink non-following, `(dev, ino)` hardlink deduplication, hidden-entry inclusion/exclusion, `max_files_per_dir` and `max_nodes` truncation roll-up, virtual/firmlink path guards across Linux/macOS, cooperative cancellation, progress callback delivery, insight thresholds, and an automated wording-policy test asserting zero deletion-advice phrases in generated insights.
- CLI unit and characterization tests verifying flag parsing, validation failures, human rendering, JSON schema, and strict read-only preservation of fixtures.
- GUI state/update/cancellation/drill-down tests in `src/gui/app/tests.rs` and `tests/characterization/gui.rs`, plus `icons.rs` SVG validation for new icons.
- Full verification under `nix develop`: `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo clippy --all-targets --no-default-features -- -D warnings`, production complexity clippy (`too_many_lines`, `cognitive_complexity`), and `cargo test` for both `--all-features` and `--no-default-features`.

## Alternatives Considered

- **Adding a "Delete" or "Move to Trash" button inside Disk Analyzer:** Rejected as a non-negotiable safety and product boundary. Arbitrary user-space deletion bypasses BitJanitor's curated target allowlists, hard path guards, and official tool delegation.
- **Re-scanning the filesystem on every directory click instead of retaining an arena tree:** Rejected because re-scanning adds seconds of latency per click and prevents instant metric switching (`Allocated` vs `Apparent`) and instant scoped insights.
- **Storing every single file in memory without per-directory caps:** Rejected because developer workstations with millions of small files (e.g., `node_modules`, `.git/objects`) could consume gigabytes of RAM; capping retained direct file nodes per directory while accurately folding omitted counts/bytes preserves exactness with bounded memory.
- **Using `Apparent` size as the sole or default metric:** Rejected because sparse disk images (Docker/Podman/QEMU/OrbStack) would appear vastly larger than their real disk consumption; storing both `allocated_bytes` and `apparent_bytes` with `Allocated` as default is honest and allows zero-rescan switching.
- **Adding third-party crates (`rayon`, `open`, `arboard`, `rfd`) for parallelism, reveal, clipboard, or file dialogs:** Rejected per `AGENTS.md` (zero unnecessary dependencies). `std::fs`, `iced::clipboard::write`, `std::process::Command` (`xdg-open`/`open`), and an editable path input with presets satisfy all requirements cleanly with zero added dependencies.

## Consequences

- **Positive:** Users gain fast, transparent, cross-platform disk space diagnostics in both CLI and GUI; zero risk of accidental file deletion from the analyzer; instant drill-down and metric switching without re-scanning; zero new crates and minimal documented POSIX FFI in `dir_walk.rs` for descriptor-relative `O_NOFOLLOW` safety; clean separation across `core`, `cli`, and `gui`.
- **Negative / Trade-offs:** Large directory scans keep an arena of directory nodes in memory until cleared or replaced (bounded by `max_nodes` and `max_files_per_dir`); single-threaded traversal prioritizes predictable I/O and simple cancellation over multi-threaded saturation on NVMe arrays (a future optimization can parallelize behind the same `analyze_path` signature without breaking CLI/GUI contracts).
