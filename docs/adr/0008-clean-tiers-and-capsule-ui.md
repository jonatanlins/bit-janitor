# ADR-0008: Basic and Advanced Clean Pages, Disk Breakdown, and Capsule UI

- **Status:** Accepted (supersedes the palette, fonts, and layout in section 4 of [ADR-0006](./0006-disk-analyzer.md))
- **Date:** 2027-01-01

## Context

Smart Scan listed every category on one page with one clean button, so caches sat next to container volumes and old system generations. It also did not show what fills the disk. Text was mostly 11 to 13 px, which the maintainer found hard to read.

## Decision

- **Two clean pages.** `CleanTier` splits scan items by their existing `RiskLevel`. Basic clean has `Safe` items and the trash. Advanced clean has the other `Moderate` items and all `Dangerous` items. A module with both kinds appears on both pages.
- **Separate selections.** Each tier keeps its own selection, and its clean button only acts on that tier. Advanced clean starts with nothing selected.
- **Disk breakdown.** `core::disk_breakdown` measures personal files, apps, and junk. System is the remaining used space, so the parts always add up to the disk total. On Linux, apps are packages that own a visible `.desktop` file, Flatpak installations, and unowned `/opt` folders. On macOS, apps are the `/Applications` folders. The measurement is read-only and runs outside the clean flow.
- **Visual system.** The GUI uses a charcoal palette with a lime accent, pill controls, rounded cards, and top navigation. Inter replaces IBM Plex Sans, with 15 px body text and a 13 px minimum. IBM Plex Mono stays for paths and timestamps.

Root privileges, path guards, scheduled profiles, CLI behavior, and the read-only analyzer boundary do not change.

## Alternatives Considered

- **One page with a risk filter:** Less code, but one button could still clean risky items together with caches.
- **Use the system font:** It matches the desktop, but missing fonts caused blank glyphs before (#10).
- **Count every package as an app:** Simple, but most packages are libraries and system parts.

## Consequences

- **Positive:** Routine cleaning is one click, and risky items always need an explicit choice.
- **Negative / Trade-offs:** The app size on Linux is an estimate. Apps without a desktop entry and shared libraries count as system.
