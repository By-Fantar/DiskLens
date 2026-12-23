# Disk Lens 1.1 — validation notes

Version 1.1.0 · 13 December 2026

## Why this version exists

A generated version 1.0 inventory was reported as 2.33 GB and crashed the browser with STATUS_BREAKPOINT. The old HTML loaded the entire inventory as one JavaScript resource. Version 1.1 removes that loading path: it streams the old report into a local SQLite database and serves a small summary and individual pages.

The crash code alone does not establish a unique cause. The oversized payload was nevertheless a concrete design flaw, and these checks target that scale directly.

## Large report regression

A synthetic legacy report was generated using the original schema. It contains **6,000,000 files and 1,001 folders** and is larger than the reported input.

| Measurement | Observed result |
|---|---:|
| Legacy source size | 2,694,966,219 bytes (2.51 GiB) |
| Imported records | 6,001,001; none truncated |
| Generated database | 1,973,719,040 bytes (1.84 GiB) |
| Compact summary | 8,049 bytes |
| Largest 100-row API response in the backend checks | 51,574 bytes |
| Browser's first 75-row page | 38,511 bytes |
| Browser's second 75-row page | 35,955 bytes |
| Full-inventory browser requests | 0 |
| Browser JavaScript heap observed after overview/page navigation | 3,005,184 bytes (2.87 MiB) |
| Import plus indexing time on the test machine | 134.044 seconds |
| Peak importer process resident memory | 88,633,344 bytes (84.5 MiB) |
| Peak process resident memory across import and query tests | 107,765,760 bytes (102.8 MiB) |
| Original source after conversion | Unchanged; SHA-256 verified |

These are measurements from a synthetic Linux test fixture, not promises about your scan, Windows memory use, conversion time, or disk requirements. Conversion time and database size depend on the inventory and storage device. The browser heap figure covers JavaScript memory, not the browser's entire process.

Twenty-seven scale assertions checked exact counts and byte totals, non-overlapping pages, folder totals, candidate counts, filters, bounded response sizes, review-selection overlap removal, and CSV export.

Initial largest-file, next-page, folder, and candidate API queries took 0–5 ms on the test machine after indexing. Full-inventory substring searches and uncached type/date filters inspect many records and can take seconds. The browser shows a loading state; it still does not load the complete inventory. Repeated filter totals are cached with a fixed limit.

## Browser and API checks

- **50 browser checks** using controlled API responses passed: navigation, pagination, sorting, filters, breadcrumbs, selection totals, export IDs, session tokens, empty Explorer responses, retry, stale request cancellation, notices, hostile strings, partial/quick scans, offline launcher instructions, and mobile layout.
- The node cache stayed at or below **300 records** while browsing more than 750 distinct records. Visible tables contain at most **75 rows**. Selections retain IDs, capped at **10,000**.
- **15 integration checks** using the actual C# HTTP viewer and SQLite-backed store passed, including legacy import, charts, category filtering, parent/child selection, node details, issues, and streamed CSV download.
- **35 backend/API corner cases** passed, covering Unicode/accented search, literal wildcard characters, SQL-injection strings, page bounds, filters, selected-parent deduplication, unknown allocation, CSV formula neutralization, 2,000-notice paging, token/origin rejection, and refusal to serve legacy `data.js`.
- The real browser also opened the complete six-million-file indexed fixture, navigated pages, and returned to the overview with no JavaScript errors and no inventory-file request.

## Compatibility and retained scanner checks

The complete scanner/store/viewer source compiles as **C# 5 against .NET Framework 4.5 reference assemblies**. The assembled PowerShell script parses with zero syntax errors in the official PowerShell 7.4.6 parser and was reviewed for PowerShell 5.1 compatibility.

The original scanner's 14 component assertions remain relevant: native structure layouts, recursive sizes, allocation totals, unknown propagation, item counts, latest descendant modification, partial coverage, empty folders, and safe JSON serialization. This update changes the report loading/storage path; the native scanning engine remains the same.

## Environment and limits

Tests ran on Linux with .NET 8.0.11, SQLite 3.46.1, and headless Chromium. The native SQLite API was mapped to the Linux system library for component tests. Windows builds use the SQLite library supplied by Windows 10/11 (`winsqlite3.dll`) and require no downloaded database runtime.

**Actual Windows PowerShell 5.1 execution, native Windows drive enumeration, the Windows SQLite DLL, and launching Explorer were not executed here.** Compilation and component/browser tests are not an end-to-end Windows run.

The legacy importer and report viewer keep the inventory on disk. A fresh scan still holds its native metadata list in memory while traversing and aggregating; use focused scan roots or `-MaxItems` when that stage needs a memory limit.

The demo contains fictional files and capacity values. It is not a scan of the user's computer.
