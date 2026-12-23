# Disk Lens 1.1

**A small Windows script with an interactive report to help you decide what to remove.**

Disk Lens inventories file and folder metadata, measures space, and opens a local dashboard in your browser. Browse your folders, find large old files, build a review list, and jump to an item in Windows Explorer.

## Recover a large report that crashed the browser

Version 1.0 loaded the complete `data.js` inventory into the browser. Multi-gigabyte inventories can exceed the browser's practical loading/memory limits. Version 1.1 keeps the inventory in a local database and requests only the summary or the current page (75 rows).

**You can reuse your existing scan.**

1. Close the old Disk Lens console and its crashed browser tab.
2. Extract this updated ZIP into a new folder.
3. Double-click **Repair-Last-Report.cmd**.
4. Wait while the console imports your existing report and builds its indexes. A multi-gigabyte report can take several minutes. Progress appears in the console.
5. The updated report opens automatically. Keep the console window open while using it.

The conversion reads `data.js` a little at a time; it does not load it as one large string or JavaScript program. Your original `data.js` stays in place. The database and its indexes require additional free disk space in the report folder (several gigabytes can be needed for a multi-gigabyte source). If that drive is nearly full, move the complete report folder to a drive with room and use `-ViewReport` with its new location. After a successful conversion, subsequent openings use the saved index.

If the report you want is not the last one, open PowerShell in the extracted folder and use:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\DiskLens.ps1 -ViewReport 'D:\Path\To\Your\Report'
```

You can pass the report folder or its existing `index.html`/`data.js` path. Use the launcher or script for real reports; opening their HTML file directly now shows instructions for starting the local viewer. The small synthetic demo still works as a standalone HTML file.

## Start a new scan

1. Extract the entire ZIP into a folder, for example `Downloads\DiskLens`. Run the extracted files, not the files shown inside the ZIP.
2. Double-click **Start-DiskLens.cmd**. It scans every ready fixed local drive, including hidden/system entries where your account has access. For a first, smaller scan, use **Scan-My-Files.cmd**, which scans your Windows user folder.
3. Wait for the browser report to open. Keep the console window open while you use **Show in Explorer**. Press **Q** in the console when finished.

The launchers choose 64-bit Windows PowerShell automatically. No Python, Node.js, downloaded modules, installation, or browser extension is needed. The report index uses the SQLite library included with Windows 10/11. The script runs with your current Windows permissions.

**Requirements:** Windows 10/11, 64-bit Windows PowerShell 5.1 or PowerShell 7, and a modern browser such as Edge, Chrome, or Firefox.

## What is in the report?

| View | What it helps you do |
|---|---|
| Overview | See scanned space, drive capacity/free space, file-type distribution, modification ages, and a proportional folder map. |
| Browse folders | Drill into folders, move up with breadcrumbs, sort by size or date, and see recursive folder totals. |
| Largest files | Search the complete scanned file list and filter by minimum size, file type, and modification age. |
| Worth a look | Review files matching transparent age/size/location heuristics. These are suggestions to inspect, not declarations that removal is safe. |
| Your review list | Collect files and folders, see a total that avoids overlap between selected parents and children, and export a CSV. |
| Scan details | Check inaccessible paths, skipped directory links, exclusions, cancellation, and any item limit. |

Each item has **Show in Explorer**, **Copy path**, and **Details** actions. A folder name opens that folder inside the report; Show in Explorer reveals the actual folder or file in Windows. The script never launches the selected file.

The details panel includes logical size, known allocated space, creation time, last modification, last access, flags, and scan notices. Folder totals include their scanned descendants. A folder's **Latest change** is the newest modification of a scanned descendant file; its own directory timestamp is shown separately.

The review list lives in the current browser tab. Export it before closing or refreshing. CSV exports use UTF-8, quote fields, neutralize spreadsheet formulas, and omit children already covered by a selected parent.

## A useful first workflow

1. Open **Largest files**, sort **Known on disk** to prioritize measured local storage, and try **1 GiB or more** (the minimum-size filter uses logical size).
2. Add **Unchanged 1+ year** if you want to focus on older material.
3. Inspect downloads, archives, installers, videos, and disk images you recognize.
4. Open **Details**, then **Show in Explorer**, to check each item in context.
5. Add potential removals to **Your review list** and export it if useful.
6. Make any removals yourself in Windows, then run a fresh scan to see the new space usage.

Disk Lens does not remove files, empty the Recycle Bin, uninstall applications, change filesystem settings, or offer automatic cleanup. For Windows components and application data, use Windows Settings or the application's own cleanup tools.

## Scan a particular folder or drive

Open PowerShell in the extracted folder. The following examples are PowerShell commands:

```powershell
# All ready fixed local drives (the default)
.\DiskLens.ps1

# Only your user files
.\DiskLens.ps1 -Path "$env:USERPROFILE"

# Only drive D:
.\DiskLens.ps1 -Path 'D:\'

# Multiple roots; overlapping roots are counted only once
.\DiskLens.ps1 -Path 'C:\Users', 'D:\Projects', 'E:\'

# Exclude a folder and its descendants
.\DiskLens.ps1 -Path 'D:\' -ExcludePath 'D:\Backups', 'D:\Archive'

# Faster metadata scan without allocated-size queries
.\DiskLens.ps1 -Path 'C:\Users' -QuickScan

# Save to a new/empty output folder, without starting the browser viewer
.\DiskLens.ps1 -Path 'D:\' -OutputDirectory 'D:\DiskLens-Report' -NoOpen

# Optional cap for a very large inventory; output is explicitly marked partial
.\DiskLens.ps1 -Path 'C:\' -MaxItems 500000

# Reopen the last saved report with working Explorer buttons
.\DiskLens.ps1 -LastReport

# Reopen a specific report directory
.\DiskLens.ps1 -ViewReport 'D:\DiskLens-Report'
```

If PowerShell's normal execution policy blocks direct use, run the supplied launcher, or run this command from the extracted folder:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\DiskLens.ps1 -Path "$env:USERPROFILE"
```

The launchers apply that policy to their process only; they do not permanently change your PowerShell settings. Organization-enforced policies can still block scripts or in-memory compilation. In that case, use your organization's approved process.

Fixed local drives are scanned by default. USB/removable drives and network locations require an explicit `-Path`. Network scanning can take longer and depends on your existing permissions. This script does not request or store credentials.

## Where reports are saved

The default location is:

```text
%LOCALAPPDATA%\DiskLens\Reports\<date-time-id>\
```

Each generated report contains:

- `index.html` — the lightweight interactive interface.
- `report.db` — the indexed inventory, queried locally in small pages.
- `summary.json` — a compact summary of the scan.
- `report-info.json` — the scan roots needed by the local viewer.

Keep these files together. Existing reports retain their original `data.js` after conversion; the viewer never sends that legacy file to the browser. The output folder and the default reports directory are automatically excluded from scanning. An existing nonempty output folder is never overwritten.

Double-click **Open-Last-Report.cmd** to reopen your newest report. The local viewer serves navigation, filtering, CSV export, and Explorer integration; it works without an internet connection. Opening `index.html` directly shows launcher instructions. Extremely long or unusual paths may require the Copy path fallback.

The report contains your filenames and full paths. It stays on your computer unless you share it. The viewer listens only on `127.0.0.1`, uses a random session token for Explorer actions, and loads no third-party scripts or assets. Cloud folder enumeration can cause Windows or a cloud provider to retrieve directory metadata; the scanner does not read file contents.

## Understanding the numbers

### Logical size and known space on disk

**Logical size** is the file length. **On disk** is the filesystem-reported allocation where a metadata query succeeds. Compressed and sparse files can occupy less storage than their logical size. Cloud/offline and other reparse files are listed with allocation unknown; they are not silently counted as zero occupied space. `-QuickScan` leaves allocation unmeasured.

Folder allocation sums cover known descendant allocations only. If some files are unknown, the report labels the total as partial. Even measured totals are not guaranteed reclaimable space: hard links are counted separately for each path, files can share storage, and this tool does not inventory alternate data streams, filesystem metadata, restore points, or snapshots.

Drive used/free figures come from Windows separately from the scanned file totals. They are whole-volume measurements even when you scan only a subfolder. Totals can differ because of the above limits and inaccessible or excluded locations. A live filesystem can also change during a scan.

Sizes use binary units: **1 MiB = 1,048,576 bytes; 1 GiB = 1,073,741,824 bytes**.

### Last modified versus last used

Windows does not provide a dependable per-file history of human use through these metadata fields. **Last modified** shows the recorded write timestamp. **Last access** is advisory: updates may be disabled or delayed, and background software may affect them. Disk Lens reports the NTFS last-access policy when it can read it; it does not change it. Age filters use modification time, not assumed disuse.

### Coverage, links, and scan completion

Unreadable entries are reported, and scanning continues. Directory symlinks, junctions, and unsupported reparse directories are skipped to avoid following links into other trees. Recognized cloud directories can be enumerated as metadata, but unavailable entries remain outside the snapshot. No scan root alias or overlapping root should be assumed to provide additional coverage.

Press **Q** during scanning to finish the current operation and save partial results. A slow/offline filesystem call may take time to return. **Ctrl+C** or closing the console exits immediately and may leave an unfinished output folder. The default item limit is unlimited; `-MaxItems` is an optional guard. Detailed scan notices are capped at 2,000, while the total notice count is retained.

The scanner still keeps its native scan metadata in memory while it traverses and aggregates a new inventory; very large new scans can need substantial RAM. The report importer and viewer keep the inventory on disk, and the browser holds only summary data and small pages. Use focused `-Path` scans or `-MaxItems` if you need to limit the scanning stage. File-name/path searches over millions of records may take time; the report displays a loading state. Files are listed as paths; duplicate file contents are not detected or hashed. A review list supports up to 10,000 selected items.

## Validation and practical limits

The included source is readable in `DiskLens.ps1`. The scanner uses native Windows metadata APIs; the local viewer handles only report files and Explorer-reveal requests. Test this on a small known folder first before relying on a full-drive report.

See `VALIDATION.md` for checks performed during development and the distinction between local component tests and native Windows validation. The development environment was Linux, so actual Windows drive enumeration and Explorer launching could not be exercised there.

The accompanying demo is synthetic sample data. It illustrates the interface and is not a scan of your computer.

## Technical references

- Microsoft: [Windows system SQLite library](https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/custom-versions)
- Microsoft: [GetFileTime — access-time limitations](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfiletime)
- Microsoft: [File times](https://learn.microsoft.com/en-us/windows/win32/sysinfo/file-times)
- Microsoft: [FILE_STANDARD_INFO — allocated space](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_standard_info)
- Microsoft: [GetFileInformationByHandleEx](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getfileinformationbyhandleex)
- Microsoft: [CreateFileW — metadata access and reparse flags](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)

Version 1.1.0 · December 2026
