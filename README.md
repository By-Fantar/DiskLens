# DiskLens

**See where your Windows storage went.** DiskLens scans file and folder metadata, opens a local browser report, and lets you reveal items in Windows Explorer. You choose what to keep. DiskLens never deletes your files.

**Version 1.1.0** · Windows 10/11 · 64-bit Windows PowerShell 5.1 or PowerShell 7

[Download ZIP](https://github.com/By-Fantar/DiskLens/archive/refs/heads/main.zip) · [User guide](docs/GUIDE.md) · [Validation notes](docs/VALIDATION.md) · [By Fantar](https://by-fantar.github.io/)

## Try it in two minutes

1. Download the ZIP and extract the entire folder.
2. Open **DiskLens-Demo.html** in a browser to explore fictional files without scanning your PC. This sample retains the v1.0 interface. The scanner generates the v1.1 report.
3. For a real scan, double-click **Scan-My-Files.cmd**. It starts with your Windows user folder and runs with your existing permissions.
4. When the report opens, keep the console running. Choose **Largest files**, filter for files over 1 GiB, and use **Show in Explorer** to see a file in context.
5. Export your review list as CSV before refreshing or closing the tab. Press **Q** in the console to stop the viewer.

No separate database installation, Python environment, or browser extension is needed. The launchers use Windows PowerShell with a process-only execution policy setting. Review the script before running it and follow any policies on managed devices.

## Choose a launcher

| File | What it does |
| --- | --- |
| [Scan-My-Files.cmd](Scan-My-Files.cmd) | Scans your user profile. A good starting point. |
| [Start-DiskLens.cmd](Start-DiskLens.cmd) | Scans all ready fixed local drives, including accessible hidden and system entries. |
| [Open-Last-Report.cmd](Open-Last-Report.cmd) | Reopens the latest saved report without rescanning. |
| [Repair-Last-Report.cmd](Repair-Last-Report.cmd) | Opens the latest report and automatically converts a legacy inventory if needed. |

To scan one folder from PowerShell, open the extracted directory and run the following command.

```powershell
.\DiskLens.ps1 -Path 'D:\Projects' -ExcludePath 'D:\Projects\Cache'
```

See the [guide](docs/GUIDE.md) for multiple drives, quick scans, output folders, and partial scans.

## What to look for

- **Overview** shows a proportional folder map, file types, and modification ages.
- **Browse folders** lets you drill into a directory and compare its subfolders.
- **Largest files** supports size, age, file type, and name filters.
- **Worth a look** flags candidates for inspection. A file’s age alone cannot tell you whether it is safe to remove.
- **Your review list** avoids counting a selected folder and its children twice.
- **Scan details** explains inaccessible paths, skipped links, and incomplete results.

Logical size and measured storage can differ for compressed, sparse, and cloud files. The totals are estimates of scanned storage. Hard links, shared data, and missing measurements can affect how much space you could actually recover.

## Large reports and upgrades

Version 1.1 keeps the inventory in SQLite and loads 75 rows per page. Older reports with a large `data.js` can be converted without a fresh scan. Close the old viewer, run **Repair-Last-Report.cmd**, and leave space on the report drive for the new database and indexes. The original inventory stays in place.

New scans still use memory while collecting metadata. For very large drives, start with a smaller folder or set `-MaxItems`. See the [large-report regression results](docs/VALIDATION.md#large-report-regression) for the six-million-file test and its limits.

## Privacy and troubleshooting

Reports are stored under `%LOCALAPPDATA%\DiskLens\Reports` by default. They contain full paths and filenames. The viewer listens on `127.0.0.1`. Reopen a real report with the launcher so the local viewer is running.

**Keep personal inventories private.** When [reporting a problem](https://github.com/By-Fantar/DiskLens/issues), include your Windows and PowerShell versions, steps to reproduce, and a redacted error message. Avoid uploading report databases, inventories, or CSV exports.

## Contributing

Issues and pull requests are welcome. For scanner changes, try a small folder with known file sizes and document the expected and observed totals. For interface changes, check the demo and a real report. Identify which Windows version you tested and any checks you could not run.

## License

[MIT](LICENSE) · Copyright © 2026 Houssem Fantar

Built by [By Fantar](https://github.com/By-Fantar).
