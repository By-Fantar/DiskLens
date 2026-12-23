#requires -Version 5.1
<#
.SYNOPSIS
Scans Windows file metadata and builds an interactive disk-space report.
.DESCRIPTION
Default: all ready fixed local drives. Hidden and system entries are included
where permissions allow. The scanner never reads file contents or deletes data.
Directory links/junctions are not followed. Cloud-directory listing may contact
the cloud provider; cloud/reparse file allocation remains unknown.

A loopback-only viewer provides Show in Explorer. Keep this console open while
using that feature; press Q to stop the viewer. During a scan, Q finishes early
and saves a clearly marked partial report. Ctrl+C exits immediately.
Reports are queried from a local database in small pages. Existing v1 reports
are converted by streaming their data.js; the original scan remains intact.
.EXAMPLE
.\DiskLens.ps1
.EXAMPLE
.\DiskLens.ps1 -Path "$env:USERPROFILE"
.EXAMPLE
.\DiskLens.ps1 -Path 'C:\Users','D:\' -ExcludePath 'D:\Backups'
.EXAMPLE
.\DiskLens.ps1 -QuickScan -NoOpen
.EXAMPLE
.\DiskLens.ps1 -LastReport
.EXAMPLE
.\DiskLens.ps1 -ViewReport 'D:\Reports\DiskLens-20261212'
.NOTES
Windows 10/11, 64-bit Windows PowerShell 5.1 or PowerShell 7. No modules needed.
Run without elevation first. Administrator rights can improve coverage but do
not bypass every restriction. The report lists inaccessible locations.
Size sums count hard links per path and exclude filesystem metadata, snapshots,
and alternate data streams. They are not guaranteed reclaimable bytes.
#>
[CmdletBinding(DefaultParameterSetName = 'Scan')]
param(
    [Parameter(ParameterSetName = 'Scan', Position = 0)]
    [string[]] $Path,
    [Parameter(ParameterSetName = 'Scan')]
    [string[]] $ExcludePath = @(),
    [Parameter(ParameterSetName = 'Scan')]
    [string] $OutputDirectory,
    [Parameter(ParameterSetName = 'Scan')]
    [switch] $QuickScan,
    [Parameter(ParameterSetName = 'Scan')]
    [ValidateRange(0, 2000000000)]
    [int] $MaxItems = 0,
    [Parameter(ParameterSetName = 'Scan')]
    [switch] $NoOpen,
    [Parameter(Mandatory = $true, ParameterSetName = 'View')]
    [string] $ViewReport,
    [Parameter(Mandatory = $true, ParameterSetName = 'Last')]
    [switch] $LastReport
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'Disk Lens scans Windows. Run this script on your Windows computer.'
}
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
    throw 'Use the included launcher or a 64-bit PowerShell window to avoid filesystem redirection.'
}

$CoreSource = @'
using Microsoft.Win32.SafeHandles;
using System.Collections.Generic;
using System.Collections;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.Sockets;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Threading;
using System;

// Disk Lens: Windows metadata scanner. C# 5 / .NET Framework 4 compatible.
// No file contents are opened or read. Native enumeration preserves long paths.
namespace DiskLens
{
    public sealed class Node
    {
        public int id;
        public int parent;
        public string name;
        public string path;
        public string kind;
        public long size;
        public long allocated;
        public long unknownAllocated;
        public long files;
        public long folders;
        public string modified;
        public string accessed;
        public string created;
        public string newest;
        public string extension;
        // 1 system/application state; 2 reparse; 4 cloud/offline; 8 incomplete.
        public int flags;
        public string error;
        internal bool enumerated;
    }

    public sealed class ScanIssue
    {
        public string path;
        public string reason;
        public ScanIssue(string itemPath, string description)
        {
            path = itemPath;
            reason = description;
        }
    }

    public sealed class ScanResult
    {
        public readonly List<Node> nodes = new List<Node>();
        public readonly List<int> roots = new List<int>();
        public readonly List<ScanIssue> issues = new List<ScanIssue>();
        public long issuesTotal;
        public long skippedLinks;
        public long excluded;
        public long files;
        public long folders;
        public long logicalBytes;
        public long allocatedBytes;
        public long unknownAllocated;
        public string startedUtc;
        public string finishedUtc;
        public bool cancelled;
        public bool truncated;
        public string fatalError;
        public bool allocationMeasured;

        public void WriteJson(string outputPath)
        {
            using (StreamWriter writer = new StreamWriter(outputPath, false, new UTF8Encoding(false)))
                WriteJson(writer);
        }

        // Streaming JSON avoids holding a second complete report in memory.
        public void WriteJson(TextWriter writer)
        {
            if (writer == null) throw new ArgumentNullException("writer");
            writer.Write("{\"nodes\":[");
            for (int i = 0; i < nodes.Count; i++)
            {
                if (i != 0) writer.Write(',');
                Node n = nodes[i];
                writer.Write("{\"id\":"); Number(writer, n.id);
                writer.Write(",\"parent\":"); Number(writer, n.parent);
                writer.Write(",\"name\":"); JsonString(writer, n.name);
                writer.Write(",\"path\":"); JsonString(writer, n.path);
                writer.Write(",\"kind\":"); JsonString(writer, n.kind);
                writer.Write(",\"size\":"); Number(writer, n.size);
                writer.Write(",\"allocated\":"); Number(writer, n.allocated);
                writer.Write(",\"unknownAllocated\":"); Number(writer, n.unknownAllocated);
                writer.Write(",\"files\":"); Number(writer, n.files);
                writer.Write(",\"folders\":"); Number(writer, n.folders);
                writer.Write(",\"modified\":"); JsonString(writer, n.modified);
                writer.Write(",\"accessed\":"); JsonString(writer, n.accessed);
                writer.Write(",\"created\":"); JsonString(writer, n.created);
                writer.Write(",\"newest\":"); JsonString(writer, n.newest);
                writer.Write(",\"extension\":"); JsonString(writer, n.extension);
                writer.Write(",\"flags\":"); Number(writer, n.flags);
                writer.Write(",\"error\":"); JsonString(writer, n.error);
                writer.Write('}');
            }
            writer.Write("],\"roots\":[");
            for (int i = 0; i < roots.Count; i++)
            {
                if (i != 0) writer.Write(',');
                Number(writer, roots[i]);
            }
            writer.Write("],\"issues\":[");
            for (int i = 0; i < issues.Count; i++)
            {
                if (i != 0) writer.Write(',');
                writer.Write("{\"path\":"); JsonString(writer, issues[i].path);
                writer.Write(",\"reason\":"); JsonString(writer, issues[i].reason);
                writer.Write('}');
            }
            writer.Write("],\"issuesTotal\":"); Number(writer, issuesTotal);
            writer.Write(",\"skippedLinks\":"); Number(writer, skippedLinks);
            writer.Write(",\"excluded\":"); Number(writer, excluded);
            writer.Write(",\"files\":"); Number(writer, files);
            writer.Write(",\"folders\":"); Number(writer, folders);
            writer.Write(",\"logicalBytes\":"); Number(writer, logicalBytes);
            writer.Write(",\"allocatedBytes\":"); Number(writer, allocatedBytes);
            writer.Write(",\"unknownAllocated\":"); Number(writer, unknownAllocated);
            writer.Write(",\"startedUtc\":"); JsonString(writer, startedUtc);
            writer.Write(",\"finishedUtc\":"); JsonString(writer, finishedUtc);
            writer.Write(",\"cancelled\":"); writer.Write(cancelled ? "true" : "false");
            writer.Write(",\"truncated\":"); writer.Write(truncated ? "true" : "false");
            writer.Write(",\"fatalError\":"); JsonString(writer, fatalError);
            writer.Write(",\"allocationMeasured\":"); writer.Write(allocationMeasured ? "true" : "false");
            writer.Write('}');
        }

        private static void Number(TextWriter writer, long value)
        {
            writer.Write(value.ToString(CultureInfo.InvariantCulture));
        }

        public static void JsonString(TextWriter writer, string value)
        {
            if (value == null) { writer.Write("null"); return; }
            writer.Write('"');
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                switch (c)
                {
                    case '"': writer.Write("\\\""); break;
                    case '\\': writer.Write("\\\\"); break;
                    case '\b': writer.Write("\\b"); break;
                    case '\f': writer.Write("\\f"); break;
                    case '\n': writer.Write("\\n"); break;
                    case '\r': writer.Write("\\r"); break;
                    case '\t': writer.Write("\\t"); break;
                    default:
                        // Escape HTML delimiters, line separators and individual surrogate
                        // code units, so this is also safe in a JavaScript data file.
                        if (c < 32 || c == '<' || c == '>' || c == '&' ||
                            c == '\u2028' || c == '\u2029' || char.IsSurrogate(c))
                        {
                            writer.Write("\\u");
                            writer.Write(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        }
                        else writer.Write(c);
                        break;
                }
            }
            writer.Write('"');
        }
    }

    public sealed class Engine
    {
        private const uint AttributeDirectory = 0x10;
        private const uint AttributeSystem = 0x4;
        private const uint AttributeReparse = 0x400;
        private const uint AttributeSparse = 0x200;
        private const uint AttributeCompressed = 0x800;
        private const uint CloudAttributes = 0x1000 | 0x40000 | 0x400000;
        private const uint NameSurrogate = 0x20000000;
        private const int IssueSampleLimit = 2000;
        private static readonly IntPtr InvalidHandle = new IntPtr(-1);
        private static readonly uint StandardInfoSize = (uint)Marshal.SizeOf(typeof(NativeStandardInfo));
        private static readonly uint CompressionInfoSize = (uint)Marshal.SizeOf(typeof(NativeCompressionInfo));
        private static readonly string[] ProtectedSegments = new string[] {
            "Windows", "Program Files", "Program Files (x86)", "ProgramData",
            "AppData", "System Volume Information", "$Recycle.Bin", "Recovery",
            "$Windows.~BT", "$Windows.~WS", "$WinREAgent", "Windows.old", "MSOCache"
        };

        private readonly ScanResult _result = new ScanResult();
        private readonly string[] _roots;
        private readonly string[] _exclude;
        private readonly bool _measureAllocated;
        private readonly int _maxItems;
        private volatile bool _cancel;
        private volatile bool _done;
        private volatile string _currentPath = "";
        private long _progressFiles;
        private long _progressFolders;

        public bool Done { get { return _done; } }
        public long ProgressFiles { get { return Interlocked.Read(ref _progressFiles); } }
        public long ProgressFolders { get { return Interlocked.Read(ref _progressFolders); } }
        public string CurrentPath { get { return _currentPath; } }
        public ScanResult Result { get { return _done ? _result : null; } }

        private Engine(string[] roots, string[] exclude, bool measureAllocated, int maxItems)
        {
            if (roots == null || roots.Length == 0)
                throw new ArgumentException("Supply at least one root directory.", "roots");
            _roots = (string[])roots.Clone();
            _exclude = exclude == null ? new string[0] : (string[])exclude.Clone();
            for (int i = 0; i < _roots.Length; i++) _roots[i] = NormalizePath(_roots[i]);
            for (int i = 0; i < _exclude.Length; i++) _exclude[i] = NormalizePath(_exclude[i]);
            _measureAllocated = measureAllocated;
            _maxItems = maxItems;
            _result.allocationMeasured = measureAllocated;
        }

        public static Engine Start(string[] roots, string[] exclude, bool measureAllocated, int maxItems)
        {
            Engine engine = new Engine(roots, exclude, measureAllocated, maxItems);
            Thread worker = new Thread(engine.Run);
            worker.IsBackground = true;
            worker.Name = "Disk Lens metadata scan";
            worker.Start();
            return engine;
        }

        public void Cancel() { _cancel = true; }

        private void Run()
        {
            _result.startedUtc = UtcNow();
            try
            {
                Stack<int> pending = new Stack<int>();
                for (int r = 0; r < _roots.Length; r++)
                {
                    if (StopRequested()) break;
                    string root = _roots[r];
                    if (IsExcluded(root))
                    {
                        _result.excluded++;
                        AddIssue(root, "Root excluded by scan settings.");
                        continue;
                    }
                    if (ReachedItemLimit()) break;
                    Node rootNode = CreateRoot(root);
                    _result.roots.Add(rootNode.id);
                    if (rootNode.error == null) pending.Push(rootNode.id);
                }

                while (pending.Count != 0 && !StopRequested() && !_result.truncated)
                {
                    int id = pending.Pop();
                    Node folder = _result.nodes[id];
                    _currentPath = folder.path;
                    ScanDirectory(folder, pending);
                    PublishProgress();
                }
            }
            catch (Exception ex)
            {
                _result.fatalError = ex.GetType().Name + ": " + ex.Message;
                AddIssue(_currentPath, "Scan stopped: " + _result.fatalError);
            }
            finally
            {
                _result.cancelled = _cancel;
                try { Aggregate(); }
                catch (Exception ex)
                {
                    _result.fatalError = "Unable to finish aggregation: " + ex.Message;
                    AddIssue(_currentPath, _result.fatalError);
                }
                _result.finishedUtc = UtcNow();
                PublishProgress();
                _done = true;
            }
        }

        private Node CreateRoot(string path)
        {
            Node node = new Node();
            node.id = _result.nodes.Count;
            node.parent = -1;
            node.path = path;
            node.name = path;
            node.kind = "folder";
            node.extension = "";
            node.flags = IsProtectedPath(path) ? 1 : 0;
            _result.nodes.Add(node);
            _result.folders++;
            NativeAttributeData data;
            if (!GetFileAttributesExW(NativePath(path), 0, out data))
            {
                SetIncomplete(node, NativeError("Cannot read directory metadata", Marshal.GetLastWin32Error()));
                return node;
            }
            ApplyMetadata(node, data.attributes, data.created, data.accessed, data.modified);
            if ((data.attributes & AttributeDirectory) == 0)
            {
                SetIncomplete(node, "Root is not a directory.");
                return node;
            }
            if ((data.attributes & AttributeReparse) != 0)
            {
                NativeFindData find;
                IntPtr handle = FindFirstFileExW(NativePath(path), 1, out find, 0, IntPtr.Zero, 0);
                if (handle == InvalidHandle)
                {
                    _result.skippedLinks++;
                    SetIncomplete(node, "Reparse root skipped because its tag could not be read.");
                    return node;
                }
                FindClose(handle);
                if (!CanTraverseReparse(find.reparseTag))
                {
                    _result.skippedLinks++;
                    SetIncomplete(node, "Reparse directory skipped; links and junctions are not followed.");
                    return node;
                }
                if (IsCloudTag(find.reparseTag)) node.flags |= 4;
            }
            return node;
        }

        private void ScanDirectory(Node folder, Stack<int> pending)
        {
            NativeFindData data;
            string mask = NativePath(Join(folder.path, "*"));
            IntPtr handle = FindFirstFileExW(mask, 1, out data, 0, IntPtr.Zero, 2);
            int firstError = handle == InvalidHandle ? Marshal.GetLastWin32Error() : 0;
            if (handle == InvalidHandle && (firstError == 87 || firstError == 50))
            {
                // Older/third-party filesystems may not support Basic info or LargeFetch.
                handle = FindFirstFileExW(mask, 0, out data, 0, IntPtr.Zero, 0);
                firstError = handle == InvalidHandle ? Marshal.GetLastWin32Error() : 0;
            }
            if (handle == InvalidHandle)
            {
                if (firstError == 2 || firstError == 18)
                {
                    // ERROR_FILE_NOT_FOUND is the normal result for an empty directory.
                    folder.enumerated = true;
                }
                else SetIncomplete(folder, NativeError("Directory not scanned", firstError));
                return;
            }
            bool complete = false;
            try
            {
                while (true)
                {
                    if (StopRequested()) break;
                    string name = data.fileName;
                    if (name != "." && name != "..")
                    {
                        string path = Join(folder.path, name);
                        if (IsExcluded(path))
                        {
                            _result.excluded++;
                            folder.flags |= 8;
                            AddIssue(path, "Excluded by scan settings.");
                        }
                        else
                        {
                            if (ReachedItemLimit()) break;
                            Node node = new Node();
                            node.id = _result.nodes.Count;
                            node.parent = folder.id;
                            node.name = name;
                            node.path = path;
                            node.flags = (folder.flags & 1) != 0 || IsProtectedName(name) ? 1 : 0;
                            ApplyMetadata(node, data.attributes, data.created, data.accessed, data.modified);
                            bool directory = (data.attributes & AttributeDirectory) != 0;
                            bool reparse = (data.attributes & AttributeReparse) != 0;
                            if (reparse && IsCloudTag(data.reparseTag)) node.flags |= 4;
                            node.kind = directory ? "folder" : "file";
                            node.extension = directory ? "" : Extension(name);
                            _result.nodes.Add(node);
                            if (directory)
                            {
                                _result.folders++;
                                if (reparse && !CanTraverseReparse(data.reparseTag))
                                {
                                    _result.skippedLinks++;
                                    SetIncomplete(node, "Reparse directory skipped; links and junctions are not followed.");
                                }
                                else pending.Push(node.id);
                            }
                            else
                            {
                                _result.files++;
                                node.size = FileSize(data.sizeHigh, data.sizeLow);
                                node.newest = node.modified;
                                node.allocated = -1;
                                node.unknownAllocated = 1;
                                if (_measureAllocated && (node.flags & (2 | 4)) == 0)
                                {
                                    string allocationError;
                                    long allocated = ReadAllocation(path, data.attributes, out allocationError);
                                    if (allocated >= 0)
                                    {
                                        node.allocated = allocated;
                                        node.unknownAllocated = 0;
                                    }
                                    else
                                    {
                                        node.error = allocationError;
                                        AddIssue(path, allocationError);
                                    }
                                }
                            }
                            if ((_result.nodes.Count & 255) == 0) PublishProgress();
                        }
                    }
                    if (!FindNextFileW(handle, out data))
                    {
                        int error = Marshal.GetLastWin32Error();
                        if (error == 18) complete = true;
                        else SetIncomplete(folder, NativeError("Directory only partly scanned", error));
                        break;
                    }
                }
            }
            finally { FindClose(handle); }
            folder.enumerated = complete;
        }

        private static long ReadAllocation(string path, uint attributes, out string error)
        {
            error = null;
            // Desired access 0 permits metadata queries without opening a data stream.
            // Do not recall offline content, and do not follow a newly substituted link.
            using (SafeFileHandle handle = CreateFileW(NativePath(path), 0, 7, IntPtr.Zero,
                3, 0x00200000 | 0x00100000, IntPtr.Zero))
            {
                if (handle.IsInvalid)
                {
                    error = NativeError("Allocated size unavailable", Marshal.GetLastWin32Error());
                    return -1;
                }
                if ((attributes & (AttributeCompressed | AttributeSparse)) != 0)
                {
                    NativeCompressionInfo info;
                    if (GetCompressionInfo(handle, 8, out info, CompressionInfoSize))
                    {
                        if (info.compressedSize >= 0) return info.compressedSize;
                        error = "Compressed/sparse allocated size unavailable: the filesystem returned an invalid size.";
                        return -1;
                    }
                    error = NativeError("Compressed/sparse allocated size unavailable", Marshal.GetLastWin32Error());
                    return -1;
                }
                NativeStandardInfo standard;
                if (GetStandardInfo(handle, 1, out standard, StandardInfoSize))
                {
                    if (standard.allocationSize >= 0) return standard.allocationSize;
                    error = "Allocated size unavailable: the filesystem returned an invalid size.";
                    return -1;
                }
                error = NativeError("Allocated size unavailable", Marshal.GetLastWin32Error());
                return -1;
            }
        }

        private void Aggregate()
        {
            // Parents precede children, so reverse order gives complete recursive totals
            // without recursion, repeated subtree walks or a large children index.
            for (int i = _result.nodes.Count - 1; i >= 0; i--)
            {
                Node node = _result.nodes[i];
                bool directory = node.kind == "folder";
                if (directory && !node.enumerated)
                {
                    node.flags |= 8;
                    if (node.error == null)
                        node.error = _result.cancelled ? "Scan cancelled before this directory was fully scanned." :
                            _result.truncated ? "Item limit reached before this directory was fully scanned." :
                            "Directory was not fully scanned.";
                }
                if (node.parent >= 0)
                {
                    Node parent = _result.nodes[node.parent];
                    parent.size += node.size;
                    if (node.allocated >= 0) parent.allocated += node.allocated;
                    parent.unknownAllocated += node.unknownAllocated;
                    parent.files += directory ? node.files : 1;
                    parent.folders += directory ? node.folders + 1 : 0;
                    if ((node.flags & 8) != 0) parent.flags |= 8;
                    if (node.newest != null && (parent.newest == null ||
                        string.CompareOrdinal(node.newest, parent.newest) > 0))
                        parent.newest = node.newest;
                }
            }
            foreach (int id in _result.roots)
            {
                Node node = _result.nodes[id];
                _result.logicalBytes += node.size;
                _result.allocatedBytes += node.allocated;
                _result.unknownAllocated += node.unknownAllocated;
            }
        }

        private void ApplyMetadata(Node node, uint attributes, NativeFileTime created,
            NativeFileTime accessed, NativeFileTime modified)
        {
            if ((attributes & AttributeSystem) != 0) node.flags |= 1;
            if ((attributes & AttributeReparse) != 0) node.flags |= 2;
            if ((attributes & CloudAttributes) != 0) node.flags |= 4;
            node.created = FileTime(created);
            node.accessed = FileTime(accessed);
            node.modified = FileTime(modified);
        }

        private bool ReachedItemLimit()
        {
            if ((_maxItems > 0 && _result.nodes.Count >= _maxItems) || _result.nodes.Count == int.MaxValue)
            {
                _result.truncated = true;
                AddIssue(_currentPath, "Scan stopped at the configured maximum item count.");
                return true;
            }
            return false;
        }

        private bool StopRequested() { return _cancel; }

        private void PublishProgress()
        {
            Interlocked.Exchange(ref _progressFiles, _result.files);
            Interlocked.Exchange(ref _progressFolders, _result.folders);
        }

        private void SetIncomplete(Node node, string reason)
        {
            node.flags |= 8;
            node.error = reason;
            AddIssue(node.path, reason);
        }

        private void AddIssue(string path, string reason)
        {
            _result.issuesTotal++;
            if (_result.issues.Count < IssueSampleLimit)
                _result.issues.Add(new ScanIssue(path, reason));
        }

        private bool IsExcluded(string path)
        {
            for (int i = 0; i < _exclude.Length; i++)
            {
                string exclude = _exclude[i];
                if (string.Equals(path, exclude, StringComparison.OrdinalIgnoreCase)) return true;
                if (path.Length > exclude.Length && path.StartsWith(exclude, StringComparison.OrdinalIgnoreCase) &&
                    (exclude.EndsWith("\\", StringComparison.Ordinal) || path[exclude.Length] == '\\')) return true;
            }
            return false;
        }

        private static bool IsCloudTag(uint tag)
        {
            return (tag & 0xFFFF0FFFU) == 0x9000001AU || tag == 0x80000015U || tag == 0x80000021U;
        }

        private static bool CanTraverseReparse(uint tag)
        {
            // Recognized cloud directories represent the directory itself. A name
            // surrogate represents a different path and must never be followed.
            return (tag & NameSurrogate) == 0 && IsCloudTag(tag);
        }

        private static bool IsProtectedName(string name)
        {
            foreach (string segment in ProtectedSegments)
                if (string.Equals(name, segment, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static bool IsProtectedPath(string path)
        {
            string[] parts = path.Split('\\');
            foreach (string part in parts) if (IsProtectedName(part)) return true;
            return false;
        }

        private static string NormalizePath(string path)
        {
            if (string.IsNullOrEmpty(path)) throw new ArgumentException("A scan path is empty.");
            path = path.Replace('/', '\\');
            if (path.StartsWith("\\\\?\\UNC\\", StringComparison.OrdinalIgnoreCase)) path = "\\\\" + path.Substring(8);
            else if (path.StartsWith("\\\\?\\", StringComparison.Ordinal)) path = path.Substring(4);
            while (path.Length > 3 && path.EndsWith("\\", StringComparison.Ordinal)) path = path.Substring(0, path.Length - 1);
            return path;
        }

        private static string NativePath(string path)
        {
            if (path.StartsWith("\\\\?\\", StringComparison.Ordinal)) return path;
            if (path.StartsWith("\\\\", StringComparison.Ordinal)) return "\\\\?\\UNC\\" + path.Substring(2);
            return "\\\\?\\" + path;
        }

        private static string Join(string parent, string name)
        {
            return parent.EndsWith("\\", StringComparison.Ordinal) ? parent + name : parent + "\\" + name;
        }

        private static string Extension(string name)
        {
            int dot = name.LastIndexOf('.');
            return dot < 0 || dot == name.Length - 1 ? "" : name.Substring(dot).ToLowerInvariant();
        }

        private static long FileSize(uint high, uint low)
        {
            ulong size = ((ulong)high << 32) | low;
            return size > long.MaxValue ? long.MaxValue : (long)size;
        }

        private static string FileTime(NativeFileTime time)
        {
            long value = ((long)time.high << 32) | time.low;
            if (value <= 0) return null;
            try { return DateTime.FromFileTimeUtc(value).ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture); }
            catch (ArgumentOutOfRangeException) { return null; }
        }

        private static string UtcNow()
        {
            return DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        }

        private static string NativeError(string prefix, int code)
        {
            return prefix + " (Windows " + code.ToString(CultureInfo.InvariantCulture) + "): " + new Win32Exception(code).Message;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct NativeFileTime { public uint low; public uint high; }

        [StructLayout(LayoutKind.Sequential)]
        private struct NativeAttributeData
        {
            public uint attributes;
            public NativeFileTime created;
            public NativeFileTime accessed;
            public NativeFileTime modified;
            public uint sizeHigh;
            public uint sizeLow;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct NativeFindData
        {
            public uint attributes;
            public NativeFileTime created;
            public NativeFileTime accessed;
            public NativeFileTime modified;
            public uint sizeHigh;
            public uint sizeLow;
            public uint reparseTag;
            public uint reserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string fileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string alternateFileName;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct NativeStandardInfo
        {
            public long allocationSize;
            public long endOfFile;
            public uint numberOfLinks;
            // Native BOOLEAN is one byte (not Win32 BOOL, which is four).
            public byte deletePending;
            public byte directory;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct NativeCompressionInfo
        {
            public long compressedSize;
            public ushort compressionFormat;
            public byte compressionUnitShift;
            public byte chunkShift;
            public byte clusterShift;
            public byte reserved0;
            public byte reserved1;
            public byte reserved2;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileAttributesExW(string path, int infoLevel, out NativeAttributeData data);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstFileExW(string name, int infoLevel, out NativeFindData data,
            int searchOperation, IntPtr searchFilter, int flags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindNextFileW(IntPtr handle, out NativeFindData data);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindClose(IntPtr handle);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            IntPtr security, uint creation, uint flags, IntPtr template);

        [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetStandardInfo(SafeFileHandle handle, int infoClass,
            out NativeStandardInfo data, uint length);

        [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetCompressionInfo(SafeFileHandle handle, int infoClass,
            out NativeCompressionInfo data, uint length);
    }
}

// Disk Lens 1.1: bounded-memory import and a disk-backed, paginated report API.
// SQLite is supplied by Windows 10/11 as winsqlite3.dll; no package installation.
namespace DiskLens
{
    public sealed class QueryOptions
    {
        public string view = "browse";
        public int folder = -1;
        public string search = "";
        public long minSize;
        public int olderDays;
        public string type = "all";
        public string sort = "size";
        public string direction = "desc";
        public int page;
        public int pageSize = 75;
        public int[] selected = new int[0];
    }

    public sealed class ReportJob
    {
        private volatile bool _done;
        private volatile bool _cancel;
        private volatile string _phase = "Preparing report";
        private long _rows;
        private ReportStore _result;
        private string _error;
        public bool Done { get { return _done; } }
        public long Rows { get { return Interlocked.Read(ref _rows); } }
        public string Phase { get { return _phase; } }
        public ReportStore Result { get { return _done ? _result : null; } }
        public string Error { get { return _done ? _error : null; } }
        internal bool Cancelled { get { return _cancel; } }
        public void Cancel() { _cancel = true; }
        internal void Update(long rows, string phase)
        {
            Interlocked.Exchange(ref _rows, rows);
            _phase = phase;
        }
        public static ReportJob StartLoad(string reportDir)
        {
            ReportJob job = new ReportJob();
            job.Start(delegate { return ReportStore.LoadCore(reportDir, job); });
            return job;
        }
        public static ReportJob StartCreate(string reportDir, ScanResult scan, string metaJson, string drivesJson)
        {
            ReportJob job = new ReportJob();
            job.Start(delegate { return ReportStore.CreateCore(reportDir, scan, metaJson, drivesJson, job); });
            return job;
        }
        private void Start(Func<ReportStore> work)
        {
            Thread worker = new Thread(delegate()
            {
                try { _result = work(); _phase = "Ready"; }
                catch (Exception ex) { _error = ex.Message; _phase = _cancel ? "Cancelled" : "Stopped"; }
                finally { _done = true; }
            });
            worker.IsBackground = true;
            worker.Name = "Disk Lens report index";
            worker.Start();
        }
    }

    public sealed class ReportStore
    {
        private const int IssueLimit = 2000;
        private const int SelectionLimit = 10000;
        private const long DayTicks = TimeSpan.TicksPerDay;
        private const string NodeColumns = "id,parent,name,path,kind,size,allocated,unknownAllocated,files,folders,modified,accessed,created,newest,extension,flags,error,groupId,candidate";
        private static readonly string[] GroupNames = new string[] {
            "Other", "Video", "Archives", "Disk images", "Virtual disks", "Images",
            "Documents", "Audio", "Installers & apps", "Development", "Data & backups"
        };
        private static readonly Dictionary<string, int> ExtensionGroups = MakeGroups();
        private readonly string _dbPath;
        private readonly string _summaryJson;
        private readonly int _nodeCount;
        private readonly long _snapshotTicks;
        private readonly string _snapshot;
        private readonly bool _allocationMeasured;
        private readonly long _issueTotal;
        private readonly long _fileCount, _logicalBytes, _candidateCount, _candidateBytes;
        private readonly int[] _roots;
        private readonly string[] _rootPaths;
        private readonly object _selectionLock = new object();
        private int[] _cachedSelection;
        private SelectionInfo _cachedTotals;
        private readonly object _countsLock = new object();
        private readonly Dictionary<string, CountResult> _counts = new Dictionary<string, CountResult>(StringComparer.Ordinal);
        private readonly Queue<string> _countKeys = new Queue<string>();

        private ReportStore(string dbPath)
        {
            _dbPath = Path.GetFullPath(dbPath);
            using (SqliteConnection db = new SqliteConnection(_dbPath, true))
            {
                string format = Setting(db, "format");
                if (format != "2") throw new InvalidDataException("This report index is not a Disk Lens version 2 database.");
                _summaryJson = Setting(db, "summary");
                if (string.IsNullOrEmpty(_summaryJson)) throw new InvalidDataException("The report index has no completed summary.");
                _nodeCount = checked((int)db.ScalarLong("SELECT count(*) FROM nodes"));
                object parsed = JsonReader.ParseSmall(_summaryJson);
                Dictionary<string, object> summary = RequireObject(parsed, "summary");
                Dictionary<string, object> scan = RequireObject(Get(summary, "scan"), "scan");
                Dictionary<string, object> meta = Get(summary, "meta") as Dictionary<string, object>;
                _snapshot = AsString(meta == null ? null : Get(meta, "generatedUtc")) ?? AsString(Get(scan, "finishedUtc")) ?? DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                _snapshotTicks = ParseTicks(_snapshot);
                if (_snapshotTicks == 0) _snapshotTicks = DateTime.UtcNow.Ticks;
                _allocationMeasured = AsBool(Get(scan, "allocationMeasured"));
                _issueTotal = AsLong(Get(scan, "issuesTotal"));
                _fileCount = AsLong(Get(scan, "files"));
                _logicalBytes = AsLong(Get(scan, "logicalBytes"));
                _candidateCount = AsLong(Get(summary, "candidateCount"));
                _candidateBytes = AsLong(Get(summary, "candidateBytes"));
                List<int> roots = new List<int>();
                List<string> paths = new List<string>();
                using (SqliteStatement rows = db.Prepare("SELECT id,path FROM nodes WHERE parent=-1 ORDER BY id"))
                    while (rows.Step()) { roots.Add(rows.Int(0)); paths.Add(rows.Text(1)); }
                _roots = roots.ToArray();
                _rootPaths = paths.ToArray();
            }
        }

        public int NodeCount { get { return _nodeCount; } }
        public int[] Roots { get { return (int[])_roots.Clone(); } }
        public string[] RootPaths { get { return (string[])_rootPaths.Clone(); } }
        public string DatabasePath { get { return _dbPath; } }
        public string GetSummaryJson() { return _summaryJson; }

        public static ReportStore Load(string reportDir) { return LoadCore(reportDir, null); }
        public static ReportStore Create(string reportDir, ScanResult scan, string metaJson, string drivesJson)
        {
            return CreateCore(reportDir, scan, metaJson, drivesJson, null);
        }

        internal static ReportStore LoadCore(string reportDir, ReportJob job)
        {
            reportDir = Path.GetFullPath(reportDir);
            string final = Path.Combine(reportDir, "report.db");
            if (File.Exists(final))
            {
                if (job != null) job.Update(0, "Opening indexed report");
                ReportStore existing = new ReportStore(final);
                if (job != null) job.Update(existing.NodeCount, "Ready");
                return existing;
            }
            string legacy = Path.Combine(reportDir, "data.js");
            if (!File.Exists(legacy)) throw new FileNotFoundException("No report.db or legacy data.js was found in the selected report folder.", legacy);
            string temporary = final + ".partial." + Guid.NewGuid().ToString("N");
            try
            {
                if (job != null) job.Update(0, "Importing saved report; the original data.js is unchanged");
                using (SqliteConnection db = NewDatabase(temporary, job))
                using (Importer importer = new Importer(db, job))
                using (StreamReader reader = new StreamReader(legacy, Encoding.UTF8, true, 65536))
                {
                    JsonReader json = new JsonReader(reader);
                    json.BeginLegacyDocument();
                    Dictionary<string, object> meta = null;
                    object drives = null;
                    Dictionary<string, object> scalars = new Dictionary<string, object>();
                    bool foundScan = false;
                    json.Object(delegate(string name)
                    {
                        if (name == "meta") meta = RequireObject(json.SmallValue(), "meta");
                        else if (name == "drives") drives = json.SmallValue();
                        else if (name == "scan")
                        {
                            if (foundScan) throw new InvalidDataException("The legacy report has duplicate scan objects.");
                            foundScan = true;
                            ReadScan(json, importer, scalars);
                        }
                        else json.SkipValue();
                    });
                    json.EndLegacyDocument();
                    if (!foundScan || !importer.SawNodes) throw new InvalidDataException("The legacy report has no scan.nodes array.");
                    importer.Finish(meta, drives, scalars);
                }
                CommitDatabase(temporary, final);
                ReportStore store = new ReportStore(final);
                store.Save(reportDir);
                if (job != null) job.Update(store.NodeCount, "Ready");
                return store;
            }
            catch
            {
                DeleteTemporary(temporary);
                throw;
            }
        }

        internal static ReportStore CreateCore(string reportDir, ScanResult scan, string metaJson, string drivesJson, ReportJob job)
        {
            if (scan == null) throw new ArgumentNullException("scan");
            reportDir = Path.GetFullPath(reportDir);
            Directory.CreateDirectory(reportDir);
            string final = Path.Combine(reportDir, "report.db");
            if (File.Exists(final)) throw new IOException("A report.db already exists in this report folder. Use a new output folder for a new scan.");
            string temporary = final + ".partial." + Guid.NewGuid().ToString("N");
            try
            {
                Dictionary<string, object> meta = RequireObject(JsonReader.ParseSmall(metaJson ?? "{}"), "meta");
                object drives = JsonReader.ParseSmall(drivesJson ?? "[]");
                Dictionary<string, object> scalar = ScanScalars(scan);
                using (SqliteConnection db = NewDatabase(temporary, job))
                using (Importer importer = new Importer(db, job))
                {
                    importer.SawNodes = true;
                    foreach (Node n in scan.nodes) importer.Add(n);
                    foreach (ScanIssue issue in scan.issues) importer.AddIssue(issue.path, issue.reason);
                    importer.Finish(meta, drives, scalar);
                }
                CommitDatabase(temporary, final);
                ReportStore store = new ReportStore(final);
                store.Save(reportDir);
                return store;
            }
            catch { DeleteTemporary(temporary); throw; }
        }

        public void Save(string reportDir)
        {
            reportDir = Path.GetFullPath(reportDir);
            Directory.CreateDirectory(reportDir);
            string destination = Path.Combine(reportDir, "report.db");
            if (!string.Equals(destination, _dbPath, StringComparison.OrdinalIgnoreCase))
            {
                if (File.Exists(destination)) throw new IOException("The destination already contains a report.db.");
                string tempDb = destination + ".partial." + Guid.NewGuid().ToString("N");
                try { File.Copy(_dbPath, tempDb); CommitDatabase(tempDb, destination); }
                catch { DeleteTemporary(tempDb); throw; }
            }
            string summaryPath = Path.Combine(reportDir, "summary.json");
            string temporary = summaryPath + ".partial." + Guid.NewGuid().ToString("N");
            using (StreamWriter writer = new StreamWriter(temporary, false, new UTF8Encoding(false))) writer.Write(_summaryJson);
            if (File.Exists(summaryPath)) File.Replace(temporary, summaryPath, null);
            else File.Move(temporary, summaryPath);
        }

        public Node GetNode(int id)
        {
            if (id < 0 || id >= _nodeCount) return null;
            using (SqliteConnection db = Open())
            using (SqliteStatement q = db.Prepare("SELECT " + NodeColumns + " FROM nodes WHERE id=?"))
            {
                q.Bind(1, id);
                return q.Step() ? ReadStored(q).node : null;
            }
        }

        public string GetNodeJson(int id)
        {
            if (id < 0 || id >= _nodeCount) return "null";
            using (SqliteConnection db = Open())
            using (SqliteStatement q = db.Prepare("SELECT " + NodeColumns + " FROM nodes WHERE id=?"))
            {
                q.Bind(1, id);
                if (!q.Step()) return "null";
                StringWriter writer = Writer();
                WriteStored(writer, ReadStored(q));
                return writer.ToString();
            }
        }

        public string GetItemsJson(QueryOptions query)
        {
            if (query == null) query = new QueryOptions();
            string view = query.view ?? "browse";
            if (view != "browse" && view != "largest" && view != "review" && view != "selected") throw new ArgumentException("Unknown report view.");
            string search = query.search ?? "";
            if (search.Length > 500) throw new ArgumentException("Search is limited to 500 characters.");
            int pageSize = Math.Max(1, Math.Min(100, query.pageSize));
            int[] selected = NormalizeSelection(query.selected);
            SelectionInfo selection = Selection(selected);
            using (SqliteConnection db = Open())
            {
                List<object> args = new List<object>();
                string where;
                if (view == "browse") { where = "parent=?"; args.Add(query.folder); }
                else if (view == "largest") where = "kind=0";
                else if (view == "review") where = "candidate>0";
                else { PutSelection(db, selected); where = "id IN (SELECT id FROM chosen)"; }
                if (search.Length != 0)
                {
                    // Bound parameter; SQLite handles the search without building any
                    // inventory in the browser or a managed string array on the server.
                    where += " AND instr(coalesce(searchFold,upper(path)),?)>0";
                    args.Add(search.ToUpperInvariant());
                }
                if (query.minSize > 0) { where += " AND size>=?"; args.Add(query.minSize); }
                if (query.olderDays > 0)
                {
                    where += " AND latestTicks>0 AND latestTicks<=?";
                    args.Add(Cutoff(_snapshotTicks, query.olderDays));
                }
                string type = query.type ?? "all";
                if (type == "folder") where += " AND kind=1";
                else if (type == "file") where += " AND kind=0";
                else if (type != "all")
                {
                    int group = Array.IndexOf(GroupNames, type);
                    where += " AND kind=0 AND groupId=?";
                    args.Add(group);
                }
                // A rare substring or an unindexed filter over millions of files
                // otherwise tempts SQLite to walk the size index and fetch every
                // table row in random order. A sequential disk pass is much faster.
                // Keep selective size, folder, candidate and selected-ID indexes.
                bool sequential = view == "largest" && query.minSize <= 0 &&
                    (search.Length != 0 || query.olderDays > 0 || (type != "all" && type != "file") ||
                     (query.sort ?? "size") != "size");
                string source = sequential ? "nodes NOT INDEXED" : "nodes";
                CountResult totals;
                bool plain = search.Length == 0 && query.minSize <= 0 && query.olderDays <= 0 && type == "all";
                if (plain && view == "largest") totals = new CountResult(_fileCount, _logicalBytes);
                else if (plain && view == "review") totals = new CountResult(_candidateCount, _candidateBytes);
                else totals = Counts(db, source, where, args, view == "selected" ? selected : null);
                long total = totals.count, totalBytes = totals.bytes;
                long pages = Math.Max(1, (total + pageSize - 1) / pageSize);
                int page = (int)Math.Min(Math.Max(0, query.page), pages - 1);
                string direction = query.direction == "asc" ? " ASC" : " DESC";
                string order;
                switch (query.sort ?? "size")
                {
                    case "name": order = "name COLLATE NOCASE"; break;
                    case "size": order = "size"; break;
                    case "allocated": order = "allocated"; break;
                    case "modified": order = "latestTicks"; break;
                    case "accessed": order = "accessedTicks"; break;
                    default: throw new ArgumentException("Unknown sort column.");
                }
                StringWriter writer = Writer();
                writer.Write("{\"items\":[");
                using (SqliteStatement rows = db.Prepare("SELECT " + NodeColumns + " FROM " + source + " WHERE " + where + " ORDER BY " + order + direction + ",id ASC LIMIT ? OFFSET ?"))
                {
                    rows.BindAll(args); rows.Bind(args.Count + 1, pageSize); rows.Bind(args.Count + 2, (long)page * pageSize);
                    bool comma = false;
                    while (rows.Step()) { if (comma) writer.Write(','); WriteStored(writer, ReadStored(rows)); comma = true; }
                }
                writer.Write("],\"total\":"); N(writer, total);
                writer.Write(",\"page\":"); N(writer, page);
                writer.Write(",\"pageSize\":"); N(writer, pageSize);
                writer.Write(",\"totalBytes\":"); N(writer, totalBytes);
                StoredNode folder = null;
                List<StoredNode> breadcrumbs = new List<StoredNode>();
                if (view == "browse" && query.folder >= 0)
                {
                    int parent = query.folder;
                    using (SqliteStatement row = db.Prepare("SELECT " + NodeColumns + " FROM nodes WHERE id=?"))
                    {
                        while (parent >= 0 && breadcrumbs.Count < 128)
                        {
                            row.Bind(1, parent);
                            if (!row.Step()) break;
                            StoredNode entry = ReadStored(row);
                            if (folder == null) folder = entry;
                            breadcrumbs.Add(entry);
                            parent = entry.node.parent;
                            row.Reset();
                        }
                    }
                    breadcrumbs.Reverse();
                }
                writer.Write(",\"folder\":"); WriteStored(writer, folder);
                writer.Write(",\"breadcrumbs\":[");
                for (int i = 0; i < breadcrumbs.Count; i++) { if (i != 0) writer.Write(','); WriteStored(writer, breadcrumbs[i]); }
                writer.Write("],\"selection\":"); WriteSelection(writer, selection);
                writer.Write(",\"snapshot\":"); S(writer, _snapshot);
                writer.Write('}');
                return writer.ToString();
            }
        }

        public string GetIssuesJson(int page, int size)
        {
            size = Math.Max(1, Math.Min(100, size));
            using (SqliteConnection db = Open())
            {
                long retained = db.ScalarLong("SELECT count(*) FROM issues");
                page = (int)Math.Min(Math.Max(0, page), Math.Max(0, (retained + size - 1) / size - 1));
                StringWriter writer = Writer();
                writer.Write("{\"items\":[");
                using (SqliteStatement rows = db.Prepare("SELECT path,reason FROM issues ORDER BY id LIMIT ? OFFSET ?"))
                {
                    rows.Bind(1, size); rows.Bind(2, (long)page * size);
                    bool comma = false;
                    while (rows.Step())
                    {
                        if (comma) writer.Write(',');
                        writer.Write("{\"path\":"); S(writer, rows.Text(0));
                        writer.Write(",\"reason\":"); S(writer, rows.Text(1)); writer.Write('}'); comma = true;
                    }
                }
                writer.Write("],\"total\":"); N(writer, _issueTotal);
                writer.Write(",\"retained\":"); N(writer, retained);
                writer.Write(",\"page\":"); N(writer, page);
                writer.Write(",\"pageSize\":"); N(writer, size); writer.Write('}');
                return writer.ToString();
            }
        }

        public string SelectionJson(int[] ids)
        {
            StringWriter writer = Writer(); WriteSelection(writer, Selection(NormalizeSelection(ids))); return writer.ToString();
        }

        public void WriteSelectionCsv(TextWriter writer, int[] ids)
        {
            if (writer == null) throw new ArgumentNullException("writer");
            SelectionInfo selected = Selection(NormalizeSelection(ids));
            CsvRow(writer, new object[] { "Path", "Kind", "Logical bytes", "Known allocated bytes", "Unknown allocation files", "Last modified UTC", "Newest subtree modification UTC", "Last access UTC (advisory)", "Reason for review", "Scan notice" });
            using (SqliteConnection db = Open())
            using (SqliteStatement row = db.Prepare("SELECT " + NodeColumns + " FROM nodes WHERE id=?"))
            {
                foreach (int id in selected.ids)
                {
                    row.Bind(1, id);
                    if (row.Step())
                    {
                        StoredNode stored = ReadStored(row); Node n = stored.node;
                        CsvRow(writer, new object[] { n.path, n.kind, n.size, _allocationMeasured && n.allocated >= 0 ? (object)n.allocated : "", n.unknownAllocated, n.modified, n.newest, n.accessed, Reason(stored.candidate), n.error });
                    }
                    row.Reset();
                }
            }
        }

        private SelectionInfo Selection(int[] ids)
        {
            lock (_selectionLock)
            {
                if (SameIds(ids, _cachedSelection)) return _cachedTotals;
                SelectionInfo result = new SelectionInfo();
                HashSet<int> selected = new HashSet<int>(ids);
                Dictionary<int, int> parents = new Dictionary<int, int>();
                List<int> top = new List<int>();
                using (SqliteConnection db = Open())
                using (SqliteStatement row = db.Prepare("SELECT parent,size,allocated,unknownAllocated FROM nodes WHERE id=?"))
                using (SqliteStatement ancestor = db.Prepare("SELECT parent FROM nodes WHERE id=?"))
                {
                    foreach (int id in ids)
                    {
                        row.Bind(1, id);
                        if (!row.Step()) { row.Reset(); continue; }
                        result.selectedCount++;
                        int parent = row.Int(0); long logical = row.Long(1), allocated = row.Long(2), unknown = row.Long(3);
                        row.Reset();
                        bool covered = false;
                        while (parent >= 0)
                        {
                            if (selected.Contains(parent)) { covered = true; break; }
                            int next;
                            if (!parents.TryGetValue(parent, out next))
                            {
                                ancestor.Bind(1, parent);
                                next = ancestor.Step() ? ancestor.Int(0) : -1;
                                ancestor.Reset();
                                // Cap this small optimization: very deep trees must not
                                // turn a review-list query into an inventory-sized cache.
                                if (parents.Count < 100000) parents[parent] = next;
                            }
                            if (next >= parent) throw new InvalidDataException("The report contains an invalid parent relationship.");
                            parent = next;
                        }
                        if (covered) continue;
                        top.Add(id); result.logicalBytes += logical;
                        result.allocatedBytes += Math.Max(0, allocated); result.unknownAllocated += unknown;
                    }
                }
                result.ids = top.ToArray(); result.count = top.Count;
                _cachedSelection = ids; _cachedTotals = result;
                return result;
            }
        }

        private SqliteConnection Open() { return new SqliteConnection(_dbPath, true); }
        private sealed class CountResult
        {
            public readonly long count, bytes;
            public CountResult(long itemCount, long totalBytes) { count = itemCount; bytes = totalBytes; }
        }
        private CountResult Counts(SqliteConnection db, string source, string where, List<object> args, int[] selected)
        {
            StringWriter keyWriter = Writer(); keyWriter.Write(source); keyWriter.Write('\n'); keyWriter.Write(where); keyWriter.Write('\n');
            JsonWriter.Value(keyWriter, args); if (selected != null) JsonWriter.Value(keyWriter, selected);
            string key = keyWriter.ToString(); CountResult value;
            lock (_countsLock) if (_counts.TryGetValue(key, out value)) return value;
            using (SqliteStatement count = db.Prepare("SELECT count(*),coalesce(sum(size),0) FROM " + source + " WHERE " + where))
            {
                count.BindAll(args); count.Step(); value = new CountResult(count.Long(0), count.Long(1));
            }
            lock (_countsLock)
            {
                if (!_counts.ContainsKey(key))
                {
                    while (_counts.Count >= 32) _counts.Remove(_countKeys.Dequeue());
                    _counts.Add(key, value); _countKeys.Enqueue(key);
                }
            }
            return value;
        }
        private static bool SameIds(int[] a, int[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
            return true;
        }
        private int[] NormalizeSelection(int[] ids)
        {
            if (ids == null || ids.Length == 0) return new int[0];
            if (ids.Length > SelectionLimit) throw new ArgumentException("A review list can contain at most 10,000 selected items.");
            HashSet<int> unique = new HashSet<int>();
            foreach (int id in ids) if (id >= 0 && id < _nodeCount) unique.Add(id);
            int[] result = new int[unique.Count]; unique.CopyTo(result); Array.Sort(result); return result;
        }
        private static void PutSelection(SqliteConnection db, int[] ids)
        {
            db.Exec("CREATE TEMP TABLE chosen(id INTEGER PRIMARY KEY)");
            using (SqliteStatement insert = db.Prepare("INSERT INTO chosen(id) VALUES(?)"))
                foreach (int id in ids) { insert.Bind(1, id); insert.Step(); insert.Reset(); }
        }
        private sealed class SelectionInfo
        {
            public int[] ids = new int[0];
            public int count, selectedCount;
            public long logicalBytes, allocatedBytes, unknownAllocated;
        }
        private static void WriteSelection(TextWriter w, SelectionInfo value)
        {
            w.Write("{\"count\":"); N(w, value.count); w.Write(",\"selectedCount\":"); N(w, value.selectedCount);
            w.Write(",\"logicalBytes\":"); N(w, value.logicalBytes); w.Write(",\"allocatedBytes\":"); N(w, value.allocatedBytes);
            w.Write(",\"unknownAllocated\":"); N(w, value.unknownAllocated); w.Write('}');
        }
        private static void CsvRow(TextWriter writer, object[] cells)
        {
            for (int i = 0; i < cells.Length; i++)
            {
                if (i != 0) writer.Write(',');
                string text = Convert.ToString(cells[i], CultureInfo.InvariantCulture) ?? "";
                int first = 0; while (first < text.Length && char.IsWhiteSpace(text[first])) first++;
                if (first < text.Length && "=+-@".IndexOf(text[first]) >= 0) text = "'" + text;
                writer.Write('"'); writer.Write(text.Replace("\"", "\"\"")); writer.Write('"');
            }
            writer.Write("\r\n");
        }

        private static SqliteConnection NewDatabase(string path, ReportJob job)
        {
            SqliteConnection db = new SqliteConnection(path, false);
            try
            {
                db.Exec("PRAGMA journal_mode=DELETE; PRAGMA synchronous=NORMAL; PRAGMA page_size=4096;");
                db.Exec("CREATE TABLE settings(name TEXT PRIMARY KEY,value TEXT NOT NULL);" +
                    "CREATE TABLE nodes(id INTEGER PRIMARY KEY,parent INTEGER NOT NULL,name TEXT NOT NULL,path TEXT NOT NULL,kind INTEGER NOT NULL,size INTEGER NOT NULL,allocated INTEGER NOT NULL,unknownAllocated INTEGER NOT NULL,files INTEGER NOT NULL,folders INTEGER NOT NULL,modified TEXT,accessed TEXT,created TEXT,newest TEXT,extension TEXT,flags INTEGER NOT NULL,error TEXT,groupId INTEGER NOT NULL,modifiedTicks INTEGER NOT NULL,latestTicks INTEGER NOT NULL,accessedTicks INTEGER NOT NULL,download INTEGER NOT NULL,searchFold TEXT,candidate INTEGER NOT NULL DEFAULT 0);" +
                    "CREATE TABLE issues(id INTEGER PRIMARY KEY,path TEXT,reason TEXT);");
                if (job != null) db.SetCancellation(delegate { return job.Cancelled; });
                return db;
            }
            catch { db.Dispose(); throw; }
        }
        private static void CommitDatabase(string temporary, string destination)
        {
            if (File.Exists(destination)) throw new IOException("Another report index already exists. The original saved report has not been changed.");
            File.Move(temporary, destination);
        }
        private static void DeleteTemporary(string path)
        {
            foreach (string suffix in new string[] { "", "-journal", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); } catch { }
        }
        private static Dictionary<string, object> ScanScalars(ScanResult s)
        {
            return new Dictionary<string, object> {
                {"issuesTotal",s.issuesTotal},{"skippedLinks",s.skippedLinks},{"excluded",s.excluded},
                {"files",s.files},{"folders",s.folders},{"logicalBytes",s.logicalBytes},{"allocatedBytes",s.allocatedBytes},
                {"unknownAllocated",s.unknownAllocated},{"startedUtc",s.startedUtc},{"finishedUtc",s.finishedUtc},
                {"cancelled",s.cancelled},{"truncated",s.truncated},{"fatalError",s.fatalError},{"allocationMeasured",s.allocationMeasured}
            };
        }
        private static void ReadScan(JsonReader json, Importer importer, Dictionary<string, object> scalars)
        {
            json.Object(delegate(string key)
            {
                if (key == "nodes")
                {
                    if (importer.SawNodes) throw new InvalidDataException("Duplicate scan.nodes arrays are not supported.");
                    importer.SawNodes = true;
                    json.Array(delegate { importer.Add(json.NodeValue()); });
                }
                else if (key == "issues")
                {
                    json.Array(delegate
                    {
                        string path = null, reason = null;
                        json.Object(delegate(string part)
                        {
                            if (part == "path") path = json.NullableString();
                            else if (part == "reason") reason = json.NullableString();
                            else json.SkipValue();
                        });
                        importer.AddIssue(path, reason);
                    });
                }
                else if (key == "roots") json.SkipValue(); // Rebuilt from validated parent=-1 records.
                else
                {
                    switch (key)
                    {
                        case "issuesTotal": case "skippedLinks": case "excluded": case "files": case "folders":
                        case "logicalBytes": case "allocatedBytes": case "unknownAllocated":
                        case "startedUtc": case "finishedUtc": case "cancelled": case "truncated":
                        case "fatalError": case "allocationMeasured": scalars[key] = json.SmallValue(); break;
                        default: json.SkipValue(); break;
                    }
                }
            });
        }

        private sealed class Importer : IDisposable
        {
            private readonly SqliteConnection _db;
            private readonly ReportJob _job;
            private readonly SqliteStatement _insert;
            private readonly SqliteStatement _issue;
            private long _rows;
            private int _issues;
            private bool _inTransaction;
            public bool SawNodes;
            public Importer(SqliteConnection db, ReportJob job)
            {
                _db = db; _job = job;
                _insert = db.Prepare("INSERT INTO nodes(id,parent,name,path,kind,size,allocated,unknownAllocated,files,folders,modified,accessed,created,newest,extension,flags,error,groupId,modifiedTicks,latestTicks,accessedTicks,download,searchFold) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
                _issue = db.Prepare("INSERT INTO issues(id,path,reason) VALUES(?,?,?)");
                _db.Exec("BEGIN IMMEDIATE"); _inTransaction = true;
            }
            public void Add(Node n)
            {
                CheckCancelled();
                if (_rows >= int.MaxValue) throw new InvalidDataException("The report contains more than the supported two billion entries.");
                if (n.id != _rows || n.parent < -1 || n.parent >= n.id)
                    throw new InvalidDataException("The report contains an invalid item ID or parent ordering at item " + _rows.ToString(CultureInfo.InvariantCulture) + ".");
                if (n.kind != "file" && n.kind != "folder") throw new InvalidDataException("A report item has an unknown kind.");
                if (n.path == null || n.name == null || n.path.Length > 65536 || n.name.Length > 65536)
                    throw new InvalidDataException("A report item has a missing or excessively long path/name.");
                if (n.size < 0 || n.allocated < -1 || n.unknownAllocated < 0 || n.files < 0 || n.folders < 0)
                    throw new InvalidDataException("A report item contains a negative size/count.");
                bool directory = n.kind == "folder";
                long modified = ParseTicks(n.modified);
                int flags = n.flags;
                if (Protected(n)) flags |= 1;
                int group = Group(n.extension);
                _insert.Bind(1, n.id); _insert.Bind(2, n.parent); _insert.Bind(3, n.name); _insert.Bind(4, n.path);
                _insert.Bind(5, directory ? 1 : 0); _insert.Bind(6, n.size); _insert.Bind(7, n.allocated);
                _insert.Bind(8, n.unknownAllocated); _insert.Bind(9, n.files); _insert.Bind(10, n.folders);
                _insert.Bind(11, n.modified); _insert.Bind(12, n.accessed); _insert.Bind(13, n.created);
                _insert.Bind(14, n.newest); _insert.Bind(15, n.extension); _insert.Bind(16, flags); _insert.Bind(17, n.error);
                _insert.Bind(18, group); _insert.Bind(19, modified); _insert.Bind(20, directory ? ParseTicks(n.newest) : modified);
                _insert.Bind(21, ParseTicks(n.accessed)); _insert.Bind(22, n.path.IndexOf("\\Downloads\\", StringComparison.OrdinalIgnoreCase) >= 0 ? 1 : 0);
                bool unicode = false; for (int i = 0; i < n.path.Length; i++) if (n.path[i] > 127) { unicode = true; break; }
                _insert.Bind(23, unicode ? n.path.ToUpperInvariant() : null);
                _insert.Step(); _insert.Reset(); _rows++;
                if ((_rows % 4096) == 0 && _job != null) _job.Update(_rows, "Importing file metadata into a disk-backed index");
                if ((_rows % 50000) == 0) { _db.Exec("COMMIT; BEGIN IMMEDIATE"); }
            }
            public void AddIssue(string path, string reason)
            {
                CheckCancelled();
                if (_issues >= IssueLimit) return;
                _issue.Bind(1, _issues++); _issue.Bind(2, path); _issue.Bind(3, reason); _issue.Step(); _issue.Reset();
            }
            public void Finish(Dictionary<string, object> meta, object drives, Dictionary<string, object> scalars)
            {
                CheckCancelled();
                _db.Exec("COMMIT"); _inTransaction = false;
                if (meta == null) meta = new Dictionary<string, object>();
                if (!(drives is IList)) drives = new List<object>();
                string snapshot = AsString(Get(meta, "generatedUtc")) ?? AsString(Get(scalars, "finishedUtc")) ?? DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                long ticks = ParseTicks(snapshot); if (ticks == 0) ticks = DateTime.UtcNow.Ticks;
                if (_job != null) _job.Update(_rows, "Preparing review candidates");
                using (SqliteStatement candidates = _db.Prepare("UPDATE nodes SET candidate=CASE WHEN kind=0 AND (flags & 7)=0 AND size>0 AND modifiedTicks>0 THEN CASE WHEN download=1 AND modifiedTicks<=? THEN 1 WHEN groupId IN (2,8) AND size>=10485760 AND modifiedTicks<=? THEN 2 WHEN size>=104857600 AND modifiedTicks<=? THEN 3 ELSE 0 END ELSE 0 END"))
                {
                    candidates.Bind(1, Cutoff(ticks, 90)); candidates.Bind(2, Cutoff(ticks, 180)); candidates.Bind(3, Cutoff(ticks, 180)); candidates.Step();
                }
                if (_job != null) _job.Update(_rows, "Indexing folders");
                _db.Exec("CREATE INDEX nodes_parent_size ON nodes(parent,size DESC,id)");
                if (_job != null) _job.Update(_rows, "Indexing largest files");
                _db.Exec("CREATE INDEX nodes_kind_size ON nodes(kind,size DESC,id)");
                if (_job != null) _job.Update(_rows, "Indexing review candidates");
                _db.Exec("CREATE INDEX nodes_candidate_size ON nodes(candidate,size DESC,id) WHERE candidate>0");
                if (_job != null) _job.Update(_rows, "Calculating report summary");
                string summary = BuildSummary(_db, meta, drives, scalars, ticks, _issues);
                _db.Exec("BEGIN IMMEDIATE"); _inTransaction = true;
                using (SqliteStatement setting = _db.Prepare("INSERT INTO settings(name,value) VALUES(?,?)"))
                {
                    setting.Bind(1, "format"); setting.Bind(2, "2"); setting.Step(); setting.Reset();
                    setting.Bind(1, "summary"); setting.Bind(2, summary); setting.Step();
                }
                _db.Exec("COMMIT"); _inTransaction = false;
                if (_job != null) _job.Update(_rows, "Saving completed report index");
            }
            private void CheckCancelled()
            {
                if (_job != null && _job.Cancelled) throw new OperationCanceledException("Report preparation was cancelled. Your original data.js remains unchanged.");
            }
            public void Dispose()
            {
                _insert.Dispose(); _issue.Dispose();
                if (_inTransaction) { try { _db.Exec("ROLLBACK"); } catch { } _inTransaction = false; }
            }
        }

        private static string BuildSummary(SqliteConnection db, Dictionary<string, object> meta, object drives,
            Dictionary<string, object> scalars, long snapshotTicks, int retainedIssues)
        {
            List<StoredNode> roots = Rows(db, "SELECT " + NodeColumns + " FROM nodes WHERE parent=-1 ORDER BY id", 256);
            if (db.ScalarLong("SELECT count(*) FROM nodes WHERE parent=-1") > 256)
                throw new InvalidDataException("A report may contain at most 256 scan roots.");
            List<int> rootIds = new List<int>(); foreach (StoredNode n in roots) rootIds.Add(n.node.id);
            scalars["roots"] = rootIds;
            scalars["issues"] = new object[0];
            scalars["issuesTotal"] = Math.Max(AsLong(Get(scalars, "issuesTotal")), retainedIssues);
            // Count the imported records instead of trusting a stale or edited header.
            scalars["files"] = db.ScalarLong("SELECT count(*) FROM nodes WHERE kind=0");
            scalars["folders"] = db.ScalarLong("SELECT count(*) FROM nodes WHERE kind=1");
            scalars["logicalBytes"] = SumRoots(roots, 0);
            scalars["allocatedBytes"] = SumRoots(roots, 1);
            scalars["unknownAllocated"] = SumRoots(roots, 2);
            string mapWhere = roots.Count == 1 ? "parent=" + roots[0].node.id.ToString(CultureInfo.InvariantCulture) : "parent=-1";
            List<StoredNode> map = Rows(db, "SELECT " + NodeColumns + " FROM nodes WHERE " + mapWhere + " AND size>0 ORDER BY size DESC,id LIMIT 8", 8);
            long mapTotal = db.ScalarLong("SELECT coalesce(sum(size),0) FROM nodes WHERE " + mapWhere + " AND size>0");
            long visible = 0; foreach (StoredNode n in map) visible += n.node.size;
            if (mapTotal > visible)
                map.Add(new StoredNode(new Node { id = -2, parent = roots.Count == 1 ? roots[0].node.id : -1, name = "Other items", path = "", kind = "folder", size = mapTotal - visible, allocated = -1, extension = "" }, 0, 0));
            List<StoredNode> top = Rows(db, "SELECT " + NodeColumns + " FROM nodes WHERE kind=0 ORDER BY size DESC,id LIMIT 6", 6);
            long[] ages = new long[5]; long oldBytes = 0, oldCount = 0, unknownDates = 0;
            using (SqliteStatement age = db.Prepare("SELECT " +
                "coalesce(sum(CASE WHEN modifiedTicks>? THEN size ELSE 0 END),0)," +
                "coalesce(sum(CASE WHEN modifiedTicks>0 AND modifiedTicks<=? AND modifiedTicks>? THEN size ELSE 0 END),0)," +
                "coalesce(sum(CASE WHEN modifiedTicks>0 AND modifiedTicks<=? AND modifiedTicks>? THEN size ELSE 0 END),0)," +
                "coalesce(sum(CASE WHEN modifiedTicks>0 AND modifiedTicks<=? AND modifiedTicks>? THEN size ELSE 0 END),0)," +
                "coalesce(sum(CASE WHEN modifiedTicks>0 AND modifiedTicks<=? THEN size ELSE 0 END),0)," +
                "coalesce(sum(CASE WHEN modifiedTicks=0 THEN size ELSE 0 END),0)," +
                "coalesce(sum(CASE WHEN modifiedTicks>0 AND modifiedTicks<=? THEN size ELSE 0 END),0)," +
                "coalesce(sum(CASE WHEN modifiedTicks>0 AND modifiedTicks<=? THEN 1 ELSE 0 END),0) FROM nodes WHERE kind=0"))
            {
                long d30 = Cutoff(snapshotTicks, 30), d180 = Cutoff(snapshotTicks, 180), d365 = Cutoff(snapshotTicks, 365), d1095 = Cutoff(snapshotTicks, 1095);
                age.Bind(1, d30); age.Bind(2, d30); age.Bind(3, d180); age.Bind(4, d180); age.Bind(5, d365);
                age.Bind(6, d365); age.Bind(7, d1095); age.Bind(8, d1095); age.Bind(9, d365); age.Bind(10, d365);
                age.Step(); for (int i = 0; i < 5; i++) ages[i] = age.Long(i);
                unknownDates = age.Long(5); oldBytes = age.Long(6); oldCount = age.Long(7);
            }
            StringWriter writer = Writer();
            writer.Write("{\"version\":2,\"meta\":"); JsonWriter.Value(writer, meta);
            writer.Write(",\"drives\":"); JsonWriter.Value(writer, drives);
            writer.Write(",\"scan\":"); JsonWriter.Value(writer, scalars);
            writer.Write(",\"rootNodes\":"); WriteNodes(writer, roots);
            writer.Write(",\"mapNodes\":"); WriteNodes(writer, map);
            writer.Write(",\"topFiles\":"); WriteNodes(writer, top);
            writer.Write(",\"typeStats\":[");
            List<string> groups = new List<string>();
            using (SqliteStatement type = db.Prepare("SELECT groupId,coalesce(sum(size),0) FROM nodes WHERE kind=0 GROUP BY groupId ORDER BY sum(size) DESC,groupId"))
            {
                bool comma = false;
                while (type.Step())
                {
                    int group = type.Int(0); string name = GroupNames[group]; groups.Add(name);
                    if (comma) writer.Write(','); writer.Write("{\"name\":"); S(writer, name);
                    writer.Write(",\"bytes\":"); N(writer, type.Long(1)); writer.Write('}'); comma = true;
                }
            }
            writer.Write("],\"ageBuckets\":"); JsonWriter.Value(writer, ages);
            writer.Write(",\"unknownDateBytes\":"); N(writer, unknownDates);
            writer.Write(",\"oldBytes\":"); N(writer, oldBytes);
            writer.Write(",\"oldCount\":"); N(writer, oldCount);
            writer.Write(",\"candidateCount\":"); N(writer, db.ScalarLong("SELECT count(*) FROM nodes WHERE candidate>0"));
            writer.Write(",\"candidateBytes\":"); N(writer, db.ScalarLong("SELECT coalesce(sum(size),0) FROM nodes WHERE candidate>0"));
            groups.Sort(StringComparer.OrdinalIgnoreCase);
            writer.Write(",\"groups\":"); JsonWriter.Value(writer, groups); writer.Write('}');
            return writer.ToString();
        }

        private static long SumRoots(List<StoredNode> roots, int field)
        {
            long sum = 0; foreach (StoredNode stored in roots) sum += field == 0 ? stored.node.size : field == 1 ? Math.Max(0, stored.node.allocated) : stored.node.unknownAllocated; return sum;
        }
        private static List<StoredNode> Rows(SqliteConnection db, string sql, int max)
        {
            List<StoredNode> rows = new List<StoredNode>();
            using (SqliteStatement query = db.Prepare(sql)) while (query.Step() && rows.Count < max) rows.Add(ReadStored(query));
            return rows;
        }
        private static void WriteNodes(TextWriter w, List<StoredNode> nodes)
        {
            w.Write('['); for (int i = 0; i < nodes.Count; i++) { if (i != 0) w.Write(','); WriteStored(w, nodes[i]); } w.Write(']');
        }
        private sealed class StoredNode
        {
            public Node node; public int group, candidate;
            public StoredNode(Node n, int g, int c) { node = n; group = g; candidate = c; }
        }
        private static StoredNode ReadStored(SqliteStatement row)
        {
            Node n = new Node { id = row.Int(0), parent = row.Int(1), name = row.Text(2), path = row.Text(3), kind = row.Int(4) == 1 ? "folder" : "file",
                size = row.Long(5), allocated = row.Long(6), unknownAllocated = row.Long(7), files = row.Long(8), folders = row.Long(9),
                modified = row.Text(10), accessed = row.Text(11), created = row.Text(12), newest = row.Text(13), extension = row.Text(14), flags = row.Int(15), error = row.Text(16) };
            return new StoredNode(n, row.Int(17), row.Int(18));
        }
        private static void WriteStored(TextWriter w, StoredNode stored)
        {
            if (stored == null) { w.Write("null"); return; }
            Node n = stored.node;
            w.Write("{\"id\":"); N(w, n.id); w.Write(",\"parent\":"); N(w, n.parent);
            w.Write(",\"name\":"); S(w, n.name); w.Write(",\"path\":"); S(w, n.path);
            w.Write(",\"kind\":"); S(w, n.kind); w.Write(",\"size\":"); N(w, n.size);
            w.Write(",\"allocated\":"); N(w, n.allocated); w.Write(",\"unknownAllocated\":"); N(w, n.unknownAllocated);
            w.Write(",\"files\":"); N(w, n.files); w.Write(",\"folders\":"); N(w, n.folders);
            w.Write(",\"modified\":"); S(w, n.modified); w.Write(",\"accessed\":"); S(w, n.accessed);
            w.Write(",\"created\":"); S(w, n.created); w.Write(",\"newest\":"); S(w, n.newest);
            w.Write(",\"extension\":"); S(w, n.extension); w.Write(",\"flags\":"); N(w, n.flags);
            w.Write(",\"error\":"); S(w, n.error); w.Write(",\"group\":"); S(w, GroupNames[stored.group]);
            w.Write(",\"reason\":"); S(w, Reason(stored.candidate)); w.Write('}');
        }
        private static string Reason(int kind)
        {
            return kind == 1 ? "Download unchanged for 90+ days" : kind == 2 ? "Archive / installer unchanged for 180+ days" : kind == 3 ? "100 MiB+ and unchanged for 180+ days" : "";
        }
        private static Dictionary<string, int> MakeGroups()
        {
            Dictionary<string, int> map = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            string[] extensions = new string[] { "", ".mp4 .mov .mkv .avi .webm .m4v .mts .wmv", ".zip .7z .rar .tar .gz .bz2 .xz", ".iso .img", ".vhd .vhdx .vmdk .vdi .qcow2", ".jpg .jpeg .png .webp .heic .raw .cr2 .nef .tif .tiff .psd .svg", ".pdf .doc .docx .pptx .xlsx .txt .odt .csv", ".mp3 .wav .flac .m4a .aac .ogg", ".exe .msi .msix .dll .sys", ".py .js .ts .cs .cpp .c .h .json .pdb .lib .obj .whl .nupkg", ".db .sqlite .bak .sql .log .dmp" };
            for (int i = 1; i < extensions.Length; i++) foreach (string extension in extensions[i].Split(' ')) map[extension] = i;
            return map;
        }
        private static int Group(string extension) { int value; return extension != null && ExtensionGroups.TryGetValue(extension, out value) ? value : 0; }
        private static bool Protected(Node n)
        {
            if ((n.flags & 1) != 0) return true;
            string path = n.path ?? "";
            if (path.IndexOf("\\AppData\\", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (path.Length < 3 || path[1] != ':' || path[2] != '\\') return false;
            foreach (string prefix in new string[] { "Windows", "Program Files", "Program Files (x86)", "ProgramData", "$Recycle.Bin", "System Volume Information" })
                if (path.Length >= prefix.Length + 3 && string.Compare(path, 3, prefix, 0, prefix.Length, StringComparison.OrdinalIgnoreCase) == 0 &&
                    (path.Length == prefix.Length + 3 || path[prefix.Length + 3] == '\\')) return true;
            return false;
        }
        private static long ParseTicks(string value)
        {
            DateTime date;
            return !string.IsNullOrEmpty(value) && DateTime.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out date) ? date.Ticks : 0;
        }
        private static long Cutoff(long ticks, int days)
        {
            if (days <= 0) return ticks;
            long duration = (long)days * DayTicks; return duration >= ticks ? 0 : ticks - duration;
        }
        private static StringWriter Writer() { return new StringWriter(CultureInfo.InvariantCulture); }
        private static void N(TextWriter writer, long value) { writer.Write(value.ToString(CultureInfo.InvariantCulture)); }
        private static void S(TextWriter writer, string value) { ScanResult.JsonString(writer, value); }
        private static object Get(Dictionary<string, object> obj, string key) { object value; return obj != null && obj.TryGetValue(key, out value) ? value : null; }
        private static string AsString(object value) { return value as string; }
        private static bool AsBool(object value) { return value is bool && (bool)value; }
        private static long AsLong(object value) { if (value == null) return 0; return Convert.ToInt64(value, CultureInfo.InvariantCulture); }
        private static Dictionary<string, object> RequireObject(object value, string name)
        {
            Dictionary<string, object> obj = value as Dictionary<string, object>;
            if (obj == null) throw new InvalidDataException("The report " + name + " must be a JSON object."); return obj;
        }
        private static string Setting(SqliteConnection db, string key)
        {
            using (SqliteStatement row = db.Prepare("SELECT value FROM settings WHERE name=?")) { row.Bind(1, key); return row.Step() ? row.Text(0) : null; }
        }

        // A small streaming JSON reader. Only one Node and bounded metadata exist
        // as managed objects at a time; the multi-gigabyte nodes array is never read
        // into one string, one JSON DOM, or one managed inventory collection.
        private sealed class JsonReader
        {
            private const int StringLimit = 65536;
            private const int SmallLimit = 4 * 1024 * 1024;
            private readonly TextReader _reader;
            private int _peek = -2;
            private int _depth;
            private int _budget;
            private long _position;
            public JsonReader(TextReader reader) { _reader = reader; }
            private int Peek() { if (_peek == -2) _peek = _reader.Read(); return _peek; }
            private int Take() { int c = Peek(); _peek = -2; _position++; return c; }
            private void White() { while (Peek() == ' ' || Peek() == '\r' || Peek() == '\n' || Peek() == '\t' || Peek() == 0xFEFF) Take(); }
            private InvalidDataException Bad(string message) { return new InvalidDataException(message + " Near JSON character " + _position.ToString(CultureInfo.InvariantCulture) + "."); }
            private void Expect(char c) { White(); if (Take() != c) throw Bad("Expected '" + c + "'"); }
            private void Literal(string text) { foreach (char c in text) if (Take() != c) throw Bad("Invalid JSON literal"); }
            public void BeginLegacyDocument()
            {
                White(); if (Peek() == '{') return;
                Literal("window"); Expect('.'); Literal("DISK_LENS_DATA"); Expect('='); White();
            }
            public void EndLegacyDocument() { White(); if (Peek() == ';') Take(); White(); if (Peek() != -1) throw Bad("Unexpected content after the report data"); }
            public void Object(Action<string> item)
            {
                Enter(); Expect('{'); White(); if (Peek() == '}') { Take(); Leave(); return; }
                while (true)
                {
                    string key = String(); Expect(':'); item(key); White(); int c = Take();
                    if (c == '}') break; if (c != ',') throw Bad("Expected a comma or object end");
                }
                Leave();
            }
            public void Array(Action item)
            {
                Enter(); Expect('['); White(); if (Peek() == ']') { Take(); Leave(); return; }
                while (true) { item(); White(); int c = Take(); if (c == ']') break; if (c != ',') throw Bad("Expected a comma or array end"); }
                Leave();
            }
            private void Enter() { if (++_depth > 64) throw Bad("JSON nesting is too deep"); }
            private void Leave() { _depth--; }
            public string NullableString() { White(); if (Peek() == 'n') { Literal("null"); return null; } return String(); }
            private string String()
            {
                White(); if (Take() != '"') throw Bad("Expected a JSON string");
                StringBuilder value = new StringBuilder();
                while (true)
                {
                    int c = Take(); if (c < 0) throw Bad("Unterminated JSON string"); if (c == '"') return value.ToString();
                    if (c == '\\')
                    {
                        c = Take();
                        switch (c)
                        {
                            case '"': case '\\': case '/': break;
                            case 'b': c = '\b'; break; case 'f': c = '\f'; break; case 'n': c = '\n'; break;
                            case 'r': c = '\r'; break; case 't': c = '\t'; break;
                            case 'u': c = 0; for (int i = 0; i < 4; i++) { int h = Take(); int v = h >= '0' && h <= '9' ? h - '0' : h >= 'a' && h <= 'f' ? h - 'a' + 10 : h >= 'A' && h <= 'F' ? h - 'A' + 10 : -1; if (v < 0) throw Bad("Invalid Unicode escape"); c = c * 16 + v; } break;
                            default: throw Bad("Invalid JSON string escape");
                        }
                    }
                    else if (c < 32) throw Bad("Unescaped control character in a string");
                    value.Append((char)c); if (value.Length > StringLimit) throw Bad("A report field exceeds 65,536 characters");
                }
            }
            private string NumberToken()
            {
                White(); StringBuilder text = new StringBuilder();
                while (true) { int c = Peek(); if (!(c >= '0' && c <= '9') && c != '-' && c != '+' && c != '.' && c != 'e' && c != 'E') break; text.Append((char)Take()); if (text.Length > 64) throw Bad("JSON number is too long"); }
                if (text.Length == 0) throw Bad("Expected a JSON number"); return text.ToString();
            }
            private long Integer()
            {
                long value; if (!long.TryParse(NumberToken(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out value)) throw Bad("Expected a 64-bit integer"); return value;
            }
            public Node NodeValue()
            {
                Node n = new Node { id = -1, parent = -2, allocated = -1 };
                Object(delegate(string key)
                {
                    switch (key)
                    {
                        case "id": n.id = checked((int)Integer()); break; case "parent": n.parent = checked((int)Integer()); break;
                        case "name": n.name = NullableString(); break; case "path": n.path = NullableString(); break;
                        case "kind": n.kind = NullableString(); break; case "size": n.size = Integer(); break;
                        case "allocated": n.allocated = Integer(); break; case "unknownAllocated": n.unknownAllocated = Integer(); break;
                        case "files": n.files = Integer(); break; case "folders": n.folders = Integer(); break;
                        case "modified": n.modified = NullableString(); break; case "accessed": n.accessed = NullableString(); break;
                        case "created": n.created = NullableString(); break; case "newest": n.newest = NullableString(); break;
                        case "extension": n.extension = NullableString(); break; case "flags": n.flags = checked((int)Integer()); break;
                        case "error": n.error = NullableString(); break; default: SkipValue(); break;
                    }
                });
                return n;
            }
            public object SmallValue() { _budget = SmallLimit; return Value(); }
            private object Value()
            {
                White(); int c = Peek(); _budget -= 16; if (_budget < 0) throw Bad("Report metadata is too large");
                if (c == '{') { Dictionary<string, object> obj = new Dictionary<string, object>(); Object(delegate(string key) { _budget -= key.Length * 2; obj[key] = Value(); }); return obj; }
                if (c == '[') { List<object> list = new List<object>(); Array(delegate { list.Add(Value()); }); return list; }
                if (c == '"') { string text = String(); _budget -= text.Length * 2; if (_budget < 0) throw Bad("Report metadata is too large"); return text; }
                if (c == 'n') { Literal("null"); return null; }
                if (c == 't') { Literal("true"); return true; }
                if (c == 'f') { Literal("false"); return false; }
                string number = NumberToken(); long integer; if (long.TryParse(number, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out integer)) return integer;
                double decimalValue; if (!double.TryParse(number, NumberStyles.Float, CultureInfo.InvariantCulture, out decimalValue) || double.IsNaN(decimalValue) || double.IsInfinity(decimalValue)) throw Bad("Invalid JSON number"); return decimalValue;
            }
            public void SkipValue()
            {
                White(); int c = Peek();
                if (c == '{') Object(delegate(string key) { SkipValue(); });
                else if (c == '[') Array(delegate { SkipValue(); });
                else if (c == '"') String();
                else if (c == 'n') Literal("null"); else if (c == 't') Literal("true"); else if (c == 'f') Literal("false");
                else NumberToken();
            }
            public static object ParseSmall(string json)
            {
                if (json == null || json.Length > SmallLimit) throw new InvalidDataException("Report metadata exceeds its size limit.");
                JsonReader reader = new JsonReader(new StringReader(json)); object value = reader.SmallValue(); reader.White();
                if (reader.Peek() != -1) throw reader.Bad("Unexpected content after JSON"); return value;
            }
        }
        private static class JsonWriter
        {
            public static void Value(TextWriter writer, object value)
            {
                if (value == null) { writer.Write("null"); return; }
                string text = value as string; if (text != null) { S(writer, text); return; }
                if (value is bool) { writer.Write((bool)value ? "true" : "false"); return; }
                IDictionary dictionary = value as IDictionary;
                if (dictionary != null)
                {
                    writer.Write('{'); bool comma = false;
                    foreach (DictionaryEntry item in dictionary) { if (comma) writer.Write(','); S(writer, (string)item.Key); writer.Write(':'); Value(writer, item.Value); comma = true; }
                    writer.Write('}'); return;
                }
                IEnumerable list = value as IEnumerable;
                if (list != null) { writer.Write('['); bool comma = false; foreach (object item in list) { if (comma) writer.Write(','); Value(writer, item); comma = true; } writer.Write(']'); return; }
                if (value is double) { writer.Write(((double)value).ToString("R", CultureInfo.InvariantCulture)); return; }
                writer.Write(Convert.ToString(value, CultureInfo.InvariantCulture));
            }
        }

        private sealed class SqliteConnection : IDisposable
        {
            internal IntPtr Handle;
            private Native.ProgressCallback _progress;
            public SqliteConnection(string path, bool readOnly)
            {
                int rc = Native.sqlite3_open_v2(Utf8(path), out Handle, (readOnly ? 1 : 2 | 4) | 0x10000, IntPtr.Zero);
                if (rc != 0) { string error = Error(rc); if (Handle != IntPtr.Zero) Native.sqlite3_close(Handle); Handle = IntPtr.Zero; throw new IOException(error); }
                try
                {
                    Native.sqlite3_busy_timeout(Handle, 5000);
                    Exec("PRAGMA cache_size=-16384; PRAGMA temp_store=FILE; PRAGMA mmap_size=0;");
                }
                catch { Dispose(); throw; }
            }
            public void SetCancellation(Func<bool> cancelled)
            {
                _progress = delegate(IntPtr unused) { return cancelled() ? 1 : 0; };
                Native.sqlite3_progress_handler(Handle, 10000, _progress, IntPtr.Zero);
            }
            public SqliteStatement Prepare(string sql) { return new SqliteStatement(this, sql); }
            public void Exec(string sql)
            {
                IntPtr message;
                int rc = Native.sqlite3_exec(Handle, Utf8(sql), IntPtr.Zero, IntPtr.Zero, out message);
                if (message != IntPtr.Zero) Native.sqlite3_free(message);
                if (rc != 0) throw new IOException(Error(rc));
            }
            public long ScalarLong(string sql) { using (SqliteStatement q = Prepare(sql)) return q.Step() ? q.Long(0) : 0; }
            public string Error(int code)
            {
                if ((code & 255) == 13) return "There is not enough free disk space to prepare the report index. Your original data.js is unchanged. Choose a report folder on a drive with more free space.";
                if ((code & 255) == 9) return "Report preparation was cancelled. Your original saved report is unchanged.";
                string detail = Handle == IntPtr.Zero ? "Cannot open the report database" : PointerText(Native.sqlite3_errmsg(Handle));
                return "Report database error " + code.ToString(CultureInfo.InvariantCulture) + ": " + detail;
            }
            public void Dispose()
            {
                if (Handle != IntPtr.Zero) { Native.sqlite3_close(Handle); Handle = IntPtr.Zero; }
                GC.KeepAlive(_progress);
            }
        }
        private sealed class SqliteStatement : IDisposable
        {
            private readonly SqliteConnection _db;
            private IntPtr _statement;
            public SqliteStatement(SqliteConnection db, string sql)
            {
                _db = db; IntPtr tail;
                int rc = Native.sqlite3_prepare_v2(db.Handle, Utf8(sql), -1, out _statement, out tail);
                if (rc != 0) throw new IOException(db.Error(rc));
            }
            public void Bind(int index, object value)
            {
                int rc;
                if (value == null) rc = Native.sqlite3_bind_null(_statement, index);
                else if (value is string)
                {
                    byte[] bytes = Utf8((string)value);
                    rc = Native.sqlite3_bind_text(_statement, index, bytes, bytes.Length - 1, new IntPtr(-1));
                }
                else rc = Native.sqlite3_bind_int64(_statement, index, Convert.ToInt64(value, CultureInfo.InvariantCulture));
                if (rc != 0) throw new IOException(_db.Error(rc));
            }
            public void BindAll(List<object> values) { for (int i = 0; i < values.Count; i++) Bind(i + 1, values[i]); }
            public bool Step()
            {
                int rc = Native.sqlite3_step(_statement); if (rc == 100) return true; if (rc == 101) return false; throw new IOException(_db.Error(rc));
            }
            public void Reset()
            {
                int rc = Native.sqlite3_reset(_statement); if (rc != 0) throw new IOException(_db.Error(rc));
                rc = Native.sqlite3_clear_bindings(_statement); if (rc != 0) throw new IOException(_db.Error(rc));
            }
            public long Long(int column) { return Native.sqlite3_column_int64(_statement, column); }
            public int Int(int column) { return checked((int)Long(column)); }
            public string Text(int column)
            {
                if (Native.sqlite3_column_type(_statement, column) == 5) return null;
                IntPtr pointer = Native.sqlite3_column_text(_statement, column);
                int length = Native.sqlite3_column_bytes(_statement, column);
                if (length == 0) return "";
                byte[] bytes = new byte[length]; Marshal.Copy(pointer, bytes, 0, length); return Encoding.UTF8.GetString(bytes);
            }
            public void Dispose() { if (_statement != IntPtr.Zero) { Native.sqlite3_finalize(_statement); _statement = IntPtr.Zero; } }
        }
        private static byte[] Utf8(string value) { return Encoding.UTF8.GetBytes(value + "\0"); }
        private static string PointerText(IntPtr pointer)
        {
            if (pointer == IntPtr.Zero) return "";
            int size = 0; while (size < 65536 && Marshal.ReadByte(pointer, size) != 0) size++;
            byte[] data = new byte[size]; Marshal.Copy(pointer, data, 0, size); return Encoding.UTF8.GetString(data);
        }
        private static class Native
        {
            private const string Dll = "winsqlite3.dll";
            [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate int ProgressCallback(IntPtr context);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int sqlite3_open_v2(byte[] path, out IntPtr db, int flags, IntPtr vfs);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int sqlite3_close(IntPtr db);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern IntPtr sqlite3_errmsg(IntPtr db);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int sqlite3_busy_timeout(IntPtr db, int milliseconds);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int sqlite3_exec(IntPtr db, byte[] sql, IntPtr callback, IntPtr argument, out IntPtr error);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern void sqlite3_free(IntPtr memory);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int length, out IntPtr statement, out IntPtr tail);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int sqlite3_bind_text(IntPtr statement, int index, byte[] text, int length, IntPtr destructor);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int sqlite3_bind_int64(IntPtr statement, int index, long value);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int sqlite3_bind_null(IntPtr statement, int index);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int sqlite3_step(IntPtr statement);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int sqlite3_reset(IntPtr statement);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int sqlite3_clear_bindings(IntPtr statement);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int sqlite3_finalize(IntPtr statement);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern long sqlite3_column_int64(IntPtr statement, int column);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern IntPtr sqlite3_column_text(IntPtr statement, int column);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int sqlite3_column_bytes(IntPtr statement, int column);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern int sqlite3_column_type(IntPtr statement, int column);
            [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
            [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] internal static extern void sqlite3_progress_handler(IntPtr db, int instructions, ProgressCallback callback, IntPtr context);
        }
    }
}

// Disk Lens: loopback-only report viewer. C# 5, .NET Framework 4.5+.
namespace DiskLens
{
    public sealed class Viewer : IDisposable
    {
        private readonly string directory;
        private readonly string[] roots;
        private readonly string token;
        private readonly TcpListener listener;
        private readonly ReportStore store;
        private volatile bool stopped;
        private int clients;
        private long lastRevealTicks;
        public int Port { get; private set; }
        public string Url { get { return "http://127.0.0.1:" + Port.ToString(CultureInfo.InvariantCulture) + "/"; } }

        public Viewer(string reportDirectory, string[] allowedRoots, ReportStore reportStore)
        {
            if (reportStore == null) throw new ArgumentNullException("reportStore");
            store = reportStore;
            directory = Path.GetFullPath(reportDirectory);
            roots = new string[allowedRoots.Length];
            for (int i = 0; i < roots.Length; i++) roots[i] = NormalizePath(allowedRoots[i]);
            byte[] random = new byte[32];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create()) rng.GetBytes(random);
            token = Convert.ToBase64String(random);
            listener = new TcpListener(IPAddress.Loopback, 0);
        }

        public void Start()
        {
            listener.Start(16);
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Task.Factory.StartNew(AcceptLoop, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        private void AcceptLoop()
        {
            while (!stopped)
            {
                TcpClient client;
                try { client = listener.AcceptTcpClient(); }
                catch (SocketException) { if (stopped) return; continue; }
                catch (ObjectDisposedException) { return; }
                if (Interlocked.Increment(ref clients) > 12)
                {
                    Interlocked.Decrement(ref clients);
                    client.Close();
                    continue;
                }
                TcpClient captured = client;
                Task.Factory.StartNew(delegate
                {
                    try { using (captured) Handle(captured); }
                    catch (IOException) { }
                    catch (SocketException) { }
                    catch (ObjectDisposedException) { }
                    catch (Exception) { }
                    finally { Interlocked.Decrement(ref clients); }
                });
            }
        }

        private void Handle(TcpClient client)
        {
            client.ReceiveTimeout = 5000;
            client.SendTimeout = 30000;
            using (NetworkStream stream = client.GetStream())
            {
                stream.ReadTimeout = 5000;
                stream.WriteTimeout = 30000;
                List<byte> headerBytes = new List<byte>();
                int tail = 0;
                while (headerBytes.Count < 16384)
                {
                    int next = stream.ReadByte();
                    if (next < 0) return;
                    headerBytes.Add((byte)next);
                    tail = (tail << 8) | next;
                    if (tail == 0x0d0a0d0a) break;
                }
                if (tail != 0x0d0a0d0a) { Reply(stream, 431, "Request headers too large."); return; }
                string[] lines = Encoding.ASCII.GetString(headerBytes.ToArray()).Split(new string[] { "\r\n" }, StringSplitOptions.None);
                string[] request = lines[0].Split(' ');
                if (request.Length != 3 || (request[2] != "HTTP/1.1" && request[2] != "HTTP/1.0"))
                { Reply(stream, 400, "Invalid HTTP request."); return; }
                Dictionary<string, string> headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 1; i < lines.Length && lines[i].Length > 0; i++)
                {
                    int colon = lines[i].IndexOf(':');
                    if (colon < 1) { Reply(stream, 400, "Invalid header."); return; }
                    string key = lines[i].Substring(0, colon).Trim();
                    if (headers.ContainsKey(key)) { Reply(stream, 400, "Duplicate header."); return; }
                    headers.Add(key, lines[i].Substring(colon + 1).Trim());
                }
                string host, origin, site;
                string expectedHost = "127.0.0.1:" + Port.ToString(CultureInfo.InvariantCulture);
                string expectedOrigin = "http://" + expectedHost;
                if (!headers.TryGetValue("Host", out host) || !String.Equals(host, expectedHost, StringComparison.OrdinalIgnoreCase))
                { Reply(stream, 403, "This viewer accepts its loopback address only."); return; }
                if ((headers.TryGetValue("Origin", out origin) && origin != expectedOrigin) ||
                    (headers.TryGetValue("Sec-Fetch-Site", out site) && site == "cross-site"))
                { Reply(stream, 403, "Cross-origin requests are not allowed."); return; }
                if (headers.ContainsKey("Transfer-Encoding")) { Reply(stream, 400, "Transfer encoding is not supported."); return; }
                string method = request[0], route = request[1];
                Dictionary<string, object> query;
                try { query = ReadQuery(ref route); }
                catch (Exception) { Reply(stream, 400, "Invalid query parameters."); return; }
                if (method == "GET")
                {
                    if (route == "/" || route == "/index.html") { SendFile(stream, "index.html", "text/html; charset=utf-8"); return; }
                    // Legacy inventories can be gigabytes. Never send or execute them
                    // in a browser; every data endpoint below is bounded and paginated.
                    if (route == "/data.js") { Reply(stream, 410, "This report uses paginated data. Reload the report home page."); return; }
                    if (route == "/favicon.ico") { Reply(stream, 204, ""); return; }
                    if (route == "/api/session") { ReplyJson(stream, 200, "{\"token\":" + Quote(token) + "}"); return; }
                    try
                    {
                        if (route == "/api/summary") { ReplyJson(stream, 200, store.GetSummaryJson()); return; }
                        if (route == "/api/items") { ReplyJson(stream, 200, store.GetItemsJson(ToQuery(query))); return; }
                        if (route == "/api/node") { ReplyJson(stream, 200, store.GetNodeJson(ReadInt(query, "id", -1, 0, Int32.MaxValue))); return; }
                        if (route == "/api/issues") { ReplyJson(stream, 200, store.GetIssuesJson(ReadInt(query, "page", 0, 0, 10000000), ReadInt(query, "pageSize", 75, 1, 100))); return; }
                    }
                    catch (ArgumentException ex) { Reply(stream, 400, ex.Message); return; }
                    catch (Exception) { Reply(stream, 500, "The report query could not finish. Check the console and try again."); return; }
                    Reply(stream, 404, "Not found."); return;
                }
                if (method != "POST" || (route != "/api/reveal" && route != "/api/items" && route != "/api/selection" && route != "/api/export"))
                { Reply(stream, 405, "Method not allowed."); return; }
                string supplied, contentType, lengthText;
                if (!headers.TryGetValue("X-DiskLens-Token", out supplied) || !FixedEquals(supplied, token))
                { Reply(stream, 403, "The viewer session expired. Reload the report."); return; }
                if (!headers.TryGetValue("Content-Type", out contentType) || !contentType.StartsWith("application/json", StringComparison.OrdinalIgnoreCase))
                { Reply(stream, 415, "JSON is required."); return; }
                int length;
                if (!headers.TryGetValue("Content-Length", out lengthText) || !Int32.TryParse(lengthText, NumberStyles.None, CultureInfo.InvariantCulture, out length) || length < 1 || length > 262144)
                { Reply(stream, 400, "Invalid request length."); return; }
                byte[] body = new byte[length];
                int read = 0;
                while (read < length)
                {
                    int count = stream.Read(body, read, length - read);
                    if (count < 1) return;
                    read += count;
                }
                Dictionary<string, object> payload;
                try { payload = RequestJson.Parse(new UTF8Encoding(false, true).GetString(body)); }
                catch (Exception) { Reply(stream, 400, "Invalid JSON request."); return; }
                bool responseStarted = false;
                try
                {
                    if (route == "/api/items") { ReplyJson(stream, 200, store.GetItemsJson(ToQuery(payload))); return; }
                    if (route == "/api/selection") { ReplyJson(stream, 200, store.SelectionJson(ReadIds(payload, "ids"))); return; }
                    if (route == "/api/export")
                    {
                        int[] ids = ReadIds(payload, "ids");
                        // Validate before starting a streamed HTTP response.
                        store.SelectionJson(ids);
                        responseStarted = true;
                        WriteHeaders(stream, 200, "text/csv; charset=utf-8", -1, "attachment; filename=\"DiskLens-review.csv\"");
                        using (ChunkedOutput chunks = new ChunkedOutput(stream))
                        using (StreamWriter csv = new StreamWriter(chunks, new UTF8Encoding(true), 16384))
                        {
                            try { store.WriteSelectionCsv(csv, ids); }
                            catch { chunks.Abort(); throw; }
                        }
                        return;
                    }
                }
                catch (ArgumentException ex) { if (!responseStarted) Reply(stream, 400, ex.Message); return; }
                catch (Exception) { if (!responseStarted) Reply(stream, 500, "The report query could not finish. Please try again."); return; }
                string path;
                try
                {
                    if (payload.ContainsKey("id"))
                    {
                        Node node = store.GetNode(ReadInt(payload, "id", -1, 0, Int32.MaxValue));
                        if (node == null) { Reply(stream, 404, "This item is not in the scan."); return; }
                        path = node.path;
                    }
                    else path = ReadText(payload, "path", null, 32760);
                }
                catch (Exception) { Reply(stream, 400, "Expected a path or scanned item ID."); return; }
                try
                {
                    path = NormalizePath(path);
                    bool allowed = false;
                    foreach (string root in roots)
                    {
                        if (String.Equals(path, root, StringComparison.OrdinalIgnoreCase) || path.StartsWith(root.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
                        { allowed = true; break; }
                    }
                    if (!allowed) { Reply(stream, 403, "This path is outside the scanned locations."); return; }
                    // Attribute query accepts extended-length paths without opening file contents.
                    string native = path.StartsWith("\\\\", StringComparison.Ordinal) ? "\\\\?\\UNC\\" + path.Substring(2) : "\\\\?\\" + path;
                    if (GetFileAttributesW(native) == UInt32.MaxValue)
                    { Reply(stream, 404, "The item no longer exists or cannot be accessed. Copy its path instead."); return; }
                    long now = DateTime.UtcNow.Ticks;
                    long previous = Interlocked.Read(ref lastRevealTicks);
                    if (now - previous < TimeSpan.TicksPerSecond / 3) { Reply(stream, 429, "Please wait a moment before opening another item."); return; }
                    Interlocked.Exchange(ref lastRevealTicks, now);
                    // Only Explorer is launched. The item itself is never executed.
                    ProcessStartInfo start = new ProcessStartInfo();
                    start.FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
                    bool isRoot = String.Equals(path.TrimEnd('\\'), Path.GetPathRoot(path).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
                    // Strip a trailing slash to avoid quote escaping in Windows argument parsing.
                    string argumentPath = path.TrimEnd('\\');
                    if (isRoot && argumentPath.Length == 2 && argumentPath[1] == ':') argumentPath += "\\.";
                    start.Arguments = (isRoot ? "" : "/select,") + "\"" + argumentPath + "\"";
                    start.UseShellExecute = false;
                    Process launched = Process.Start(start);
                    if (launched != null) launched.Dispose();
                    ReplyJson(stream, 200, "{\"ok\":true}");
                }
                catch (ArgumentException) { Reply(stream, 400, "This path cannot be opened in Explorer. Copy its path instead."); }
                catch (Exception) { Reply(stream, 500, "Explorer could not open this item. Copy its path instead."); }
            }
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFileAttributesW(string path);

        public static string NormalizePath(string path)
        {
            if (String.IsNullOrWhiteSpace(path) || path.Length > 32760) throw new ArgumentException("Invalid path.");
            foreach (char c in path) if (c < 32 || c == '"' || c == '*' || c == '?' || c == '<' || c == '>' || c == '|') throw new ArgumentException("Invalid path character.");
            path = path.Replace('/', '\\');
            bool drive = path.Length >= 3 && Char.IsLetter(path[0]) && path[1] == ':' && path[2] == '\\';
            bool unc = path.StartsWith("\\\\", StringComparison.Ordinal) && !path.StartsWith("\\\\.\\", StringComparison.Ordinal) && !path.StartsWith("\\\\?\\", StringComparison.Ordinal);
            if (!drive && !unc) throw new ArgumentException("Use an absolute drive or UNC path.");
            if (path.IndexOf(':', drive ? 2 : 0) >= 0) throw new ArgumentException("Alternate data streams are not supported.");
            path = Path.GetFullPath(path);
            string root = Path.GetPathRoot(path);
            return path.Length > root.Length ? path.TrimEnd('\\') : path;
        }

        private static bool FixedEquals(string a, string b)
        {
            if (a == null || a.Length != b.Length) return false;
            int different = 0;
            for (int i = 0; i < a.Length; i++) different |= a[i] ^ b[i];
            return different == 0;
        }

        private static Dictionary<string, object> ReadQuery(ref string route)
        {
            Dictionary<string, object> values = new Dictionary<string, object>(StringComparer.Ordinal);
            int question = route.IndexOf('?');
            if (question < 0) return values;
            string query = route.Substring(question + 1);
            route = route.Substring(0, question);
            foreach (string part in query.Split('&'))
            {
                if (part.Length == 0) continue;
                int equals = part.IndexOf('=');
                string key = Uri.UnescapeDataString((equals < 0 ? part : part.Substring(0, equals)).Replace('+', ' '));
                string value = Uri.UnescapeDataString((equals < 0 ? "" : part.Substring(equals + 1)).Replace('+', ' '));
                if (values.Count >= 24 || values.ContainsKey(key)) throw new ArgumentException("Duplicate or excessive query parameters.");
                values.Add(key, value);
            }
            return values;
        }

        private static string ReadText(Dictionary<string, object> data, string key, string fallback, int maximum)
        {
            object value;
            if (!data.TryGetValue(key, out value) || value == null) return fallback;
            string text = value as string;
            if (text == null || text.Length > maximum || text.IndexOf('\0') >= 0) throw new ArgumentException("Invalid " + key + ".");
            return text;
        }

        private static long ReadLong(Dictionary<string, object> data, string key, long fallback, long minimum, long maximum)
        {
            object value;
            long number = fallback;
            if (data.TryGetValue(key, out value) && value != null)
            {
                if (!(value is long) && !(value is string)) throw new ArgumentException("Invalid " + key + ".");
                if (!Int64.TryParse(Convert.ToString(value, CultureInfo.InvariantCulture), NumberStyles.Integer, CultureInfo.InvariantCulture, out number))
                    throw new ArgumentException("Invalid " + key + ".");
            }
            if (number < minimum || number > maximum) throw new ArgumentException("Out of range: " + key + ".");
            return number;
        }
        private static int ReadInt(Dictionary<string, object> data, string key, int fallback, int minimum, int maximum)
        { return (int)ReadLong(data, key, fallback, minimum, maximum); }

        private static int[] ReadIds(Dictionary<string, object> data, string key)
        {
            object raw;
            if (!data.TryGetValue(key, out raw) || raw == null) return new int[0];
            List<object> list = raw as List<object>;
            if (list == null || list.Count > 10000) throw new ArgumentException("Select at most 10,000 items.");
            int[] ids = new int[list.Count];
            for (int i = 0; i < ids.Length; i++)
            {
                if (!(list[i] is long) || (long)list[i] < 0 || (long)list[i] > Int32.MaxValue) throw new ArgumentException("Invalid selected item ID.");
                ids[i] = (int)(long)list[i];
            }
            return ids;
        }

        private static QueryOptions ToQuery(Dictionary<string, object> data)
        {
            QueryOptions q = new QueryOptions();
            q.view = ReadText(data, "view", "browse", 20);
            q.folder = ReadInt(data, "folder", -1, -1, Int32.MaxValue);
            q.search = ReadText(data, "search", "", 500);
            q.minSize = ReadLong(data, "minSize", 0, 0, Int64.MaxValue);
            q.olderDays = ReadInt(data, "olderDays", 0, 0, 1000000);
            q.type = ReadText(data, "type", "all", 80);
            q.sort = ReadText(data, "sort", "size", 20);
            q.direction = ReadText(data, "direction", "desc", 4);
            q.page = ReadInt(data, "page", 0, 0, 10000000);
            q.pageSize = ReadInt(data, "pageSize", 75, 1, 100);
            q.selected = ReadIds(data, "selected");
            if (q.view != "browse" && q.view != "largest" && q.view != "review" && q.view != "selected") throw new ArgumentException("Unknown report view.");
            if (q.sort != "name" && q.sort != "size" && q.sort != "allocated" && q.sort != "modified" && q.sort != "accessed") throw new ArgumentException("Unknown sort column.");
            if (q.direction != "asc" && q.direction != "desc") throw new ArgumentException("Unknown sort direction.");
            return q;
        }

        // Small, strict request parser. It cannot consume the large legacy scan;
        // HTTP bodies are capped at 256 KiB and arrays at 10,000 item IDs.
        private sealed class RequestJson
        {
            public static Dictionary<string, object> Parse(string text)
            {
                int i = 0;
                Dictionary<string, object> result = new Dictionary<string, object>(StringComparer.Ordinal);
                SkipSpace(text, ref i); Expect(text, ref i, '{'); SkipSpace(text, ref i);
                if (i < text.Length && text[i] == '}') { i++; }
                else while (true)
                {
                    string key = ReadString(text, ref i);
                    if (result.Count >= 24 || result.ContainsKey(key)) throw new FormatException();
                    SkipSpace(text, ref i); Expect(text, ref i, ':'); SkipSpace(text, ref i);
                    result.Add(key, Value(text, ref i, true));
                    SkipSpace(text, ref i);
                    if (i < text.Length && text[i] == '}') { i++; break; }
                    Expect(text, ref i, ','); SkipSpace(text, ref i);
                }
                SkipSpace(text, ref i);
                if (i != text.Length) throw new FormatException();
                return result;
            }
            private static object Value(string text, ref int i, bool arrayAllowed)
            {
                if (i >= text.Length) throw new FormatException();
                if (text[i] == '"') return ReadString(text, ref i);
                if (text[i] == '[' && arrayAllowed)
                {
                    i++; SkipSpace(text, ref i);
                    List<object> list = new List<object>();
                    if (i < text.Length && text[i] == ']') { i++; return list; }
                    while (true)
                    {
                        if (list.Count >= 10000) throw new FormatException();
                        list.Add(Value(text, ref i, false));
                        SkipSpace(text, ref i);
                        if (i < text.Length && text[i] == ']') { i++; return list; }
                        Expect(text, ref i, ','); SkipSpace(text, ref i);
                    }
                }
                if (i + 4 <= text.Length && text.Substring(i, 4) == "null") { i += 4; return null; }
                int start = i;
                if (text[i] == '-') i++;
                while (i < text.Length && text[i] >= '0' && text[i] <= '9') i++;
                long number;
                if (i == start || !Int64.TryParse(text.Substring(start, i - start), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out number)) throw new FormatException();
                return number;
            }
        }

        private sealed class ChunkedOutput : Stream
        {
            private readonly Stream output;
            private bool finished;
            public ChunkedOutput(Stream stream) { output = stream; }
            public void Abort() { finished = true; }
            public override bool CanRead { get { return false; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return true; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
            public override void Flush() { output.Flush(); }
            public override int Read(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
            public override void Write(byte[] buffer, int offset, int count)
            {
                if (finished) throw new ObjectDisposedException("ChunkedOutput");
                if (count == 0) return;
                byte[] prefix = Encoding.ASCII.GetBytes(count.ToString("x", CultureInfo.InvariantCulture) + "\r\n");
                output.Write(prefix, 0, prefix.Length);
                output.Write(buffer, offset, count);
                output.WriteByte(13); output.WriteByte(10);
            }
            protected override void Dispose(bool disposing)
            {
                if (disposing && !finished)
                {
                    finished = true;
                    byte[] end = Encoding.ASCII.GetBytes("0\r\n\r\n");
                    output.Write(end, 0, end.Length);
                    output.Flush();
                }
                base.Dispose(disposing);
            }
        }

        private static string ParsePath(string body)
        {
            int i = 0;
            SkipSpace(body, ref i); Expect(body, ref i, '{'); SkipSpace(body, ref i);
            if (ReadString(body, ref i) != "path") throw new FormatException();
            SkipSpace(body, ref i); Expect(body, ref i, ':'); SkipSpace(body, ref i);
            string path = ReadString(body, ref i);
            SkipSpace(body, ref i); Expect(body, ref i, '}'); SkipSpace(body, ref i);
            if (i != body.Length) throw new FormatException();
            return path;
        }

        private static void SkipSpace(string s, ref int i) { while (i < s.Length && (s[i] == ' ' || s[i] == '\r' || s[i] == '\n' || s[i] == '\t')) i++; }
        private static void Expect(string s, ref int i, char c) { if (i >= s.Length || s[i++] != c) throw new FormatException(); }
        private static string ReadString(string s, ref int i)
        {
            Expect(s, ref i, '"');
            StringBuilder output = new StringBuilder();
            while (i < s.Length)
            {
                char c = s[i++];
                if (c == '"') return output.ToString();
                if (c < 32) throw new FormatException();
                if (c != '\\') { output.Append(c); continue; }
                if (i >= s.Length) throw new FormatException();
                c = s[i++];
                switch (c)
                {
                    case '"': case '\\': case '/': output.Append(c); break;
                    case 'b': output.Append('\b'); break;
                    case 'f': output.Append('\f'); break;
                    case 'n': output.Append('\n'); break;
                    case 'r': output.Append('\r'); break;
                    case 't': output.Append('\t'); break;
                    case 'u':
                        if (i + 4 > s.Length) throw new FormatException();
                        output.Append((char)Int32.Parse(s.Substring(i, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                        i += 4; break;
                    default: throw new FormatException();
                }
            }
            throw new FormatException();
        }

        private static string Quote(string text)
        {
            StringBuilder b = new StringBuilder("\"");
            foreach (char c in text)
            {
                if (c == '"' || c == '\\') b.Append('\\').Append(c);
                else if (c < 32 || c == '<' || c == '>' || c == '&') b.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                else b.Append(c);
            }
            return b.Append('"').ToString();
        }

        private void SendFile(NetworkStream stream, string name, string contentType)
        {
            string file = Path.Combine(directory, name);
            if (!File.Exists(file)) { Reply(stream, 404, "Report file is missing."); return; }
            using (FileStream input = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                WriteHeaders(stream, 200, contentType, input.Length);
                input.CopyTo(stream, 65536);
            }
        }

        private static void Reply(NetworkStream stream, int status, string message) { ReplyJson(stream, status, "{\"message\":" + Quote(message) + "}"); }
        private static void ReplyJson(NetworkStream stream, int status, string json)
        {
            byte[] data = status == 204 ? new byte[0] : Encoding.UTF8.GetBytes(json);
            WriteHeaders(stream, status, "application/json; charset=utf-8", data.Length);
            if (data.Length > 0) stream.Write(data, 0, data.Length);
        }
        private static void WriteHeaders(NetworkStream stream, int status, string contentType, long length, string disposition = null)
        {
            string reason = status == 200 ? "OK" : (status == 204 ? "No Content" : "Request Error");
            string headers = "HTTP/1.1 " + status.ToString(CultureInfo.InvariantCulture) + " " + reason + "\r\n" +
                "Content-Type: " + contentType + "\r\n" + (length < 0 ? "Transfer-Encoding: chunked\r\n" : "Content-Length: " + length.ToString(CultureInfo.InvariantCulture) + "\r\n") +
                (disposition == null ? "" : "Content-Disposition: " + disposition + "\r\n") +
                "Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n" +
                "Referrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\n" +
                "Content-Security-Policy: default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\r\n";
            byte[] bytes = Encoding.ASCII.GetBytes(headers);
            stream.Write(bytes, 0, bytes.Length);
        }

        public void Dispose()
        {
            stopped = true;
            try { listener.Stop(); } catch (SocketException) { }
        }
    }
}
'@
$ReportHtml = @'
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<title>Disk Lens — Make room for what matters</title>
<style>
:root{--ink:#172b30;--muted:#697b7d;--line:#e1e7e5;--paper:#f5f7f3;--white:#fff;--green:#107d69;--mint:#e1f3eb;--nav:#142b31;--amber:#9a651e;--shadow:0 6px 24px #172b3006;--radius:17px;font-family:Segoe UI,system-ui,-apple-system,BlinkMacSystemFont,Arial,sans-serif;color:var(--ink);font-size:14px}
*{box-sizing:border-box}body{margin:0;background:var(--paper)}button,input,select{font:inherit}button{cursor:pointer}button:disabled{cursor:default;opacity:.45}button,a,input,select{outline-offset:3px}button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid #35bba3}button{color:inherit}svg{display:block;flex-shrink:0}a{color:var(--green)}button{border:0}button svg{pointer-events:none}.icon{width:20px;height:20px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}.shell{min-height:100vh;display:grid;grid-template-columns:230px minmax(0,1fr)}.sidebar{background:var(--nav);color:#e5efee;padding:32px 19px;position:fixed;inset:0 auto 0 0;width:230px;display:flex;flex-direction:column;z-index:20}.brand{display:flex;align-items:center;gap:11px;padding:0 13px 36px;font-size:23px;font-weight:650;letter-spacing:-.7px}.brandmark{width:36px;height:36px;display:grid;place-items:center;border:1px solid #7bc8b1;border-radius:12px;background:#1a3e40}.brandmark:before{content:"";width:17px;height:17px;border-radius:50%;border:5px solid #9de8d1;box-shadow:inset 0 0 0 2px var(--nav)}.nav-label{text-transform:uppercase;letter-spacing:1.8px;font-size:10px;font-weight:650;color:#829c9e;padding:0 13px;margin:4px 0 14px}.nav{display:flex;flex-direction:column;gap:7px}.nav button{display:flex;align-items:center;gap:13px;border-radius:10px;padding:13px;background:transparent;color:#a8bfc1;text-align:left;font-weight:550;transition:.15s}.nav button:hover{background:#ffffff09;color:#fff}.nav button.active{background:#2c494b;color:#d4f7e9}.nav .badge{margin-left:auto;background:#ffffff16;padding:2px 7px;border-radius:6px;min-width:24px;text-align:center;font-size:11px}.nav-divider{height:1px;background:#ffffff12;margin:24px 12px}.side-foot{margin-top:auto;padding:26px 13px 0;color:#9eb4b6;font-size:12px;line-height:1.7}.privacy{display:flex;align-items:center;gap:8px;color:#c0ddd5;font-weight:600;margin-bottom:8px}.side-foot small{display:block;color:#729092;margin-top:18px;font-size:11px}.main{grid-column:2;padding:27px 38px 35px;min-width:0;max-width:1800px;width:100%;margin:auto}.topbar{display:flex;justify-content:space-between;align-items:center;gap:15px;margin-bottom:35px}.crumb-app{display:flex;align-items:center;gap:9px;color:var(--muted);font-size:12px}.crumb-app strong{font-weight:550;color:var(--ink)}.status{display:inline-flex;align-items:center;gap:7px;font-size:11px;background:#edf2ed;color:#5f7470;padding:7px 10px;border:1px solid var(--line);border-radius:20px;white-space:nowrap}.status.live{background:#e2f5eb;border-color:#c8e8d8;color:#27765a}.status:before{content:"";height:6px;width:6px;border-radius:50%;background:#a6b0a7}.status.live:before{background:#3c9c6f}.title-row{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin-bottom:24px}.eyebrow{font-size:10px;letter-spacing:1.9px;text-transform:uppercase;font-weight:700;color:var(--green);margin-bottom:9px}h1{font-size:32px;line-height:1.15;letter-spacing:-1.1px;font-weight:650;margin:0 0 10px}h2{font-size:17px;letter-spacing:-.3px;font-weight:650;margin:0}h3{font-size:14px;margin:0}.subtitle{color:var(--muted);line-height:1.6;margin:0;max-width:780px}.header-actions{display:flex;align-items:center;gap:8px;padding-top:15px}.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;padding:10px 14px;border:1px solid var(--line);background:#fff;border-radius:9px;font-size:12px;font-weight:600;white-space:nowrap}.btn:hover{border-color:#aabfba;background:#f8fcf9}.btn.primary{background:var(--green);color:white;border-color:var(--green)}.btn.primary:hover{background:#096a59}.btn.small{padding:7px 10px;font-size:11px}.btn .icon{width:16px;height:16px}.notice{display:flex;align-items:flex-start;gap:10px;padding:12px 15px;border:1px solid #e8d7b8;border-radius:11px;background:#fff8e9;color:#866329;font-size:12px;line-height:1.6;margin-bottom:20px}.notice.info{background:#eaf3f0;color:#42675c;border-color:#d4e5dd}.notice .icon{margin-top:1px;width:17px;height:17px}.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:15px;margin-bottom:23px}.stat{padding:22px;border:1px solid var(--line);border-radius:var(--radius);background:var(--white);box-shadow:var(--shadow);position:relative;min-width:0}.stat:first-child{background:#e5f2eb;border-color:#d2e6d9}.stat-top{display:flex;justify-content:space-between;gap:10px;align-items:center;font-size:11px;color:#60756e;font-weight:550}.stat-top .icon{width:18px;height:18px;color:#7a9389}.stat-value{font-size:29px;font-weight:650;letter-spacing:-1px;margin:12px 0 7px;line-height:1.1}.stat-value span{font-size:15px;font-weight:500;letter-spacing:0;color:#61756d;margin-left:4px}.stat-note{font-size:11px;color:var(--muted);line-height:1.5}.grid-main{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(280px,1fr);gap:20px;margin-bottom:20px}.card{background:var(--white);border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);min-width:0;overflow:hidden}.card-head{display:flex;justify-content:space-between;align-items:center;gap:15px;padding:21px 23px 16px}.card-sub{font-size:11px;color:var(--muted);margin:7px 0 0;line-height:1.5}.text-btn{background:transparent;padding:4px 0;color:var(--green);font-size:11px;font-weight:650;display:inline-flex;gap:5px;align-items:center;white-space:nowrap}.text-btn:hover{text-decoration:underline}.text-btn .icon{width:14px;height:14px}.map-wrap{padding:0 23px 20px}.map{height:270px;position:relative;border-radius:11px;overflow:hidden;background:#e8efeb}.tile{position:absolute;border:2px solid white;padding:14px;text-align:left;overflow:hidden;color:white;border-radius:8px;display:flex;flex-direction:column;justify-content:flex-end;transition:filter .15s}.tile:hover{filter:brightness(1.09);z-index:1}.tile-name{font-weight:600;font-size:13px;text-overflow:ellipsis;overflow:hidden;white-space:nowrap;display:block;width:100%}.tile-size{font-size:11px;opacity:.85;margin-top:5px}.tile.tiny{padding:6px}.tile.tiny .tile-name{font-size:10px}.tile.tiny .tile-size{font-size:9px}.map-legend{display:flex;justify-content:space-between;gap:10px;font-size:10px;line-height:1.5;color:var(--muted);padding-top:12px}.drives{padding:0 23px 20px}.drive{padding:16px 0;border-bottom:1px solid #edf0ec}.drive:first-child{padding-top:3px}.drive:last-child{border-bottom:0;padding-bottom:0}.drive-top{display:flex;align-items:center;gap:10px;margin-bottom:12px}.drive-icon{background:#f0f3f0;border:1px solid var(--line);border-radius:9px;padding:8px;color:#71847c}.drive-name{font-size:13px;font-weight:600}.drive-path{font-size:10px;color:var(--muted);margin-top:4px}.drive-percent{margin-left:auto;font-size:15px;font-weight:600}.bar{height:7px;border-radius:10px;background:#edf2ed;overflow:hidden}.bar-fill{height:100%;border-radius:10px;background:var(--green)}.drive-bottom{display:flex;justify-content:space-between;font-size:10px;color:var(--muted);margin-top:9px}.drive-bottom strong{color:var(--ink);font-weight:600}.capacity-note{background:#f6f8f3;border:1px solid #e7ece2;border-radius:9px;padding:11px 12px;color:#7b8477;font-size:10px;line-height:1.6;margin-top:19px}.chart-body{padding:0 23px 21px}.type-row{display:grid;grid-template-columns:10px 92px 1fr 70px;gap:10px;align-items:center;margin:15px 0}.dot{width:7px;height:7px;border-radius:50%}.type-name{font-size:11px;color:#52666a}.type-bar{height:5px;border-radius:10px;background:#f0f3ef;overflow:hidden}.type-bar span{display:block;height:100%;border-radius:10px}.type-size{font-size:11px;text-align:right;font-weight:600}.age-chart{display:grid;grid-template-columns:repeat(5,1fr);align-items:end;gap:13px;height:148px;margin-top:17px}.age-col{display:flex;height:100%;flex-direction:column;justify-content:flex-end;align-items:center;gap:8px}.age-value{font-size:10px;color:#6b8079;white-space:nowrap}.age-bar{width:70%;max-width:50px;border-radius:5px 5px 1px 1px;background:#a0c9b9;min-height:2px;transition:height .3s}.age-label{font-size:10px;color:var(--muted);white-space:nowrap}.chart-foot{font-size:10px;line-height:1.6;color:var(--muted);margin:16px 0 0}.section-head{display:flex;align-items:center;justify-content:space-between;gap:15px;margin:27px 0 15px}.review-banner{display:flex;align-items:center;gap:18px;padding:20px 23px;background:#e7f1eb;border:1px solid #d5e5db;border-radius:14px;margin:0 0 20px}.review-banner .banner-icon{background:#d2e7db;color:#27765f;border-radius:12px;padding:12px}.review-banner h3{margin:0 0 6px}.review-banner p{font-size:11px;line-height:1.6;color:#648071;margin:0}.review-banner .btn{margin-left:auto}.toolbar{background:white;border:1px solid var(--line);border-radius:12px;padding:13px;display:flex;gap:9px;flex-wrap:wrap;margin-bottom:16px}.search-wrap{position:relative;flex:1;min-width:190px}.search-wrap .icon{position:absolute;left:11px;top:11px;width:16px;height:16px;color:#8da19a}.search-wrap input{width:100%;padding:10px 11px 10px 35px;border:1px solid var(--line);border-radius:8px;background:#fafcf9;color:var(--ink);font-size:12px}.filter{border:1px solid var(--line);border-radius:8px;background:white;padding:8px 26px 8px 10px;font-size:11px;max-width:175px;color:#5a716a}.table-card{background:white;border:1px solid var(--line);border-radius:var(--radius);overflow:hidden}.table-top{display:flex;align-items:center;justify-content:space-between;gap:15px;padding:16px 18px;font-size:11px;color:var(--muted);border-bottom:1px solid var(--line)}.table-top strong{color:var(--ink)}.table-scroll{overflow:auto}table{width:100%;border-collapse:collapse;white-space:nowrap}th{background:#f9fbf7;color:#76877f;font-size:10px;text-transform:uppercase;letter-spacing:.7px;font-weight:600;text-align:left;padding:13px 13px;border-bottom:1px solid var(--line)}th.sortable{padding:0}th.sortable button{padding:13px;width:100%;text-align:left;background:transparent;text-transform:uppercase;font-size:10px;letter-spacing:.7px;font-weight:600;color:inherit}th.sortable button:hover{color:var(--green)}th.check,td.check{width:41px;padding-left:17px;padding-right:4px}td{padding:13px;border-bottom:1px solid #edf1ec;font-size:12px;vertical-align:middle}tbody tr:last-child td{border-bottom:none}tbody tr:hover{background:#f9fcf8}tbody tr.selected{background:#f0f8f1}.item-name-cell{min-width:250px;max-width:420px}.item-line{display:flex;align-items:center;gap:10px}.item-icon{color:#8ba19a;background:#eff4ed;padding:7px;border-radius:8px;flex-shrink:0}.item-icon.folder{background:#e6f1e8;color:#5e9777}.item-icon .icon{width:17px;height:17px}.name-btn{background:transparent;padding:0;display:block;text-align:left;font-weight:550;color:#294841;max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.name-btn:hover{color:#087b65;text-decoration:underline}.item-path{font-size:10px;color:#8b9b93;max-width:320px;overflow:hidden;text-overflow:ellipsis;margin-top:5px}.item-badges{display:inline-flex;gap:4px;margin-left:5px}.tag{display:inline-block;font-size:9px;padding:3px 6px;border-radius:5px;background:#edf4ed;color:#688273;font-weight:500;white-space:nowrap}.tag.warn{background:#fff2dc;color:#9b772f}.tag.cloud{background:#edf5fa;color:#638ba4}.tag.grey{background:#f0f2f0;color:#7c8b82}.size-main{font-weight:600;font-variant-numeric:tabular-nums}.size-sub{font-size:9px;color:#91a096;margin-top:5px}.date-cell{color:#7b8a80;font-size:11px;font-variant-numeric:tabular-nums}.row-actions{display:flex;gap:5px;align-items:center}.icon-btn{display:inline-flex;align-items:center;justify-content:center;width:30px;height:30px;border-radius:7px;background:transparent;border:1px solid transparent;color:#7a9188}.icon-btn:hover{background:#eaf4ec;border-color:#dbe8dd;color:var(--green)}.icon-btn .icon{width:16px;height:16px}input[type=checkbox]{accent-color:var(--green);width:14px;height:14px;cursor:pointer}.pagination{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:14px 18px;border-top:1px solid var(--line);font-size:11px;color:var(--muted)}.pagination .page-buttons{display:flex;gap:7px;align-items:center}.breadcrumbs{display:flex;align-items:center;gap:4px;flex-wrap:wrap;font-size:11px;margin-bottom:16px}.breadcrumbs button{background:transparent;padding:6px 8px;border-radius:7px;color:var(--green);font-weight:550}.breadcrumbs button:hover{background:#e4efe6}.breadcrumbs span{color:#8fa198}.folder-summary{display:flex;align-items:center;gap:13px;flex-wrap:wrap;margin-bottom:17px;color:var(--muted);font-size:11px}.folder-summary strong{font-size:17px;color:var(--ink);font-weight:600}.folder-summary .sep{height:15px;width:1px;background:var(--line)}.empty{text-align:center;padding:56px 25px;color:var(--muted);line-height:1.7;font-size:12px}.empty .icon{margin:0 auto 14px;width:35px;height:35px;color:#a5bab0}.empty strong{display:block;color:#4f6c5e;font-size:15px;margin-bottom:7px}.footer{display:flex;justify-content:space-between;gap:20px;margin-top:24px;padding-top:18px;color:#8b9c91;font-size:10px;line-height:1.6}.footer button{background:transparent;color:#7a9285;padding:0;font-size:10px}.footer button:hover{text-decoration:underline}.modal-backdrop{position:fixed;inset:0;background:#0d252c52;z-index:45;display:flex;justify-content:flex-end;backdrop-filter:blur(2px)}.drawer{background:#fff;width:470px;max-width:100%;height:100%;padding:30px;overflow:auto;box-shadow:-10px 0 40px #173a2520}.drawer-top{display:flex;align-items:flex-start;gap:15px;justify-content:space-between;margin-bottom:24px}.drawer h2{overflow-wrap:anywhere;line-height:1.4}.drawer .detail-path{font:11px/1.7 Consolas,monospace;color:#698074;word-break:break-all;background:#f5f8f2;border:1px solid var(--line);padding:13px;border-radius:9px}.details{margin:24px 0}.details dt{color:#7a8e80;font-size:11px;margin-top:19px}.details dd{margin:5px 0 0;font-size:13px;line-height:1.6;overflow-wrap:anywhere}.drawer .action-group{display:flex;gap:8px;flex-wrap:wrap;margin:20px 0}.help-modal{margin:auto;max-height:90vh;height:auto;width:650px;border-radius:18px;line-height:1.8}.help-modal h3{margin:22px 0 7px}.help-modal p,.help-modal li{font-size:12px;color:#5e7668}.help-modal ul{padding-left:20px}.toast{position:fixed;bottom:25px;left:calc(50% + 115px);transform:translateX(-50%);z-index:60;background:#183c32;color:#e3f7ea;padding:13px 20px;box-shadow:0 8px 30px #153d3029;border-radius:10px;font-size:12px;max-width:calc(100vw - 40px);line-height:1.5}.issue-table td{white-space:normal;overflow-wrap:anywhere}.issue-table td:first-child{font-family:Consolas,monospace;font-size:11px;width:50%}.muted{color:var(--muted)}.mobile-brand{display:none}.warning-count{color:#a67a36}.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap}.selection-count{font-variant-numeric:tabular-nums}[hidden]{display:none!important}.loading{padding:100px 20px;text-align:center;color:#688275}
@media(min-width:1500px){.main{padding:32px 55px}.map{height:305px}.stat-value{font-size:33px}}
@media(max-width:1150px){.sidebar{width:195px;padding:29px 12px}.shell{grid-template-columns:195px 1fr}.brand{font-size:21px;gap:8px;padding-left:10px}.main{padding:25px}.stats{gap:10px}.stat{padding:17px}.stat-value{font-size:25px}.grid-main{grid-template-columns:minmax(0,1.3fr) minmax(260px,1fr)}.toast{left:calc(50% + 97px)}.header-actions{padding-top:9px}.type-row{grid-template-columns:8px 75px 1fr 65px;gap:7px}}
@media(max-width:900px){.sidebar{width:77px;padding:26px 10px}.shell{grid-template-columns:77px 1fr}.brand{padding:0 10px 25px}.brand>span:last-child,.nav-label,.nav button>span,.side-foot,.nav .badge{display:none}.nav button{justify-content:center;padding:14px 10px}.nav-divider{margin:20px 8px}.main{padding:24px}.stats{grid-template-columns:repeat(2,1fr)}.grid-main{grid-template-columns:1fr}.topbar{margin-bottom:27px}.toast{left:calc(50% + 38px)}.map{height:270px}.title-row{flex-wrap:wrap}.header-actions{padding-top:0}.drives{display:grid;gap:18px;grid-template-columns:repeat(auto-fit,minmax(220px,1fr))}.drive{border:0;padding:0}.capacity-note{grid-column:1/-1;margin-top:0}.age-chart{height:160px}}
@media(max-width:580px){.sidebar{position:static;width:auto;grid-column:1;padding:13px 13px 10px;display:block}.shell{display:block}.brand{display:none}.nav{flex-direction:row;gap:4px;justify-content:space-around}.nav button{padding:10px;flex:1}.nav button .icon{width:20px;height:20px}.nav-divider,.secondary-nav{display:none}.main{padding:20px 15px}.topbar{margin-bottom:24px;font-size:10px}.crumb-app{font-size:10px;gap:5px}.crumb-app .icon{width:15px}.status{font-size:9px;padding:6px 8px}h1{font-size:28px}.subtitle{font-size:12px}.stats{gap:10px}.stat{padding:17px 14px}.stat-value{font-size:24px}.stat-note{font-size:10px}.stat-top{font-size:10px}.stat-top .icon{display:none}.map{height:245px}.card-head{padding:18px}.map-wrap,.chart-body,.drives{padding-left:18px;padding-right:18px}.review-banner{padding:16px;flex-wrap:wrap;gap:12px}.review-banner .banner-icon{display:none}.review-banner .btn{margin-left:0}.toolbar{gap:8px}.search-wrap{flex-basis:100%}.filter{flex:1;max-width:none;min-width:0;font-size:10px;padding-left:7px}.footer{flex-direction:column;gap:8px}.toast{left:50%;bottom:16px;width:max-content;max-width:90vw}.header-actions .btn{font-size:11px}.title-row{gap:10px}.drawer{padding:23px}.help-modal{margin:15px;max-height:95vh}.pagination{padding:13px;font-size:10px}.table-top{font-size:10px}.folder-summary{gap:8px}}
@media print{.sidebar,.topbar,.header-actions,.toolbar,.row-actions,.footer,.modal-backdrop,.toast,.nav{display:none!important}.shell{display:block}.main{padding:0}.card,.stat{break-inside:avoid;box-shadow:none}.stats{grid-template-columns:repeat(4,1fr)}.grid-main{grid-template-columns:1.4fr 1fr}body{background:white}.tile,.bar-fill,.age-bar{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
.query-status{min-height:21px;font-size:11px;color:var(--muted);padding:0 3px 8px;display:flex;align-items:center;gap:7px}.query-status.busy:before{content:"";width:10px;height:10px;border:2px solid #d5e5db;border-top-color:var(--green);border-radius:50%;animation:spin .75s linear infinite}.query-error{padding:24px;line-height:1.7}.query-error h3{margin:0 0 7px}.query-error p{margin:0 0 14px;font-size:12px;color:var(--muted)}.launch-card{max-width:760px;margin:40px auto;padding:34px;text-align:left}.launch-card .launch-icon{display:inline-flex;padding:15px;background:var(--mint);color:var(--green);border-radius:15px;margin-bottom:20px}.launch-card h2{font-size:23px;margin:0 0 13px}.launch-card p,.launch-card li{font-size:13px;line-height:1.8;color:var(--muted)}.launch-card ol{padding-left:20px}.launch-card code{background:#edf3ee;color:#2d5a48;padding:3px 6px;border-radius:4px;font-size:12px}.selection-pending{color:var(--muted);font-size:12px;font-weight:500}.pagination button[disabled]{pointer-events:none}@keyframes spin{to{transform:rotate(360deg)}}@media(prefers-reduced-motion:reduce){.query-status.busy:before{animation:none}}
</style>
</head>
<body>
<svg xmlns="http://www.w3.org/2000/svg" style="display:none" aria-hidden="true"><defs>
<symbol id="i-grid" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></symbol>
<symbol id="i-folder" viewBox="0 0 24 24"><path d="M3 7V5a2 2 0 0 1 2-2h5l3 3h6a2 2 0 0 1 2 2v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/><path d="M3 9h18"/></symbol>
<symbol id="i-file" viewBox="0 0 24 24"><path d="M13 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V10Z"/><path d="M13 3v7h7M8 14h8M8 17h5"/></symbol>
<symbol id="i-chart" viewBox="0 0 24 24"><path d="M4 20h17M7 16V9M12 16V4M17 16v-4"/></symbol>
<symbol id="i-spark" viewBox="0 0 24 24"><path d="m12 3 2.5 6.5L21 12l-6.5 2.5L12 21l-2.5-6.5L3 12l6.5-2.5L12 3ZM20 2v4M18 4h4"/></symbol>
<symbol id="i-check" viewBox="0 0 24 24"><path d="m8 12 3 3 5-6"/><rect x="3" y="3" width="18" height="18" rx="4"/></symbol>
<symbol id="i-info" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7h.01"/></symbol>
<symbol id="i-drive" viewBox="0 0 24 24"><path d="m5 4-2 11v4a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-4L19 4Z"/><path d="M3 15h18M16 18h2M6 18h.01"/></symbol>
<symbol id="i-clock" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></symbol>
<symbol id="i-search" viewBox="0 0 24 24"><circle cx="10" cy="10" r="6.5"/><path d="m15 15 5 5"/></symbol>
<symbol id="i-arrow" viewBox="0 0 24 24"><path d="M4 12h16m-6-6 6 6-6 6"/></symbol>
<symbol id="i-external" viewBox="0 0 24 24"><path d="M14 3h7v7m0-7L10 14M10 4H5a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h13a2 2 0 0 0 2-2v-5"/></symbol>
<symbol id="i-copy" viewBox="0 0 24 24"><rect x="8" y="8" width="13" height="13" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/></symbol>
<symbol id="i-download" viewBox="0 0 24 24"><path d="M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4"/></symbol>
<symbol id="i-shield" viewBox="0 0 24 24"><path d="m12 3 8 3v6c0 5-8 9-8 9s-8-4-8-9V6Z"/><path d="m8 12 3 3 5-6"/></symbol>
<symbol id="i-close" viewBox="0 0 24 24"><path d="m6 6 12 12M6 18 18 6"/></symbol>
<symbol id="i-up" viewBox="0 0 24 24"><path d="M12 20V4m-6 6 6-6 6 6"/></symbol>
<symbol id="i-monitor" viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="13" rx="2"/><path d="M8 21h8M12 16v5"/></symbol>
</defs></svg>
<div class="shell">
  <aside class="sidebar" aria-label="Main navigation">
    <div class="brand"><span class="brandmark" aria-hidden="true"></span><span>Disk Lens<span style="color:#83b7a3">.</span></span></div>
    <div class="nav-label">Your workspace</div>
    <nav class="nav" id="nav">
      <button data-view="overview" class="active" title="Overview"><svg class="icon"><use href="#i-grid"/></svg><span>Overview</span></button>
      <button data-view="browse" title="Browse folders"><svg class="icon"><use href="#i-folder"/></svg><span>Browse folders</span></button>
      <button data-view="largest" title="Largest files"><svg class="icon"><use href="#i-chart"/></svg><span>Largest files</span></button>
      <button data-view="review" title="Worth a look"><svg class="icon"><use href="#i-spark"/></svg><span>Worth a look</span><span class="badge" id="candidate-count">0</span></button>
      <button data-view="selected" title="Your review list"><svg class="icon"><use href="#i-check"/></svg><span>Your review list</span><span class="badge selection-count">0</span></button>
    </nav>
    <div class="nav-divider"></div>
    <nav class="nav secondary-nav"><button data-view="issues"><svg class="icon"><use href="#i-info"/></svg><span>Scan details</span><span class="badge" id="issues-count">0</span></button></nav>
    <div class="side-foot"><div class="privacy"><svg class="icon" style="width:16px;height:16px"><use href="#i-shield"/></svg>On your computer</div>Your files stay local.<br>You decide what goes.<small>Disk Lens / v1.1.0</small></div>
  </aside>
  <main class="main" id="main">
    <div class="topbar"><div class="crumb-app"><svg class="icon" style="width:17px;height:17px"><use href="#i-monitor"/></svg><strong id="computer-name">Your computer</strong><span style="color:#b4c0b9">/</span><span>Storage report</span></div><span class="status" id="viewer-status" title="Explorer buttons need the running local viewer">Saved report</span></div>
    <header class="title-row"><div><div class="eyebrow" id="eyebrow">A little clarity. A lot of space.</div><h1 id="page-title">Make room for what matters.</h1><p class="subtitle" id="page-subtitle">See what is taking up space, find forgotten files, and build your own review list.</p></div><div class="header-actions"><button class="btn" id="help-button"><svg class="icon"><use href="#i-info"/></svg>How to read this</button><button class="btn primary" id="export-button"><svg class="icon"><use href="#i-download"/></svg>Export review list</button></div></header>
    <div id="alerts"></div>
    <div id="content"><div class="loading">Preparing your storage report…</div></div>
    <footer class="footer"><span id="snapshot-label"></span><span><button id="details-link">Scan details</button><span> · </span><button id="footer-help">About these numbers</button><span> · Metadata snapshot</span></span></footer>
  </main>
</div>
<div id="overlay-root"></div><div class="toast" id="toast" role="status" hidden></div>
<!-- Disk Lens 1.1: inventory data is requested in bounded pages from the local viewer. -->
<script>
'use strict';
(function () {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const h = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const icon = name => '<svg class="icon" aria-hidden="true"><use href="#i-' + name + '"/></svg>';
  const MAX_CACHED_NODES = 300, MAX_SELECTION = 10000, PAGE_SIZE = 75;
  const colors = ['#267c69','#73a58e','#335d6c','#b6cba3','#77a9b0','#a2b9b3','#c1ac89','#698678','#809caa','#b4c3b4'];
  const nodeCache = new Map(), selected = new Set();
  const state = {ready:false, view:'overview', folder:-1, search:'', min:0, days:0, type:'all', sort:'size', direction:-1, page:0, perPage:PAGE_SIZE, pageItems:[], token:null, live:false, busy:false, drawer:-1, selectionPending:false, selectionError:false};
  let summary = null, S = {}, M = {}, roots = [], snapshot = Date.now();
  let selection = {count:0, selectedCount:0, logicalBytes:0, allocatedBytes:0, unknownAllocated:0};
  let queryController = null, queryVersion = 0, selectionController = null, selectionVersion = 0, detailController = null, detailVersion = 0;
  let toastTimer, debounceTimer, selectionTimer, previousFocus = null, exporting = false;

  function number(v) { return Number(v) || 0; }
  function count(v) { return number(v).toLocaleString(); }
  function size(v, parts = false) {
    if (v == null || v < 0) return parts ? ['Unknown',''] : 'Unknown';
    v = number(v); const units = ['B','KiB','MiB','GiB','TiB','PiB']; let u = 0;
    while (v >= 1024 && u < units.length - 1) { v /= 1024; u++; }
    const value = v.toLocaleString(undefined, {maximumFractionDigits:u === 0 ? 0 : v >= 100 ? 0 : v >= 10 ? 1 : 2});
    return parts ? [value, units[u]] : value + ' ' + units[u];
  }
  function date(v, full = false) {
    const t = Date.parse(v);
    return Number.isFinite(t) ? new Date(t).toLocaleString(undefined, full ? {year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'} : {year:'numeric',month:'short',day:'numeric'}) : '—';
  }
  function latest(n) { return n.kind === 'folder' ? n.newest : n.modified; }
  function protectedNode(n) {
    return !!(number(n.flags) & 1) || /^[A-Za-z]:\\(?:Windows|Program Files(?: \(x86\))?|ProgramData|\$Recycle\.Bin|System Volume Information)(?:\\|$)/i.test(n.path || '') || /\\AppData\\/i.test(n.path || '');
  }
  function cacheNode(n) {
    if (!n || !Number.isInteger(n.id) || n.id < 0) return n;
    nodeCache.delete(n.id);
    while (nodeCache.size >= MAX_CACHED_NODES) nodeCache.delete(nodeCache.keys().next().value);
    nodeCache.set(n.id, n);
    return n;
  }
  function cacheNodes(list) { for (const n of list || []) cacheNode(n); }
  async function getNode(id, signal) {
    if (nodeCache.has(id)) { const n = nodeCache.get(id); cacheNode(n); return n; }
    const result = await api('/api/node?id=' + encodeURIComponent(id), {signal});
    const n = result.node || result;
    if (!n || n.id !== id) throw new Error('This item could not be found in the report.');
    return cacheNode(n);
  }
  function toast(message) {
    clearTimeout(toastTimer); $('#toast').textContent = message; $('#toast').hidden = false;
    toastTimer = setTimeout(() => { $('#toast').hidden = true; }, 5000);
  }
  async function api(url, options = {}) {
    const headers = {'Accept':'application/json'};
    if (state.token) headers['X-DiskLens-Token'] = state.token;
    const request = {method:options.body === undefined ? 'GET' : 'POST', headers, cache:'no-store', credentials:'same-origin', signal:options.signal};
    if (options.body !== undefined) { headers['Content-Type'] = 'application/json'; request.body = JSON.stringify(options.body); }
    let response;
    try { response = await fetch(url, request); }
    catch (e) { if (e.name === 'AbortError') throw e; throw new Error('The local viewer is not responding. Keep its PowerShell window open, or restart Open-Last-Report.cmd.'); }
    if (!response.ok) {
      let message = 'The viewer could not complete this request (HTTP ' + response.status + ').';
      try { const body = await response.json(); message = body.message || body.error || message; } catch (_) {}
      throw new Error(message);
    }
    if (options.noContent || response.status === 204) return null;
    return options.blob ? response.blob() : response.json();
  }
  function cancelQuery() {
    queryVersion++; if (queryController) queryController.abort(); queryController = null;
    state.busy = false;
  }
  function busy(message) {
    state.busy = true;
    const status = $('#query-status');
    if (status) { status.textContent = message || 'Loading this page…'; status.classList.add('busy'); }
    const results = $('#results');
    if (results) { results.setAttribute('aria-busy','true'); $$('button,input', results).forEach(b => { b.disabled = true; }); }
  }
  function finishBusy() {
    state.busy = false;
    const status = $('#query-status'); if (status) { status.textContent = ''; status.classList.remove('busy'); }
    const results = $('#results'); if (results) results.setAttribute('aria-busy','false');
  }
  function requestError(error) {
    state.pageItems = []; finishBusy();
    const results = $('#results'); if (!results) return;
    results.innerHTML = '<div class="card query-error" role="alert"><h3>This page could not be loaded.</h3><p>' + h(error.message || 'Please try again.') + '</p><button class="btn" id="retry-query">Try again</button></div>';
  }
  function alerts() {
    const a = [];
    if (M.demo) a.push('<div class="notice info">' + icon('info') + '<span><strong>Example report.</strong> These are fictional files. Run the script on your PC to see your own storage.</span></div>');
    if (S.cancelled || S.truncated || S.fatalError) a.push('<div class="notice">' + icon('info') + '<span><strong>Partial scan.</strong> ' + h(S.cancelled ? 'The scan was stopped.' : S.truncated ? 'The item limit was reached.' : 'The scan ended with an error.') + ' Sizes cover only the items collected. Open Scan details for more information.</span></div>');
    else if (S.issuesTotal > 0) a.push('<div class="notice">' + icon('info') + '<span><strong>' + count(S.issuesTotal) + ' scan notices.</strong> Some paths or metadata could not be read, or were skipped. Folder totals may be incomplete. <button class="text-btn" data-view="issues">View details →</button></span></div>');
    $('#alerts').innerHTML = a.join('');
  }
  function setView(view, folder) {
    if (!state.ready) return;
    clearTimeout(debounceTimer); cancelQuery();
    state.view = view; if (folder !== undefined) state.folder = folder;
    state.page = 0; state.search = ''; state.min = 0; state.days = 0; state.type = 'all'; state.sort = 'size'; state.direction = -1; state.pageItems = [];
    render(); window.scrollTo({top:0, behavior:'auto'});
  }
  function refreshSelection() {
    $$('.selection-count').forEach(e => { e.textContent = count(selected.size); });
    $('#export-button').disabled = !state.ready || !selected.size || exporting;
    $$('[data-select]').forEach(e => { e.checked = selected.has(Number(e.dataset.select)); e.closest('tr')?.classList.toggle('selected', e.checked); });
    const label = $('#selection-summary');
    if (label) label.textContent = state.selectionError ? 'Review totals unavailable. Your ' + count(selected.size) + ' selections are retained.' : state.selectionPending ? 'Updating review totals…' : count(selection.count) + ' non-overlapping items · ' + size(selection.logicalBytes) + ' logical' + (S.allocationMeasured ? ' · ' + size(selection.allocatedBytes) + ' known on disk' + (selection.unknownAllocated ? ' · ' + count(selection.unknownAllocated) + ' files with unknown allocation' : '') : '');
    const card = $('#review-size');
    if (card) { const p = size(selection.logicalBytes, true); card.innerHTML = state.selectionError ? '<span class="selection-pending">Unavailable</span>' : state.selectionPending ? '<span class="selection-pending">Updating…</span>' : h(p[0]) + '<span>' + h(p[1]) + '</span>'; }
    const box = $('#select-page');
    if (box) { const checked = state.pageItems.filter(n => selected.has(n.id)).length; box.checked = state.pageItems.length > 0 && checked === state.pageItems.length; box.indeterminate = checked > 0 && checked < state.pageItems.length; }
  }
  function selectionChanged() {
    selectionVersion++; state.selectionError = false; if (selectionController) selectionController.abort();
    clearTimeout(selectionTimer);
    if (!selected.size) {
      selection = {count:0,selectedCount:0,logicalBytes:0,allocatedBytes:0,unknownAllocated:0}; state.selectionPending = false;
      refreshSelection(); if (state.view === 'selected') { state.page = 0; requestItems(); } return;
    }
    state.selectionPending = true; refreshSelection();
    selectionTimer = setTimeout(() => { syncSelection(); if (state.view === 'selected') requestItems(); }, 120);
  }
  async function syncSelection() {
    const version = selectionVersion, controller = new AbortController(); selectionController = controller;
    try {
      const result = await api('/api/selection', {body:{ids:Array.from(selected)}, signal:controller.signal});
      if (version !== selectionVersion) return;
      selection = result.selection || result; state.selectionPending = false; state.selectionError = false; refreshSelection();
    } catch (e) {
      if (e.name === 'AbortError' || version !== selectionVersion) return;
      state.selectionPending = false; state.selectionError = true;
      const label = $('#selection-summary'); if (label) label.textContent = 'Review totals unavailable. Your ' + count(selected.size) + ' selections are retained.';
      const card = $('#review-size'); if (card) card.innerHTML = '<span class="selection-pending">Unavailable</span>';
      toast(e.message);
    }
  }
  function toggleSelection(id, checked) {
    if (checked && !selected.has(id)) {
      if (selected.size >= MAX_SELECTION) { toast('Your review list can hold 10,000 items. Export it before starting another list.'); refreshSelection(); return; }
      selected.add(id);
    } else if (!checked) selected.delete(id);
    selectionChanged();
  }
  function render() {
    const headings = {
      overview:['A little clarity. A lot of space.','Make room for what matters.','See what is taking up space, find forgotten files, and build your own review list.'],
      browse:['Follow the space','Browse your folders.','Open a folder to look inside. Sizes include its scanned descendants.'],
      largest:['The big picture, file by file','Find your largest files.','Sort, filter, and inspect the files that account for the most storage.'],
      review:['A useful place to start','Worth a closer look.','Older large files, downloads, and archives to review. These are suggestions, not a deletion verdict.'],
      selected:['Your decisions, in one place','Your review list.','A shortlist to inspect in Explorer. Nothing is deleted by Disk Lens.'],
      issues:['Know what the scan could see','Your scan, explained.','Coverage, skipped paths, and details that help you interpret the numbers.']
    };
    const hd = headings[state.view]; $('#eyebrow').textContent = hd[0]; $('#page-title').textContent = hd[1]; $('#page-subtitle').textContent = hd[2];
    $$('[data-view]').forEach(b => { b.classList.toggle('active', b.dataset.view === state.view); if (b.closest('nav')) b.setAttribute('aria-current', b.dataset.view === state.view ? 'page' : 'false'); });
    alerts();
    if (state.view === 'overview') renderOverview(); else if (state.view === 'issues') renderIssues(); else renderExplorer();
    refreshSelection();
  }
  function stat(label, value, note, ico, id) {
    const p = size(value, true);
    return '<div class="stat"><div class="stat-top">' + h(label) + icon(ico) + '</div><div class="stat-value"' + (id ? ' id="' + id + '"' : '') + '>' + h(p[0]) + '<span>' + h(p[1]) + '</span></div><div class="stat-note">' + h(note) + '</div></div>';
  }
  function renderOverview() {
    let html = '<section class="stats" aria-label="Scan summary">' + stat('Scanned file size', S.logicalBytes, 'Logical size across ' + count(roots.length) + ' scan roots', 'drive') + '<div class="stat"><div class="stat-top">Files in view' + icon('file') + '</div><div class="stat-value">' + count(S.files) + '</div><div class="stat-note">In ' + count(S.folders) + ' scanned folders</div></div>' + stat('Unchanged for 1+ year', summary.oldBytes, count(summary.oldCount) + ' files · based on modification date', 'clock') + stat('Your review list', selection.logicalBytes, 'Select items as you explore', 'check', 'review-size') + '</section>';
    html += '<section class="grid-main"><div class="card"><div class="card-head"><div><h2>Where your space goes</h2><p class="card-sub">' + (roots.length === 1 ? 'Largest items directly inside your scan root' : 'Your scan roots, sized by their contents') + '</p></div><button class="text-btn" data-view="browse">Explore folders ' + icon('arrow') + '</button></div><div class="map-wrap"><div class="map" id="space-map" aria-label="Proportional storage map"></div><div class="map-legend"><span>Tile area = logical file size</span><span>Click a tile to explore</span></div></div></div><div class="card"><div class="card-head"><div><h2>Your drives</h2><p class="card-sub">Capacity reported by Windows</p></div>' + icon('drive') + '</div><div class="drives">';
    const drives = summary.drives || [];
    if (!drives.length) html += '<div class="empty">Volume capacity is unavailable for these scan roots.</div>';
    for (const d of drives) {
      const total = number(d.total), free = number(d.free), used = number(d.used) || Math.max(0, total - free), pct = total ? Math.min(100, used / total * 100) : 0;
      html += '<div class="drive"><div class="drive-top"><div class="drive-icon">' + icon('drive') + '</div><div><div class="drive-name">' + h(d.label || 'Local disk') + ' <span class="muted">(' + h(d.name) + ')</span></div><div class="drive-path">' + h(d.type || 'Local volume') + ' · ' + size(total) + ' capacity</div></div><div class="drive-percent">' + Math.round(pct) + '<span style="font-size:10px;color:#87968a">%</span></div></div><div class="bar"><div class="bar-fill" style="width:' + pct + '%;background:' + (pct > 90 ? '#c2974e' : '#41866c') + '"></div></div><div class="drive-bottom"><span><strong>' + size(used) + '</strong> used</span><span>' + size(free) + ' free</span></div></div>';
    }
    html += '<div class="capacity-note">Drive usage includes system data and unscanned files. It will differ from the logical sizes shown in this report.</div></div></div></section>';
    html += '<section class="grid-main"><div class="card"><div class="card-head"><div><h2>A mix of files</h2><p class="card-sub">Distribution by file category</p></div><span class="tag grey">Logical size</span></div><div class="chart-body">';
    let types = (summary.typeStats || []).map(x => [x.name, number(x.bytes)]).sort((a,b) => b[1] - a[1]);
    if (types.length > 6) types = [...types.slice(0,5), ['Remaining categories', types.slice(5).reduce((a,b) => a + b[1], 0)]];
    const max = types.length ? types[0][1] : 0;
    for (let i = 0; i < types.length; i++) {
      const [name, value] = types[i];
      html += '<div class="type-row"><span class="dot" style="background:' + colors[i] + '"></span><span class="type-name">' + h(name) + '</span><div class="type-bar"><span style="width:' + (max ? 100 * value / max : 0) + '%;background:' + colors[i] + '"></span></div><span class="type-size">' + size(value) + '</span></div>';
    }
    if (!types.length) html += '<div class="empty">No files were recorded.</div>';
    html += '</div></div><div class="card"><div class="card-head"><div><h2>When did things change?</h2><p class="card-sub">Size grouped by last modification</p></div>' + icon('clock') + '</div><div class="chart-body"><div class="age-chart">';
    const ages = (summary.ageBuckets || [0,0,0,0,0]).slice(0,5), maxAge = Math.max(...ages, 1), labels = ['< 30 days','1–6 mo','6–12 mo','1–3 yr','3+ yr'];
    ages.forEach((value,i) => { html += '<div class="age-col"><span class="age-value">' + size(value) + '</span><div class="age-bar" style="height:' + Math.max(2,value / maxAge * 100) + 'px;background:' + ['#d0e3d2','#aacdb9','#85b29b','#5b927b','#356e5d'][i] + '"></div><span class="age-label">' + labels[i] + '</span></div>'; });
    html += '</div><p class="chart-foot">Older does not mean unused. Last-access dates can be disabled or delayed by Windows.' + (summary.unknownDateBytes ? ' ' + size(summary.unknownDateBytes) + ' has no modification date.' : '') + '</p></div></div></section>';
    html += '<div class="review-banner"><div class="banner-icon">' + icon('spark') + '</div><div><h3>' + count(summary.candidateCount) + ' files worth a closer look</h3><p>Start with older downloads, archives, and large files. Add what interests you to your review list.</p></div><button class="btn" data-view="review">Take a look ' + icon('arrow') + '</button></div>';
    html += '<div class="section-head"><h2>A few of your largest files</h2><button class="text-btn" data-view="largest">See all files ' + icon('arrow') + '</button></div><div class="table-card"><div class="table-scroll">' + table((summary.topFiles || []).slice(0,6), false) + '</div></div>';
    $('#content').innerHTML = html; drawMap();
  }
  function drawMap() {
    const el = $('#space-map'); if (!el || !summary) return;
    const items = (summary.mapNodes || []).slice(0,9).filter(n => number(n.size) > 0);
    if (!items.length) { el.innerHTML = '<div class="empty">' + icon('folder') + 'No measurable file sizes in this snapshot.</div>'; return; }
    let tiles = '';
    function split(list, x, y, w, height) {
      if (list.length === 1) {
        const n = list[0], i = items.indexOf(n), tiny = w < 22 || height < 30;
        tiles += '<button class="tile' + (tiny ? ' tiny' : '') + '" data-map="' + n.id + '" title="' + h(n.name + ' · ' + size(n.size)) + '" style="left:' + x + '%;top:' + y + '%;width:' + w + '%;height:' + height + '%;background:' + colors[i] + ';color:' + ([3,5,6].includes(i) ? '#193b32' : '#fff') + '"><span class="tile-name">' + h(n.name) + '</span><span class="tile-size">' + size(n.size) + '</span></button>'; return;
      }
      const sum = list.reduce((a,n) => a + number(n.size), 0); let run = 0, k = 1;
      for (let i = 0; i < list.length - 1; i++) { run += number(list[i].size); k = i + 1; if (run >= sum * .5) break; }
      const r = run / sum;
      if (w * el.clientWidth >= height * el.clientHeight) { split(list.slice(0,k),x,y,w*r,height); split(list.slice(k),x+w*r,y,w*(1-r),height); }
      else { split(list.slice(0,k),x,y,w,height*r); split(list.slice(k),x,y+height*r,w,height*(1-r)); }
    }
    split(items,0,0,100,100); el.innerHTML = tiles;
  }
  function badges(n) {
    let out = ''; if (protectedNode(n)) out += '<span class="tag warn">System / app</span>';
    if (number(n.flags) & 4) out += '<span class="tag cloud">Cloud / offline</span>'; else if (number(n.flags) & 2) out += '<span class="tag grey">Link / reparse</span>';
    if (number(n.flags) & 8) out += '<span class="tag warn">Partial</span>'; return out;
  }
  function table(items, headers = true) {
    let html = '<table><thead><tr><th class="check">' + (headers ? '<input type="checkbox" id="select-page" aria-label="Select all items on this page">' : '') + '</th>';
    for (const [key,label] of [['name','Name'],['size','Logical size'],['allocated','Known on disk'],['modified','Latest change'],['accessed','Last access']]) {
      if (key === 'allocated' && !S.allocationMeasured) continue;
      html += '<th class="' + (headers ? 'sortable' : '') + '">' + (headers ? '<button data-sort="' + key + '">' + label + (state.sort === key ? state.direction === -1 ? ' ↓' : ' ↑' : '') + '</button>' : label) + '</th>';
    }
    html += '<th>Actions</th></tr></thead><tbody>';
    if (!items.length) html += '<tr><td colspan="' + (S.allocationMeasured ? 7 : 6) + '"><div class="empty">' + icon('search') + '<strong>No items to show.</strong>' + (state.view === 'selected' ? 'Select files or folders in the other views to start your review list.' : 'Try a broader filter or open another folder.') + '</div></td></tr>';
    for (const n of items) {
      const id = n.id;
      html += '<tr data-row="' + id + '"' + (selected.has(id) ? ' class="selected"' : '') + '><td class="check"><input type="checkbox" data-select="' + id + '" aria-label="Add ' + h(n.name) + ' to review list"' + (selected.has(id) ? ' checked' : '') + '></td><td class="item-name-cell"><div class="item-line"><span class="item-icon ' + (n.kind === 'folder' ? 'folder' : '') + '">' + icon(n.kind === 'folder' ? 'folder' : 'file') + '</span><div style="min-width:0"><button class="name-btn" data-item="' + id + '" title="' + h(n.path) + '">' + h(n.name || n.path) + '</button><div class="item-path" title="' + h(n.path) + '">' + h(state.view === 'review' ? n.reason || n.path : n.path) + '</div>' + (badges(n) ? '<div style="margin-top:5px">' + badges(n) + '</div>' : '') + '</div></div></td><td><div class="size-main">' + size(n.size) + '</div><div class="size-sub">' + (n.kind === 'folder' ? count(n.files) + ' files' : h(n.extension || 'No extension')) + '</div></td>';
      if (S.allocationMeasured) html += '<td><div class="size-main">' + size(n.allocated) + '</div><div class="size-sub">' + (n.unknownAllocated ? count(n.unknownAllocated) + ' unknown' : 'Known bytes') + '</div></td>';
      html += '<td class="date-cell" title="' + h(date(latest(n),true)) + '">' + h(date(latest(n))) + '</td><td class="date-cell" title="Filesystem timestamp; not a reliable usage history">' + h(date(n.accessed)) + '</td><td><div class="row-actions"><button class="icon-btn" data-reveal="' + id + '" aria-label="Show ' + h(n.name) + ' in Explorer" title="Show in Explorer">' + icon('external') + '</button><button class="icon-btn" data-copy="' + id + '" aria-label="Copy path of ' + h(n.name) + '" title="Copy path">' + icon('copy') + '</button><button class="icon-btn" data-details="' + id + '" aria-label="Details for ' + h(n.name) + '" title="Item details">' + icon('info') + '</button></div></td></tr>';
    }
    return html + '</tbody></table>';
  }
  function toolbar() {
    return '<div class="toolbar"><div class="search-wrap">' + icon('search') + '<label class="sr-only" for="search">Search names and paths in this view</label><input id="search" type="search" placeholder="Search names and paths in this view…" value="' + h(state.search) + '"></div><label class="sr-only" for="min-size">Minimum logical size</label><select class="filter" id="min-size"><option value="0">Any size</option><option value="104857600">100 MiB or more</option><option value="1073741824">1 GiB or more</option><option value="10737418240">10 GiB or more</option></select><label class="sr-only" for="older-than">Modification age</label><select class="filter" id="older-than"><option value="0">Any change date</option><option value="90">Unchanged 90+ days</option><option value="180">Unchanged 180+ days</option><option value="365">Unchanged 1+ year</option><option value="1095">Unchanged 3+ years</option></select><label class="sr-only" for="item-type">Item type</label><select class="filter" id="item-type"><option value="all">All types</option><option value="folder">Folders</option><option value="file">Files</option>' + (summary.groups || []).map(g => '<option value="' + h(g) + '">' + h(g) + '</option>').join('') + '</select><button class="btn small" id="reset-filters" title="Reset filters">Reset</button></div>';
  }
  function renderExplorer() {
    let html = state.view === 'browse' ? '<div id="folder-context"></div>' : '';
    if (state.view === 'selected') html += '<div class="review-banner"><div class="banner-icon">' + icon('check') + '</div><div><h3 id="selection-summary"></h3><p>Parent folders cover their selected descendants in this total. Disk bytes are not a reclaimable-space guarantee.</p></div><button class="btn" id="clear-selection">Clear list</button></div>';
    if (state.view === 'review') html += '<div class="notice info">' + icon('info') + '<span>Suggestions use modification dates and file locations. System/app locations, cloud placeholders, and reparse files are excluded. Review each item before deciding; cloud files may occupy very little local space.</span></div>';
    html += toolbar() + '<div class="query-status" id="query-status" role="status" aria-live="polite"></div><div id="results" aria-busy="true"><div class="card loading">Loading this page…</div></div>';
    $('#content').innerHTML = html; $('#min-size').value = String(state.min); $('#older-than').value = String(state.days); $('#item-type').value = state.type;
    requestItems();
  }
  function renderFolderContext(result) {
    const el = $('#folder-context'); if (!el) return;
    const crumbs = (result.breadcrumbs || []).slice(-100), n = result.folder;
    let html = '<div class="breadcrumbs"><button data-folder="-1">All scan roots</button>' + ((result.breadcrumbs || []).length > 100 ? '<span>/ …</span>' : '') + crumbs.map(c => '<span>/</span><button data-folder="' + c.id + '">' + h(c.name) + '</button>').join('') + '</div>';
    if (n) html += '<div class="folder-summary"><button class="btn small" data-folder="' + n.parent + '">' + icon('up') + 'Up</button><strong>' + size(n.size) + '</strong><span>logical</span><span class="sep"></span><span>' + count(n.files) + ' files</span><span>' + count(n.folders) + ' folders</span><span class="sep"></span><button class="text-btn" data-reveal="' + n.id + '">Show in Explorer ' + icon('external') + '</button><button class="text-btn" data-details="' + n.id + '">Details</button></div>' + (n.error ? '<div class="notice">' + h(n.error) + '</div>' : '');
    el.innerHTML = html;
  }
  async function requestItems() {
    cancelQuery(); const version = queryVersion, controller = new AbortController(), view = state.view, revision = selectionVersion;
    queryController = controller; busy('Loading this page…');
    const query = {view,folder:state.folder,search:state.search,minSize:state.min,olderDays:state.days,type:state.type,sort:state.sort,direction:state.direction === -1 ? 'desc' : 'asc',page:state.page,pageSize:state.perPage};
    try {
      let result;
      if (view === 'selected') result = await api('/api/items', {body:{...query, selected:Array.from(selected)}, signal:controller.signal});
      else result = await api('/api/items?' + new URLSearchParams(query), {signal:controller.signal});
      if (version !== queryVersion || state.view !== view) return;
      if (!Array.isArray(result.items) || result.items.length > PAGE_SIZE) throw new Error('The viewer returned an invalid page. Please reopen the report with Disk Lens 1.1.');
      state.pageItems = result.items; state.page = Math.max(0,number(result.page));
      cacheNodes(result.items); cacheNodes((result.breadcrumbs || []).slice(-100)); cacheNode(result.folder);
      if (view === 'browse') renderFolderContext(result);
      if (view === 'selected' && result.selection && revision === selectionVersion) { selection = result.selection; state.selectionPending = false; state.selectionError = false; }
      renderItemsPage(result); finishBusy(); refreshSelection();
    } catch (e) { if (e.name !== 'AbortError' && version === queryVersion) requestError(e); }
  }
  function pagination(total, page, perPage) {
    const pages = Math.max(1,Math.ceil(total / perPage)), start = page * perPage, end = Math.min(start + perPage,total);
    return '<div class="pagination"><span>' + (total ? count(start + 1) + '–' + count(end) + ' of ' + count(total) : '0 items') + '</span><div class="page-buttons"><button class="btn small" data-page="prev"' + (page === 0 ? ' disabled' : '') + '>Previous</button><span>' + count(page + 1) + ' / ' + count(pages) + '</span><button class="btn small" data-page="next"' + (page >= pages - 1 ? ' disabled' : '') + '>Next</button></div></div>';
  }
  function renderItemsPage(result) {
    const sumLabel = state.view === 'selected' ? 'Review totals above avoid overlap' : '<strong>' + size(result.totalBytes) + '</strong> logical in this view';
    $('#results').innerHTML = '<div class="table-card"><div class="table-top"><span><strong>' + count(result.total) + '</strong> matching items' + (state.view === 'browse' ? ' · direct children only' : '') + '</span><span>' + sumLabel + '</span></div><div class="table-scroll">' + table(state.pageItems) + '</div>' + pagination(number(result.total),state.page,number(result.pageSize) || PAGE_SIZE) + '</div>';
  }
  function renderIssues() {
    let html = '<section class="stats">' + stat('Scanned logical size',S.logicalBytes,count(S.files) + ' files in the snapshot','drive') + '<div class="stat"><div class="stat-top">Coverage notices' + icon('info') + '</div><div class="stat-value">' + count(S.issuesTotal) + '</div><div class="stat-note" id="retained-count">Detailed notices are listed below</div></div><div class="stat"><div class="stat-top">Links not followed' + icon('folder') + '</div><div class="stat-value">' + count(S.skippedLinks) + '</div><div class="stat-note">Junctions and directory symlinks</div></div><div class="stat"><div class="stat-top">Excluded paths' + icon('shield') + '</div><div class="stat-value">' + count(S.excluded) + '</div><div class="stat-note">Includes the current report folder</div></div></section>';
    html += '<div class="card" style="margin-bottom:20px"><div class="card-head"><h2>Snapshot information</h2></div><div style="padding:0 23px 23px"><dl class="details" style="margin:0"><dt>Scan roots</dt><dd>' + (summary.rootNodes || []).map(n => h(n.path)).join('<br>') + '</dd><dt>Started / finished</dt><dd>' + h(date(S.startedUtc,true)) + ' / ' + h(date(S.finishedUtc,true)) + '</dd><dt>Last-access update policy</dt><dd>' + h(M.lastAccessPolicy || 'Not available. Last-access timestamps are advisory.') + '</dd><dt>On-disk measurement</dt><dd>' + (S.allocationMeasured ? 'Enabled · ' + size(S.allocatedBytes) + ' known allocated bytes · ' + count(S.unknownAllocated) + ' files with unknown allocation.' : 'Not enabled. This snapshot reports logical file sizes; rescan without -QuickScan for known allocated bytes.') + '</dd><dt>Scan status</dt><dd>' + h(S.fatalError || (S.cancelled ? 'Stopped by user; partial scan.' : S.truncated ? 'Item limit reached; partial scan.' : S.issuesTotal ? 'Finished with coverage notices.' : 'Finished.')) + '</dd></dl></div></div>';
    html += '<div class="section-head"><h2>Coverage and metadata notices</h2></div><div class="query-status" id="query-status" role="status" aria-live="polite"></div><div id="results" aria-busy="true"><div class="card loading">Loading notices…</div></div>';
    $('#content').innerHTML = html; requestIssues();
  }
  async function requestIssues() {
    cancelQuery(); const version = queryVersion, controller = new AbortController(); queryController = controller; busy('Loading notices…');
    try {
      const result = await api('/api/issues?page=' + state.page + '&pageSize=' + PAGE_SIZE, {signal:controller.signal});
      if (version !== queryVersion || state.view !== 'issues') return;
      if (!Array.isArray(result.items) || result.items.length > PAGE_SIZE) throw new Error('The viewer returned an invalid notices page.');
      const retained = number(result.retained == null ? result.total : result.retained); state.page = Math.max(0,number(result.page));
      $('#retained-count').textContent = count(retained) + ' detailed notices retained';
      $('#results').innerHTML = '<div class="table-card"><div class="table-top"><span><strong>' + count(retained) + '</strong> retained notices</span><span>' + count(result.total) + ' reported in total</span></div><div class="table-scroll"><table class="issue-table"><thead><tr><th>Path</th><th>Reason</th></tr></thead><tbody>' + result.items.map(e => '<tr><td>' + h(e.path) + '</td><td>' + h(e.reason) + '</td></tr>').join('') + '</tbody></table>' + (!result.items.length ? '<div class="empty">No scan notices were retained.</div>' : '') + '</div>' + pagination(retained,state.page,number(result.pageSize) || PAGE_SIZE) + '</div>';
      finishBusy();
    } catch (e) { if (e.name !== 'AbortError' && version === queryVersion) requestError(e); }
  }
  async function copyPath(id) {
    try {
      const n = await getNode(id), text = n.path;
      if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(text);
      else {
        const ta = document.createElement('textarea'); ta.value = text; ta.style.cssText = 'position:fixed;left:-10000px;top:0'; document.body.appendChild(ta); ta.focus(); ta.select(); const ok = document.execCommand('copy'); ta.remove(); if (!ok) throw new Error('Clipboard unavailable');
      }
      toast('Path copied. Paste it into the Explorer address bar.'); return true;
    } catch (_) { showDetails(id); toast('Clipboard is unavailable. Select and copy the path in the details panel.'); return false; }
  }
  async function reveal(id) {
    try { const n = await getNode(id); await api('/api/reveal', {body:{path:n.path}, noContent:true}); toast('Opened the location in Windows Explorer.'); }
    catch (e) { toast(e.message); }
  }
  function modal(html, help = false) {
    if (!$('#modal-backdrop')) previousFocus = document.activeElement;
    $('#overlay-root').innerHTML = '<div class="modal-backdrop" id="modal-backdrop"><section class="drawer' + (help ? ' help-modal' : '') + '" role="dialog" aria-modal="true" aria-labelledby="dialog-title">' + html + '</section></div>';
    $('#overlay-root').querySelector('[data-close]').focus(); document.body.style.overflow = 'hidden';
  }
  function closeModal() {
    detailVersion++; if (detailController) detailController.abort(); state.drawer = -1; $('#overlay-root').innerHTML = ''; document.body.style.overflow = '';
    if (previousFocus && document.contains(previousFocus)) previousFocus.focus();
  }
  async function showDetails(id) {
    const version = ++detailVersion; if (detailController) detailController.abort(); detailController = new AbortController(); state.drawer = id;
    if (!nodeCache.has(id)) modal('<div class="drawer-top"><h2 id="dialog-title">Item details</h2><button class="icon-btn" data-close aria-label="Close details">' + icon('close') + '</button></div><div class="loading">Loading this item…</div>');
    try {
      const n = await getNode(id, detailController.signal); if (version !== detailVersion) return;
      const detail = (label,value) => '<dt>' + h(label) + '</dt><dd>' + h(value) + '</dd>';
      modal('<div class="drawer-top"><div><div class="eyebrow">' + h(n.kind) + ' details</div><h2 id="dialog-title">' + h(n.name) + '</h2></div><button class="icon-btn" data-close aria-label="Close details">' + icon('close') + '</button></div><div>' + badges(n) + '</div><p class="detail-path">' + h(n.path) + '</p><div class="action-group"><button class="btn primary" data-reveal="' + id + '">' + icon('external') + 'Show in Explorer</button><button class="btn" data-copy="' + id + '">' + icon('copy') + 'Copy path</button></div><dl class="details">' + detail('Logical size',size(n.size)) + detail('Known size on disk',S.allocationMeasured ? size(n.allocated) + (n.unknownAllocated ? ' · ' + count(n.unknownAllocated) + ' files unknown' : '') : 'Not measured') + (n.kind === 'folder' ? detail('Scanned descendants',count(n.files) + ' files · ' + count(n.folders) + ' folders') + detail('Newest descendant modification',date(n.newest,true)) : '') + detail('Modified (this item)',date(n.modified,true)) + detail('Last access (advisory)',date(n.accessed,true)) + detail('Created',date(n.created,true)) + (n.reason ? detail('Why it is worth a look',n.reason) : '') + (n.error ? detail('Scan notice',n.error) : '') + '</dl><button class="btn" data-toggle-selection="' + id + '">' + icon('check') + (selected.has(id) ? 'Remove from review list' : 'Add to review list') + '</button><p class="chart-foot">Last access is a filesystem timestamp, not a history of when you used a file. Folder sizes include scanned descendants. Allocated bytes may still include shared hard-linked data.</p>');
    } catch (e) { if (e.name !== 'AbortError' && version === detailVersion) { closeModal(); toast(e.message); } }
  }
  function showHelp() {
    modal('<div class="drawer-top"><div><div class="eyebrow">A guide to your report</div><h2 id="dialog-title">Useful numbers. Clear limits.</h2></div><button class="icon-btn" data-close aria-label="Close guide">' + icon('close') + '</button></div><h3>Find space in three steps</h3><p>Explore the folder map or Largest files. Filter by size and modification age, and add interesting items to your review list. Use Show in Explorer to inspect an item, then decide what to do in Windows.</p><h3>Large reports load one page at a time</h3><p>Open your report through <strong>Open-Last-Report.cmd</strong> and keep its PowerShell window open. The browser requests the summary and the current page; the full inventory stays on your computer. An existing report may need a one-time preparation step when you upgrade.</p><h3>Logical size and size on disk</h3><p>Logical size is the length of the files. Known size on disk measures allocated storage for regular files when enabled. Compression, sparse files, cloud placeholders, hard links, and filesystem metadata can make the numbers differ. Hard-linked files are counted for each path. The report does not promise that deleting an item will free its displayed size.</p><h3>Dates are clues, not usage history</h3><p>Latest change is a file’s modification time; for a folder it is the newest modification found in its scanned subtree. Last access is Windows metadata and can be disabled, delayed, or affected by background software. A file can be unchanged for years and still be useful.</p><h3>Coverage and cloud files</h3><p>Protected or unreadable paths are reported in Scan details. Directory junctions and symbolic links are not followed. Cloud placeholders are listed when visible, with allocation marked unknown. This report is a snapshot: rescan after removing or moving files.</p><h3>Your review list</h3><p>Selecting a folder and one of its children counts their size only once in the review total. Export includes the non-overlapping selection. You can select up to 10,000 items at a time. Your list is kept in this tab only; export it before closing or refreshing.</p><h3>Before removing something</h3><p>Check that you have what you need elsewhere. Manage Windows components, installed apps, and app data through Windows Settings or the owning application. Review suggestions are starting points, not statements that a file is safe to remove. Disk Lens reveals locations; it does not delete or launch selected files.</p>',true);
  }
  async function exportSelection() {
    if (!selected.size || exporting) return;
    exporting = true; refreshSelection(); toast('Preparing your review list…');
    try {
      const blob = await api('/api/export', {body:{ids:Array.from(selected)}, blob:true});
      const url = URL.createObjectURL(blob), a = document.createElement('a'); a.href = url; a.download = 'DiskLens-review-' + new Date(snapshot).toISOString().slice(0,10) + '.csv';
      document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url),2000);
      toast('Review list exported with overlapping selections removed. Nothing was deleted.');
    } catch (e) { toast(e.message); }
    finally { exporting = false; refreshSelection(); }
  }
  function showLaunchInstructions() {
    $('#eyebrow').textContent = 'Open your saved report'; $('#page-title').textContent = 'Your report is ready to explore.';
    $('#page-subtitle').textContent = 'Use the local viewer to browse large scans without loading the complete inventory into your browser.';
    $('#viewer-status').textContent = 'Viewer required'; $('#viewer-status').title = 'Start the local viewer to open this report';
    $('#content').innerHTML = '<div class="card launch-card"><div class="launch-icon">' + icon('monitor') + '</div><h2>Open Disk Lens from its launcher.</h2><ol><li>Open the folder where you extracted Disk Lens.</li><li>Double-click <code>Open-Last-Report.cmd</code>.</li><li>Keep the PowerShell window open while you use the report.</li></ol><p>The launcher opens the report in your browser and loads only the page you are viewing. If you are upgrading an older report, allow its one-time preparation to finish.</p><p>You can also start a new scan with <code>Start-DiskLens.cmd</code>.</p></div>';
    $('#snapshot-label').textContent = 'Disk Lens 1.1 · Local viewer required'; $('#export-button').disabled = true;
    $$('nav [data-view]').forEach(b => { b.setAttribute('aria-disabled','true'); });
  }
  async function bootstrap() {
    state.ready = false; $('#export-button').disabled = true; $('#viewer-status').textContent = 'Connecting…'; $('#content').innerHTML = '<div class="loading">Opening your storage report…</div>';
    try {
      const session = await api('/api/session'); if (typeof session.token !== 'string' || !session.token) throw new Error('The local viewer did not provide a valid session. Restart Open-Last-Report.cmd.');
      state.token = session.token;
      const data = await api('/api/summary');
      if (!data || number(data.version) < 2 || !data.scan || Array.isArray(data.scan.nodes)) throw new Error('This report needs the Disk Lens 1.1 viewer. Close this tab and reopen it with the updated Open-Last-Report.cmd.');
      summary = data; S = data.scan; M = data.meta || {}; roots = S.roots || []; snapshot = Date.parse(M.generatedUtc || S.finishedUtc) || Date.now();
      summary.mapNodes = (summary.mapNodes || []).slice(0,9); summary.topFiles = (summary.topFiles || []).slice(0,6);
      cacheNodes(summary.rootNodes); cacheNodes(summary.mapNodes); cacheNodes(summary.topFiles);
      state.live = true; state.ready = true; $('#computer-name').textContent = M.computer || 'Your computer';
      $('#snapshot-label').textContent = 'Snapshot · ' + date(M.generatedUtc || S.finishedUtc,true) + ' · ' + count(S.files) + ' files scanned';
      $('#candidate-count').textContent = count(summary.candidateCount); $('#issues-count').textContent = count(S.issuesTotal);
      $('#viewer-status').textContent = 'Explorer connected'; $('#viewer-status').classList.add('live'); $('#viewer-status').title = 'Pages load on demand; keep the local viewer running';
      render();
    } catch (e) {
      $('#viewer-status').textContent = 'Connection unavailable';
      $('#content').innerHTML = '<div class="card launch-card" role="alert"><h2>The report could not be opened.</h2><p>' + h(e.message) + '</p><button class="btn primary" id="retry-startup">Try again</button><p>Use <code>Open-Last-Report.cmd</code> from the updated Disk Lens folder and keep its PowerShell window open.</p></div>';
    }
  }
  document.addEventListener('click', async e => {
    const b = e.target.closest('button');
    if (b) {
      if (b.dataset.close !== undefined) { closeModal(); return; }
      if (b.id === 'help-button' || b.id === 'footer-help') { showHelp(); return; }
      if (b.id === 'retry-startup') { bootstrap(); return; }
      if (!state.ready) return;
      if (b.dataset.view) { setView(b.dataset.view); return; }
      if (b.dataset.folder !== undefined) { setView('browse',Number(b.dataset.folder)); return; }
      if (b.dataset.map !== undefined || b.dataset.item !== undefined) {
        const id = Number(b.dataset.map === undefined ? b.dataset.item : b.dataset.map);
        if (id === -2) { setView('browse',roots.length === 1 ? roots[0] : -1); return; }
        try { const n = await getNode(id); if (n.kind === 'folder') setView('browse',id); else showDetails(id); } catch (error) { toast(error.message); } return;
      }
      if (b.dataset.details !== undefined) { showDetails(Number(b.dataset.details)); return; }
      if (b.dataset.reveal !== undefined) { reveal(Number(b.dataset.reveal)); return; }
      if (b.dataset.copy !== undefined) { copyPath(Number(b.dataset.copy)); return; }
      if (b.dataset.toggleSelection !== undefined) { const id = Number(b.dataset.toggleSelection); toggleSelection(id,!selected.has(id)); showDetails(id); return; }
      if (b.dataset.sort && !state.busy) { if (state.sort === b.dataset.sort) state.direction *= -1; else { state.sort = b.dataset.sort; state.direction = state.sort === 'name' ? 1 : -1; } state.page = 0; requestItems(); return; }
      if (b.dataset.page && !state.busy) { state.page += b.dataset.page === 'next' ? 1 : -1; if (state.view === 'issues') requestIssues(); else requestItems(); return; }
      switch (b.id) {
        case 'details-link': setView('issues'); break;
        case 'export-button': exportSelection(); break;
        case 'retry-query': if (state.view === 'issues') requestIssues(); else requestItems(); break;
        case 'reset-filters': clearTimeout(debounceTimer); state.search = ''; state.min = 0; state.days = 0; state.type = 'all'; state.page = 0; renderExplorer(); break;
        case 'clear-selection': selected.clear(); selectionChanged(); break;
      }
    }
    if (e.target.id === 'modal-backdrop') closeModal();
  });
  document.addEventListener('change', e => {
    if (!state.ready) return; const t = e.target;
    if (t.dataset.select !== undefined) { toggleSelection(Number(t.dataset.select),t.checked); return; }
    if (t.id === 'select-page') {
      let limited = false;
      for (const n of state.pageItems) { if (!t.checked) selected.delete(n.id); else if (selected.has(n.id)) continue; else if (selected.size < MAX_SELECTION) selected.add(n.id); else limited = true; }
      if (limited) toast('Your review list can hold 10,000 items. Export it before starting another list.'); selectionChanged(); return;
    }
    if (['min-size','older-than','item-type'].includes(t.id)) { clearTimeout(debounceTimer); state[t.id === 'min-size' ? 'min' : t.id === 'older-than' ? 'days' : 'type'] = t.id === 'item-type' ? t.value : Number(t.value); state.page = 0; requestItems(); }
  });
  document.addEventListener('input', e => {
    if (state.ready && e.target.id === 'search') { clearTimeout(debounceTimer); state.search = e.target.value; state.page = 0; cancelQuery(); busy('Waiting for your search…'); debounceTimer = setTimeout(requestItems,300); }
  });
  document.addEventListener('keydown', e => {
    if (!$('#modal-backdrop')) return;
    if (e.key === 'Escape') { closeModal(); return; }
    if (e.key === 'Tab') {
      const focusable = $$('button,[href],input,select,textarea,[tabindex="0"]',$('#modal-backdrop')).filter(x => !x.disabled), first = focusable[0], last = focusable[focusable.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); } else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
  });
  window.addEventListener('resize', () => { if (state.ready && state.view === 'overview') drawMap(); });
  if (location.protocol === 'http:' && location.hostname === '127.0.0.1') bootstrap(); else showLaunchInstructions();
})();
</script>
</body>
</html>
'@

function ConvertTo-AbsoluteFolder([string] $Value) {
    if ([string]::IsNullOrWhiteSpace($Value)) { throw 'A folder path is empty.' }
    $expanded = [Environment]::ExpandEnvironmentVariables($Value)
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($expanded)
    return [DiskLens.Viewer]::NormalizePath($full)
}

function Test-WithinPath([string] $Child, [string] $Parent) {
    return $Child.Equals($Parent, [StringComparison]::OrdinalIgnoreCase) -or
        $Child.StartsWith($Parent.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Read-QKey {
    try {
        if (-not [Console]::IsInputRedirected -and [Console]::KeyAvailable) {
            return [Console]::ReadKey($true).Key -eq [ConsoleKey]::Q
        }
    } catch { }
    return $false
}

function Write-Utf8File([string] $File, [string] $Text) {
    [IO.File]::WriteAllText($File, $Text, [Text.UTF8Encoding]::new($false))
}

function Get-LastAccessPolicy {
    try {
        $item = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'NtfsDisableLastAccessUpdate' -ErrorAction Stop
        [long] $raw = $item.NtfsDisableLastAccessUpdate
        # Windows can expose an additional high bit. The low two bits encode
        # user/system management and enabled/disabled timestamp updates.
        $mode = $raw -band 3
        $management = if ($mode -ge 2) { 'System managed' } else { 'User managed' }
        $state = if (($mode -band 1) -eq 1) { 'updates disabled' } else { 'updates enabled' }
        return "$management; NTFS last-access $state (registry value $raw). Last access is a filesystem hint, not proof of personal use."
    } catch {
        return 'NTFS last-access policy could not be read. Timestamps may be disabled, delayed, or changed by background software.'
    }
}

function Wait-ReportJob($Job, [switch] $ImportingExisting) {
    $cancelRequested = $false
    try {
        while (-not $Job.Done) {
            $phase = [string] $Job.Phase
            if ([string]::IsNullOrWhiteSpace($phase)) { $phase = 'Opening the inventory...' }
            Write-Progress -Activity 'Disk Lens is preparing the report' -Status $phase -CurrentOperation ('{0:N0} items processed. Press Q to cancel.' -f $Job.Rows)
            if (-not $cancelRequested -and (Read-QKey)) {
                $Job.Cancel()
                $cancelRequested = $true
                Write-Host '  Cancelling preparation. Source files are unchanged.' -ForegroundColor Yellow
            }
            Start-Sleep -Milliseconds 250
        }
    } finally {
        if (-not $Job.Done) { $Job.Cancel() }
        Write-Progress -Activity 'Disk Lens is preparing the report' -Completed
    }
    $failureNote = if ($ImportingExisting) { ' Your original data.js is unchanged.' } else { ' The report index was not completed.' }
    if ($Job.Error) { throw ('Report preparation failed: ' + $Job.Error + $failureNote) }
    if ($null -eq $Job.Result) { throw ('Report preparation did not produce an index.' + $failureNote) }
    return $Job.Result
}

function Start-ReportViewer([string] $Folder, $ReadyStore = $null) {
    $Folder = ConvertTo-AbsoluteFolder $Folder
    foreach ($required in @('report-info.json')) {
        if (-not [IO.File]::Exists([IO.Path]::Combine($Folder, $required))) {
            throw "Missing $required in $Folder. Keep all generated report files together."
        }
    }
    $infoPath = [IO.Path]::Combine($Folder, 'report-info.json')
    if ((Get-Item -LiteralPath $infoPath).Length -gt 1MB) { throw 'Report information file is unexpectedly large.' }
    $info = [IO.File]::ReadAllText($infoPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
    if ($info.version -notin @(1, 2) -or @($info.roots).Count -lt 1) { throw 'Unsupported or incomplete report information.' }
    [string[]] $allowed = @($info.roots | ForEach-Object { [DiskLens.Viewer]::NormalizePath([string] $_) })
    $isLegacy = -not [IO.File]::Exists([IO.Path]::Combine($Folder, 'report.db'))
    if ($null -eq $ReadyStore) {
        if ($isLegacy) {
            $legacyData = [IO.Path]::Combine($Folder, 'data.js')
            if (-not [IO.File]::Exists($legacyData)) { throw 'This folder contains neither report.db nor a complete legacy data.js.' }
            $legacySize = (Get-Item -LiteralPath $legacyData).Length / 1GB
            Write-Host ('  Upgrading your existing {0:N2} GiB report. No disk rescan is needed.' -f $legacySize) -ForegroundColor Cyan
            Write-Host '  The inventory is read a little at a time into a local database.'
            Write-Host '  This needs additional disk space and may take several minutes.'
        } else { Write-Host '  Opening the saved report index...' }
        $loadJob = [DiskLens.ReportJob]::StartLoad($Folder)
        $ReadyStore = Wait-ReportJob $loadJob -ImportingExisting:$isLegacy
        $loadJob = $null
    }
    # Upgrade the lightweight page only after the new data index is complete.
    $indexPath = [IO.Path]::Combine($Folder, 'index.html')
    $backupPath = [IO.Path]::Combine($Folder, 'index-v1-backup.html')
    if ($isLegacy -and [IO.File]::Exists($indexPath) -and -not [IO.File]::Exists($backupPath)) {
        [IO.File]::Copy($indexPath, $backupPath)
    }
    Write-Utf8File $indexPath $ReportHtml
    $viewer = [DiskLens.Viewer]::new($Folder, $allowed, $ReadyStore)
    try {
        $viewer.Start()
        Write-Host ''
        Write-Host ('  Report: ' + $viewer.Url) -ForegroundColor Cyan
        Write-Host '  Keep this window open for Show in Explorer. Press Q to stop the viewer.'
        Write-Host ('  Saved report: ' + [IO.Path]::Combine($Folder, 'index.html'))
        Write-Host '  Pages load 75 rows at a time. Reopen using Open-Last-Report.cmd.'
        try { Start-Process -FilePath $viewer.Url | Out-Null }
        catch { Write-Warning ('Could not launch the browser. Open ' + $viewer.Url + ' manually.') }
        while (-not (Read-QKey)) { Start-Sleep -Milliseconds 250 }
    } finally { $viewer.Dispose() }
}

Write-Host ''
Write-Host '  DISK LENS 1.1  |  See your space clearly.' -ForegroundColor Cyan
Write-Host '  Local disk-space report. No files are deleted.'

# C# is compiled in memory by the PowerShell runtime. There is no installation.
if ('DiskLens.Viewer' -as [type]) {
    if (-not ('DiskLens.ReportStore' -as [type])) { throw 'An older Disk Lens version is already loaded. Run this version in a new PowerShell window.' }
} else { Add-Type -TypeDefinition $CoreSource -Language CSharp }
$reportsHome = [IO.Path]::Combine([Environment]::GetFolderPath('LocalApplicationData'), 'DiskLens', 'Reports')
$lastReportFile = [IO.Path]::Combine($reportsHome, 'last-report.txt')

if ($PSCmdlet.ParameterSetName -eq 'Last') {
    if (-not [IO.File]::Exists($lastReportFile)) { throw 'No saved scan was found for this Windows account. Run Start-DiskLens.cmd first.' }
    $ViewReport = [IO.File]::ReadAllText($lastReportFile, [Text.Encoding]::UTF8).Trim()
    Start-ReportViewer $ViewReport
    return
}
if ($PSCmdlet.ParameterSetName -eq 'View') {
    if ([IO.File]::Exists($ViewReport)) { $ViewReport = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($ViewReport)) }
    Start-ReportViewer $ViewReport
    return
}

# Default scope is every ready local fixed drive. Network/removable locations
# can be included explicitly with -Path. Never scan mapped shares by surprise.
if (-not $Path -or $Path.Count -eq 0) {
    $Path = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -eq [IO.DriveType]::Fixed } | ForEach-Object { $_.RootDirectory.FullName })
}
if (-not $Path -or $Path.Count -eq 0) { throw 'No ready fixed drives were found. Supply one or more folder paths with -Path.' }

$rootList = [Collections.Generic.List[string]]::new()
foreach ($candidate in $Path) {
    $full = ConvertTo-AbsoluteFolder $candidate
    if (-not [IO.Directory]::Exists($full)) { throw "Scan root does not exist or is inaccessible: $full" }
    $covered = $false
    for ($i = $rootList.Count - 1; $i -ge 0; $i--) {
        if (Test-WithinPath $full $rootList[$i]) { $covered = $true; break }
        if (Test-WithinPath $rootList[$i] $full) { $rootList.RemoveAt($i) }
    }
    if (-not $covered) { $rootList.Add($full) }
}

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = [IO.Path]::Combine($reportsHome, (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
} else { $OutputDirectory = ConvertTo-AbsoluteFolder $OutputDirectory }
if ([IO.Directory]::Exists($OutputDirectory) -and @([IO.Directory]::EnumerateFileSystemEntries($OutputDirectory) | Select-Object -First 1).Count -gt 0) {
    throw "The output folder is not empty. Choose a new or empty folder: $OutputDirectory"
}

$exclusions = [Collections.Generic.List[string]]::new()
foreach ($excluded in $ExcludePath) { $exclusions.Add((ConvertTo-AbsoluteFolder $excluded)) }
$exclusions.Add($OutputDirectory)
# Avoid scanning previous reports and the growing data file itself.
$exclusions.Add($reportsHome)
foreach ($scanRoot in $rootList) {
    foreach ($excluded in $exclusions) {
        if (Test-WithinPath $scanRoot $excluded) { throw "A scan root is inside an excluded/report location: $scanRoot" }
    }
}

$driveRows = [Collections.Generic.List[object]]::new()
$driveSeen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($scanRoot in $rootList) {
    $driveRoot = [IO.Path]::GetPathRoot($scanRoot)
    if (-not $driveSeen.Add($driveRoot)) { continue }
    try {
        $drive = [IO.DriveInfo]::new($driveRoot)
        if ($drive.IsReady) {
            $driveRows.Add([ordered]@{
                name = $drive.Name; label = $drive.VolumeLabel;
                total = [long] $drive.TotalSize; free = [long] $drive.TotalFreeSpace;
                used = [long] ($drive.TotalSize - $drive.TotalFreeSpace);
                type = $drive.DriveType.ToString(); format = $drive.DriveFormat
            })
        }
    } catch { }
}

$isAdmin = $false
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $principal = [Security.Principal.WindowsPrincipal]::new($identity); $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
    finally { $identity.Dispose() }
} catch { }

Write-Host ''
Write-Host ('  Scanning: ' + ($rootList -join ', '))
Write-Host ('  Allocation measurement: ' + $(if ($QuickScan) { 'off (faster; logical size only)' } else { 'on (includes filesystem allocation where available)' }))
if (-not $isAdmin) { Write-Host '  Running as your current user. Inaccessible locations will be listed.' }
Write-Host '  Press Q during the scan to save a partial report. Large drives can take time.'

[IO.Directory]::CreateDirectory($OutputDirectory) | Out-Null
[IO.Directory]::CreateDirectory($reportsHome) | Out-Null
$engine = $null
$timer = [Diagnostics.Stopwatch]::StartNew()
$cancelRequested = $false
try {
    $engine = [DiskLens.Engine]::Start($rootList.ToArray(), $exclusions.ToArray(), (-not [bool] $QuickScan), $MaxItems)
    while (-not $engine.Done) {
        $currentPath = $engine.CurrentPath
        if ([string]::IsNullOrWhiteSpace($currentPath)) { $currentPath = 'Reading root directories...' }
        if ($currentPath -and $currentPath.Length -gt 110) { $currentPath = '...' + $currentPath.Substring($currentPath.Length - 107) }
        $progress = '{0:N0} files | {1:N0} folders | {2:hh\:mm\:ss} elapsed' -f $engine.ProgressFiles, $engine.ProgressFolders, $timer.Elapsed
        Write-Progress -Activity 'Disk Lens is scanning file metadata' -Status $progress -CurrentOperation $currentPath
        if (-not $cancelRequested -and (Read-QKey)) {
            $engine.Cancel(); $cancelRequested = $true
            Write-Host '  Finishing current metadata operation and preparing a partial report...' -ForegroundColor Yellow
        }
        Start-Sleep -Milliseconds 200
    }
} finally {
    if ($null -ne $engine -and -not $engine.Done) { $engine.Cancel() }
    Write-Progress -Activity 'Disk Lens is scanning file metadata' -Completed
    $timer.Stop()
}

$scan = $engine.Result
if ($null -eq $scan) { throw 'The scan ended without a result.' }
Write-Host '  Building the interactive report...'
$meta = [ordered]@{
    computer = $env:COMPUTERNAME
    generatedUtc = [DateTime]::UtcNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    roots = @($rootList.ToArray())
    allocationMeasured = -not [bool] $QuickScan
    lastAccessPolicy = Get-LastAccessPolicy
    elapsedSeconds = [Math]::Round($timer.Elapsed.TotalSeconds, 1)
    elevated = $isAdmin
    excludedPaths = @($exclusions.ToArray())
    maxItems = $MaxItems
    version = '1.1.0'
}
$metaJson = $meta | ConvertTo-Json -Depth 7 -Compress
# -InputObject preserves a one-element or empty drive array in PowerShell 5.1.
$drivesJson = ConvertTo-Json -InputObject @($driveRows.ToArray()) -Depth 5 -Compress
$indexJob = [DiskLens.ReportJob]::StartCreate($OutputDirectory, $scan, $metaJson, $drivesJson)
$reportStore = Wait-ReportJob $indexJob
$indexJob = $null
Write-Utf8File ([IO.Path]::Combine($OutputDirectory, 'index.html')) $ReportHtml
$info = [ordered]@{ version = 2; generatedUtc = $meta.generatedUtc; roots = @($rootList.ToArray()); computer = $env:COMPUTERNAME } | ConvertTo-Json -Depth 4
Write-Utf8File ([IO.Path]::Combine($OutputDirectory, 'report-info.json')) $info
Write-Utf8File $lastReportFile $OutputDirectory

Write-Host ''
Write-Host ('  Saved: ' + [IO.Path]::Combine($OutputDirectory, 'index.html')) -ForegroundColor Green
Write-Host ('  {0:N0} files | {1:N0} folders | {2:N2} GiB logical size | {3:N0} issue(s)' -f $scan.files, $scan.folders, ($scan.logicalBytes / 1GB), $scan.issuesTotal)
if ($scan.cancelled -or $scan.truncated -or $scan.fatalError) {
    Write-Warning 'This is a PARTIAL scan. Review Scan issues and coverage before using totals.'
}
if ($scan.fatalError) { Write-Warning ([string] $scan.fatalError) }
# Release the in-memory file inventory before the browser loads its copy.
$engine = $null
$scan = $null
[GC]::Collect()
if ($NoOpen) {
    Write-Host '  Reopen with Open-Last-Report.cmd to enable Show in Explorer.'
} else { Start-ReportViewer $OutputDirectory $reportStore }
