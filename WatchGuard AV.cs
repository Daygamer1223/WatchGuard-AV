using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using WinForms = System.Windows.Forms;
using System.Management;
#pragma warning disable CA1416

namespace WatchGuardAV
{
    class ScanTarget
    {
        public string FilePath;
        public string DisplayName;
        public string Source;
        public string PrecomputedHash;
        public bool IsHighPriority;
    }

    static class Engine
    {
        public static readonly string VT_ApiKey = "PasteYourVirusTotalApiKeyHere";
        public static readonly string HA_ApiKey = "PasteYourHybridAnalysisApiKeyHere";
        public static bool UseHybridAnalysis = true;

        public static readonly string BaseDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Desktop), "WatchGuard_Data");
        public static readonly string CacheFile = Path.Combine(BaseDir, "clean_hashes.txt");
        public static readonly string MaliciousCacheFile = Path.Combine(BaseDir, "malicious_hashes.txt");
        public static readonly string ExclusionsFile = Path.Combine(BaseDir, "exclusions.txt");
        public static readonly string QuarantineDir = Path.Combine(BaseDir, "Quarantine");
        public static readonly string HistoryLogFile = Path.Combine(BaseDir, "threat_history.log");
        public static readonly string ConfigFile = Path.Combine(BaseDir, "config.ini");

        public static readonly HashSet<string> CleanHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public static readonly HashSet<string> MaliciousHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public static readonly ConcurrentDictionary<string, bool> QueuedHashes = new ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        public static readonly ConcurrentDictionary<string, bool> AlertedHeuristics = new ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<string, DateTime> RecentFileEvents = new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);


        public static readonly ConcurrentQueue<ScanTarget> HighPriorityQueue = new ConcurrentQueue<ScanTarget>();
        public static readonly ConcurrentQueue<ScanTarget> NormalQueue = new ConcurrentQueue<ScanTarget>();
        public static readonly AutoResetEvent QueueSignal = new AutoResetEvent(false);

        public static readonly ConcurrentQueue<string> SandboxQueue = new ConcurrentQueue<string>();
        public static readonly AutoResetEvent SandboxSignal = new AutoResetEvent(false);

        public static readonly HttpClient Http = new HttpClient();
        public static Dictionary<string, string> KnownStartupEntries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public static HashSet<string> KnownScheduledTasks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public static readonly List<string> BrowserCacheDirs = new List<string>();

        public static readonly List<FileSystemWatcher> ActiveWatchers = new List<FileSystemWatcher>();

        public static MainWindow UI;

        private static readonly ConcurrentDictionary<string, bool> CheckedDomains = new ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        private static readonly string[] HighRiskTlds = new[] { ".xyz", ".top", ".click", ".tk", ".gq", ".zip", ".pw", ".ru", ".su", ".cc", ".buzz", ".rest", ".cam", ".monster" };

        [STAThread]
        static void Main()
        {
        ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | (SecurityProtocolType)12288;
            Http.Timeout = TimeSpan.FromSeconds(12);

            Directory.CreateDirectory(BaseDir);
            Directory.CreateDirectory(QuarantineDir);

            if (!File.Exists(ExclusionsFile))
            {
                File.WriteAllLines(ExclusionsFile, new[] { "# Add trusted file names or folder paths below (one per line)" });
            }
            if (!File.Exists(MaliciousCacheFile))
            {
                File.WriteAllLines(MaliciousCacheFile, new[] { "# Known malicious SHA-256 hashes (one per line)" });
            }

            LoadConfig();
            LoadHashCache();
            KnownStartupEntries = GetCurrentPersistenceEntries();
            KnownScheduledTasks = GetCurrentScheduledTasks();

            Application app = new Application();
            app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            UI = new MainWindow();
            app.Run(UI);
        }

        public static void LoadConfig()
        {
            try
            {
                if (!File.Exists(ConfigFile)) { SaveConfig(); return; }
                foreach (string line in File.ReadAllLines(ConfigFile))
                {
                    if (line.StartsWith("UseHybridAnalysis=", StringComparison.OrdinalIgnoreCase))
                    {
                        bool val;
                        if (bool.TryParse(line.Substring(18).Trim(), out val)) UseHybridAnalysis = val;
                    }
                }
            }
            catch { }
        }

        public static void SaveConfig()
        {
            try
            {
                File.WriteAllLines(ConfigFile, new[]
                {
                    "UseHybridAnalysis=" + UseHybridAnalysis.ToString()
                });
            }
            catch { }
        }

        public static void StartBackgroundServices()
        {
                        Log("WatchGuard AV v7.0 Engine Active (Full-System EDR + USB Auto-Sweep + Live Process Inspector)", "#38BDF8");
            Log("Trusted: " + CleanHashes.Count + " | Immune Memory: " + MaliciousHashes.Count + " | Hybrid Analysis: " + (UseHybridAnalysis ? "ON" : "OFF"), "#94A3B8");

            Task.Run(() => ProcessScanQueue());
            Task.Run(() => ProcessSandboxQueue());
            Task.Run(() => MonitorPersistence());
            Task.Run(() => MonitorDnsCache());
             StartFullSystemWatcher();
            StartUsbWatcher();
            StartBrowserCacheWatchers();


            Task.Run(() =>
            {
                while (true)
                {
                    try
                    {
                        foreach (Process proc in Process.GetProcesses())
                        {
                            try
                            {
                                string path = proc.MainModule.FileName;
                                if (!string.IsNullOrEmpty(path) && File.Exists(path))
                                {
                                    CheckOfflineHeuristics(proc, path);
                                    EnqueueFile(path, Path.GetFileName(path), "Process: " + proc.ProcessName, null, false);
                                }
                            }
                            catch { }
                        }
                    }
                    catch { }
                    Thread.Sleep(8000);
                }
            });
        }

        public static void StartFullSystemWatcher()
        {
            int drivesWatched = 0;
            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                try
                {
                    if (!drive.IsReady || (drive.DriveType != DriveType.Fixed && drive.DriveType != DriveType.Removable))
                        continue;

                    FileSystemWatcher driveFsw = new FileSystemWatcher(drive.RootDirectory.FullName);
                    driveFsw.IncludeSubdirectories = true;
                    driveFsw.InternalBufferSize = 65536;
                    driveFsw.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime;
                    driveFsw.Created += (s, e) => OnSystemFileEvent(e.FullPath);
                    driveFsw.Changed += (s, e) => OnSystemFileEvent(e.FullPath);
                    driveFsw.Renamed += (s, e) => OnSystemFileEvent(e.FullPath);
                    driveFsw.EnableRaisingEvents = true;
                    ActiveWatchers.Add(driveFsw);
                    drivesWatched++;
                }
                catch (Exception ex)
                {
                    Log("[Full-System Guard] Could not watch drive " + drive.Name + ": " + ex.Message, "#FBBF24");
                }
            }

            try
            {
                string userDir = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                FileSystemWatcher userFsw = new FileSystemWatcher(userDir);
                userFsw.IncludeSubdirectories = true;
                userFsw.InternalBufferSize = 65536;
                userFsw.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime;
                userFsw.Created += (s, e) => OnSystemFileEvent(e.FullPath);
                userFsw.Changed += (s, e) => OnSystemFileEvent(e.FullPath);
                userFsw.Renamed += (s, e) => OnSystemFileEvent(e.FullPath);
                userFsw.EnableRaisingEvents = true;
                ActiveWatchers.Add(userFsw);
            }
            catch { }

            Log("[Full-System Guard] Real-time recursive monitoring active across " + drivesWatched + " drive(s) + UserProfile...", "#4ADE80");
        }

        public static void StartUsbWatcher()
        {
            try
            {
                WqlEventQuery query = new WqlEventQuery("SELECT * FROM Win32_VolumeChangeEvent WHERE EventType = 2");
                ManagementEventWatcher watcher = new ManagementEventWatcher(query);
                watcher.EventArrived += (s, e) =>
                {
                    try
                    {
                        string driveName = Convert.ToString(e.NewEvent.Properties["DriveName"].Value);
                        if (!string.IsNullOrEmpty(driveName))
                        {
                            string root = driveName.EndsWith("\\") ? driveName : (driveName + "\\");
                            Log("[USB GUARD] Drive mounted: " + root + " — starting automatic sweep...", "#C084FC");
                            NotifyTray("WatchGuard AV USB Guard", "Scanning newly mounted drive: " + root, WinForms.ToolTipIcon.Info);
                            Task.Run(() => SweepDrive(root));
                        }
                    }
                    catch { }
                };
                watcher.Start();
                Log("[USB Guard] Monitoring for newly plugged-in USB & external drives...", "#4ADE80");
            }
            catch (Exception ex)
            {
                Log("[USB Guard Warning] " + ex.Message, "#FBBF24");
            }
        }

        public static void SweepDrive(string rootPath)
        {
            if (!Directory.Exists(rootPath)) return;
            int inspected = 0;
            int queued = 0;

            try
            {
                foreach (string file in Directory.GetFiles(rootPath, "*", SearchOption.AllDirectories))
                {
                    if (IsExcluded(file) || IsSystemNoisePath(file)) continue;
                    inspected++;

                    string ext = Path.GetExtension(file).ToLowerInvariant();
                    if (ext == ".zip")
                    {
                        queued++;
                        ScanZipArchive(file);
                    }
                    else if (IsExecutableExtension(ext) || HasExecutableMagicBytes(file))
                    {
                        queued++;
                        EnqueueFile(file, Path.GetFileName(file), "USB Sweep (" + rootPath + ")", null, true);
                    }
                }
            }
            catch { }

            Log("[USB SWEEP DONE] " + rootPath + " -> Checked " + inspected + " files, queued " + queued + " executables/ZIPs.", "#4ADE80");
        }


        private static bool IsSystemNoisePath(string path)
        {
            if (string.IsNullOrEmpty(path)) return true;
            string lower = path.ToLowerInvariant();
            return lower.Contains("\\watchguard_data\\") ||
                   lower.Contains("\\watchguard_sandbox\\") ||
                   lower.Contains("\\$recycle.bin\\") ||
                   lower.Contains("\\system volume information\\") ||
                   lower.Contains("\\windows\\winsxs\\") ||
                   lower.Contains("\\windows\\prefetch\\") ||
                   lower.Contains("\\windows\\softwaredistribution\\") ||
                   lower.Contains("\\windows\\assembly\\") ||
                   lower.Contains("\\appdata\\local\\google\\chrome\\user data\\") ||
                   lower.Contains("\\appdata\\local\\microsoft\\edge\\user data\\") ||
                   lower.Contains("\\appdata\\local\\bravesoftware\\") ||
                   lower.Contains("\\appdata\\local\\mozilla\\firefox\\");
        }

        private static void OnSystemFileEvent(string path)
        {
            if (IsExcluded(path) || IsSystemNoisePath(path)) return;

            string ext = Path.GetExtension(path).ToLowerInvariant();
            if (!IsExecutableExtension(ext) && ext != ".zip") return;

            DateTime lastSeen;
            if (RecentFileEvents.TryGetValue(path, out lastSeen) && (DateTime.UtcNow - lastSeen).TotalSeconds < 4) return;

            Task.Run(() =>
            {
                for (int i = 0; i < 12; i++)
                {
                    Thread.Sleep(250);
                    if (!File.Exists(path) || IsExcluded(path)) return;
                    try
                    {
                        if (new FileInfo(path).Length > 0) break;
                    }
                    catch { }
                }

                if (!File.Exists(path) || IsExcluded(path)) return;

                DateTime checkAgain;
                if (RecentFileEvents.TryGetValue(path, out checkAgain) && (DateTime.UtcNow - checkAgain).TotalSeconds < 4) return;
                RecentFileEvents[path] = DateTime.UtcNow;});}

public static void StartBrowserCacheWatchers()
{
string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
string[] browserRoots = new[]
{
Path.Combine(localAppData, @"Google\Chrome\User Data"),
Path.Combine(localAppData, @"Microsoft\Edge\User Data"),
Path.Combine(localAppData, @"BraveSoftware\Brave-Browser\User Data"),
Path.Combine(localAppData, @"Opera Software\Opera Stable"),
Path.Combine(localAppData, @"Mozilla\Firefox\Profiles")
};
int watchedCount = 0;
foreach (string root in browserRoots)
{
if (!Directory.Exists(root)) continue;
try
{
foreach (string dir in Directory.GetDirectories(root, "Cache", SearchOption.AllDirectories))
{
string dirName = Path.GetFileName(dir);
if (dirName.Equals("Cache_Data", StringComparison.OrdinalIgnoreCase) ||
dirName.Equals("Cache", StringComparison.OrdinalIgnoreCase) ||
dirName.Equals("cache2", StringComparison.OrdinalIgnoreCase))
{
                    BrowserCacheDirs.Add(dir);
                    FileSystemWatcher cw = new FileSystemWatcher(dir);
                    cw.IncludeSubdirectories = true;
                    cw.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite;
                    cw.Created += (s, e) => OnCacheFileEvent(e.FullPath);
                    cw.Changed += (s, e) => OnCacheFileEvent(e.FullPath);
                    cw.EnableRaisingEvents = true;
                    ActiveWatchers.Add(cw);
                    watchedCount++;

}
}
}
catch { }
}
if (watchedCount > 0)
{
Log("[Browser Guard] Monitoring " + watchedCount + " browser cache folders for hidden executables...", "#4ADE80");
}
if (UI != null) UI.UpdateStats();
}
public static void SweepAllBrowserCaches()
{
Log("[CACHE SWEEP] Crawling " + BrowserCacheDirs.Count + " browser cache folders...", "#38BDF8");
int inspected = 0;
int found = 0;
foreach (string dir in BrowserCacheDirs)
{
if (!Directory.Exists(dir)) continue;
try
{
foreach (string file in Directory.GetFiles(dir, "*", SearchOption.AllDirectories))
{
if (IsExcluded(file)) continue;
try
{
FileInfo fi = new FileInfo(file);
if (fi.Length < 10240 || fi.Length > 157286400) continue;
inspected++;
if (HasExecutableMagicBytes(file))
{
found++;
string display = "CacheSweep -> " + Path.GetFileName(file);
Log("[CACHE SWEEP HIT] Queuing hidden executable: " + Path.GetFileName(file), "#C084FC");
EnqueueFile(file, display, "Cache Sweep", null, true);
}
}
catch { }
}
}
catch { }
}
Log("[CACHE SWEEP DONE] Checked " + inspected + " cached files -> Found " + found + " hidden executables.", "#4ADE80");
}
public static void SweepDownloadsFolder()
{
string downloadsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
if (!Directory.Exists(downloadsPath))
{
Log("[DOWNLOADS SWEEP] Downloads folder not found.", "#F87171");
return;
}
Log("[DOWNLOADS SWEEP] Scanning all existing files & subfolders in Downloads...", "#38BDF8");
int inspected = 0;
int queued = 0;
try
{
foreach (string file in Directory.GetFiles(downloadsPath, "*", SearchOption.AllDirectories))
{
if (IsExcluded(file)) continue;
inspected++;
string ext = Path.GetExtension(file).ToLowerInvariant();
if (ext == ".zip")
{
queued++;
ScanZipArchive(file);
}
else if (IsExecutableExtension(ext) || HasExecutableMagicBytes(file))
{
queued++;
Log("[DOWNLOADS SWEEP HIT] Queuing: " + Path.GetFileName(file), "#C084FC");
EnqueueFile(file, Path.GetFileName(file), "Downloads Sweep", null, true);
}
}
}
catch (Exception ex)
{
Log("[DOWNLOADS SWEEP Error] " + ex.Message, "#FBBF24");
}
Log("[DOWNLOADS SWEEP DONE] Checked " + inspected + " files -> Queued " + queued + " executables/ZIPs.", "#4ADE80");
}
private static bool IsExecutableExtension(string ext)
{
return ext == ".exe" || ext == ".msi" || ext == ".dll" || ext == ".bat" ||
ext == ".ps1" || ext == ".vbs" || ext == ".scr" || ext == ".cmd";
}
private static void OnCacheFileEvent(string path)
{
if (IsExcluded(path)) return;
Task.Run(() =>
{
Thread.Sleep(1500);
if (!File.Exists(path)) return;
try
{
FileInfo fi = new FileInfo(path);
if (fi.Length < 10240 || fi.Length > 157286400) return;
if (HasExecutableMagicBytes(path))
{
string display = "BrowserCache -> " + Path.GetFileName(path);
Log("[CACHE EXECUTABLE] Hidden binary detected in browser cache: " + Path.GetFileName(path), "#C084FC");
EnqueueFile(path, display, "Browser Cache", null, true);
}
}
catch { }
});
}
private static bool HasExecutableMagicBytes(string filePath)
{
for (int attempt = 0; attempt < 5; attempt++)
{
try
{
using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
{
if (fs.Length < 2) return false;
int b1 = fs.ReadByte();
int b2 = fs.ReadByte();
return (b1 == 0x4D && b2 == 0x5A);
}
}
catch (IOException) { Thread.Sleep(300); }
catch { return false; }
}
return false;
}
private static void ScanZipArchive(string zipPath)
{
if (IsExcluded(zipPath)) return;
Log("[ZIP INSPECTOR] Scanning contents of " + Path.GetFileName(zipPath) + "...", "#C084FC");
for (int attempt = 0; attempt < 15; attempt++)
{
try
{
using (FileStream fs = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
using (ZipArchive archive = new ZipArchive(fs, ZipArchiveMode.Read))
{
int foundInner = 0;
foreach (ZipArchiveEntry entry in archive.Entries)
{
string innerExt = Path.GetExtension(entry.Name).ToLowerInvariant();
if (IsExecutableExtension(innerExt))
{
foundInner++;
using (Stream entryStream = entry.Open())
using (SHA256 sha = SHA256.Create())
{
byte[] bytes = sha.ComputeHash(entryStream);
string innerHash = BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
string display = Path.GetFileName(zipPath) + " -> " + entry.FullName;
Log("[ZIP ENTRY] Queuing " + display, "#C084FC");
EnqueueFile(zipPath, display, "ZIP Download", innerHash, true);
}
}
}
if (foundInner == 0)
{
Log("[ZIP CLEAN] No executables inside " + Path.GetFileName(zipPath), "#64748B");
}
}
return;
}
catch (IOException) { Thread.Sleep(500); }
catch (Exception ex)
{
Log("[ZIP Error] Could not inspect " + Path.GetFileName(zipPath) + ": " + ex.Message, "#FBBF24");
return;
}
}
}
private static void CheckOfflineHeuristics(Process proc, string path)
{
if (IsExcluded(path)) return;
if (AlertedHeuristics.ContainsKey(path)) return;
string fileName = Path.GetFileName(path);
string lowerPath = path.ToLowerInvariant();
string lowerName = fileName.ToLowerInvariant();
string[] decoyExts = new[] { ".pdf.exe", ".doc.exe", ".docx.exe", ".txt.exe", ".jpg.exe", ".png.exe", ".mp4.exe", ".zip.exe", ".pdf.scr" };
bool isMasquerading = false;
foreach (string decoy in decoyExts)
{
if (lowerName.EndsWith(decoy)) { isMasquerading = true; break; }
}
bool isTempDir = lowerPath.Contains("\\appdata\\local\\temp\\") ||
lowerPath.Contains("\\windows\\temp\\") ||
lowerPath.Contains("\\users\\public\\");
bool isUnsignedTemp = isTempDir && !VerifyCodeSignature(path);
if (isMasquerading || isUnsignedTemp)
{
AlertedHeuristics[path] = true;
string reason = isMasquerading ? "Double-Extension Masquerading" : "Unsigned Process Running from Temp/Public Folder";
Log("[HEURISTIC ALERT] " + reason + ": " + fileName + " (PID " + proc.Id + ")", "#FBBF24");
WriteHistory("HEURISTIC_ALERT", path, reason);
NotifyTray("WatchGuard AV Heuristic Alert", reason + ": " + fileName, WinForms.ToolTipIcon.Warning);
MessageBoxResult choice = MessageBox.Show(
"SUSPICIOUS BEHAVIORAL HEURISTIC DETECTED!\n\n" +
"Reason: " + reason + "\n" +
"Process: " + fileName + " (PID " + proc.Id + ")\n" +
"Path: " + path + "\n\n" +
"Click YES to Kill & Quarantine immediately, or NO to ignore.",
"WatchGuard AV Behavioral Guard",
MessageBoxButton.YesNo,
MessageBoxImage.Warning,
MessageBoxResult.No,
MessageBoxOptions.DefaultDesktopOnly
);
if (choice == MessageBoxResult.Yes)
{
string h = ComputeSha256(path);
if (!string.IsNullOrEmpty(h)) MarkMalicious(h);
KillAndQuarantine(path);
}
}
}
private static void MonitorPersistence()
{
while (true)
{
Thread.Sleep(7000);
try
{
Dictionary<string, string> current = GetCurrentPersistenceEntries();
foreach (var kvp in current)
{
if (!KnownStartupEntries.ContainsKey(kvp.Key))
{
Log("[PERSISTENCE ALERT] New startup item added: " + kvp.Key + " -> " + kvp.Value, "#FBBF24");
WriteHistory("STARTUP_CHANGE", kvp.Key, kvp.Value);
NotifyTray("WatchGuard AV Persistence Guard", "New startup item: " + kvp.Key, WinForms.ToolTipIcon.Warning);
MessageBoxResult res = MessageBox.Show(
"NEW STARTUP ENTRY DETECTED!\n\nName: " + kvp.Key + "\nTarget: " + kvp.Value + "\n\nClick YES to remove this startup item immediately.",
"WatchGuard AV Persistence Guard",
MessageBoxButton.YesNo,
MessageBoxImage.Warning,
MessageBoxResult.No,
MessageBoxOptions.DefaultDesktopOnly
);
if (res == MessageBoxResult.Yes)
{
RemovePersistenceEntry(kvp.Key, kvp.Value);
Log("[PERSISTENCE REMOVED] Deleted startup entry: " + kvp.Key, "#4ADE80");
WriteHistory("STARTUP_DELETED", kvp.Key, kvp.Value);
}
}
}
KnownStartupEntries = GetCurrentPersistenceEntries();

HashSet<string> tasks = GetCurrentScheduledTasks();
foreach (string taskName in tasks)
{
if (!KnownScheduledTasks.Contains(taskName))
{
Log("[TASK PERSISTENCE] New Scheduled Task registered: " + taskName, "#FBBF24");
WriteHistory("SCHTASK_CREATED", taskName, "Detected via Persistence Guard");
NotifyTray("WatchGuard AV Task Guard", "New scheduled task: " + taskName, WinForms.ToolTipIcon.Warning);
}
}
KnownScheduledTasks = tasks;
}
catch { }
}
}
private static Dictionary<string, string> GetCurrentPersistenceEntries()
{
var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
using (RegistryKey key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", false))
{
if (key != null)
{
foreach (string name in key.GetValueNames())
{
dict["REG:" + name] = Convert.ToString(key.GetValue(name));
}
}
}
string startupFolder = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
if (Directory.Exists(startupFolder))
{
foreach (string file in Directory.GetFiles(startupFolder))
{
string fn = Path.GetFileName(file);
if (fn.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
dict["FOLDER:" + fn] = file;
}
}
return dict;
}
private static void RemovePersistenceEntry(string key, string value)
{
try
{
if (key.StartsWith("REG:"))
{
string regName = key.Substring(4);
using (RegistryKey rk = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
{
if (rk != null) rk.DeleteValue(regName, false);
}
}
else if (key.StartsWith("FOLDER:") && File.Exists(value))
{
File.Delete(value);
}
}
catch { }
}
private static HashSet<string> GetCurrentScheduledTasks()
{
var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
try
{
Process p = Process.Start(new ProcessStartInfo("schtasks.exe", "/Query /FO LIST")
{
UseShellExecute = false,
RedirectStandardOutput = true,
CreateNoWindow = true
});
string output = p.StandardOutput.ReadToEnd();
p.WaitForExit(3000);
foreach (string raw in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
{
string line = raw.Trim();
if (line.StartsWith("TaskName:", StringComparison.OrdinalIgnoreCase))
{
string tn = line.Substring(9).Trim();
if (!tn.StartsWith(@"\Microsoft", StringComparison.OrdinalIgnoreCase))
{
set.Add(tn);
}
}
}
}
catch { }
return set;
}
public static void EnqueueFile(string path, string displayName, string source, string precomputedHash, bool highPriority)
{
if (IsExcluded(path)) return;
string hash = precomputedHash ?? ComputeSha256(path);
if (string.IsNullOrEmpty(hash)) return;
lock (MaliciousHashes)
{
if (MaliciousHashes.Contains(hash))
{
Log("[IMMUNE MEMORY BLOCK] Known malicious hash detected offline: " + displayName, "#F87171");
WriteHistory("IMMUNE_BLOCK", path, displayName + " matched malicious_hashes.txt");
NotifyTray("WatchGuard AV Immune Block", "Quarantined known threat: " + displayName, WinForms.ToolTipIcon.Error);
KillAndQuarantine(path);
return;
}
}
lock (CleanHashes)
{
if (CleanHashes.Contains(hash))
{
if (highPriority) Log("[Already Clean (Cached)] " + displayName, "#64748B");
return;
}
}
if (!highPriority && !QueuedHashes.TryAdd(hash, true)) return;
if (highPriority) QueuedHashes[hash] = true;
if (precomputedHash == null && VerifyCodeSignature(path))
{
MarkClean(hash);
if (highPriority) Log("[Verified Publisher Signature] " + displayName, "#4ADE80");
return;
}
ScanTarget target = new ScanTarget
{
FilePath = path,
DisplayName = displayName,
Source = source,
PrecomputedHash = hash,
IsHighPriority = highPriority
};
if (highPriority) HighPriorityQueue.Enqueue(target);
else NormalQueue.Enqueue(target);
QueueSignal.Set();
}
private static void ProcessScanQueue()
{
while (true)
{
try
{
ScanTarget item = null;
if (!HighPriorityQueue.TryDequeue(out item))
{
if (!NormalQueue.TryDequeue(out item))
{
QueueSignal.WaitOne(1000);
continue;
}
}
if (!File.Exists(item.FilePath) || IsExcluded(item.FilePath)) continue;
string hash = item.PrecomputedHash ?? ComputeSha256(item.FilePath);
if (string.IsNullOrEmpty(hash)) continue;
                    lock (MaliciousHashes)
                    {
                        if (MaliciousHashes.Contains(hash))
                        {
                            Log("[IMMUNE MEMORY BLOCK] Known malicious hash in queue: " + item.DisplayName, "#F87171");
                            WriteHistory("IMMUNE_BLOCK", item.FilePath, item.DisplayName + " matched malicious_hashes.txt");
                            NotifyTray("WatchGuard AV Immune Block", "Quarantined known threat: " + item.DisplayName, WinForms.ToolTipIcon.Error);
                            KillAndQuarantine(item.FilePath);
                            continue;
                        }
                    }

lock (CleanHashes)
{
if (CleanHashes.Contains(hash)) continue;
}
if (item.IsHighPriority)
Log("[PRIORITY SCAN] " + item.DisplayName + " (" + item.Source + ")...", "#C084FC");
else
Log("[Scanning] " + item.DisplayName + " (" + item.Source + ")...", "#38BDF8");
bool rateLimited = false;
bool vtUnknown = false;
int vtHits = CheckVirusTotal(hash, item.DisplayName, out rateLimited, out vtUnknown);
if (rateLimited)
{
Log("[Rate Limited] Pausing 20s and re-queuing " + item.DisplayName + "...", "#FBBF24");
bool dummy;
QueuedHashes.TryRemove(hash, out dummy);
Thread.Sleep(20000);
EnqueueFile(item.FilePath, item.DisplayName, item.Source, hash, item.IsHighPriority);
continue;
}
bool haUnknown = true;
int haScore = 0;
if (UseHybridAnalysis)
{
haScore = CheckHybridAnalysis(hash, item.DisplayName, out haUnknown);
}
bool isThreat = UseHybridAnalysis
? ((vtHits > 5) || (vtHits >= 1 && haScore > 25) || (vtHits == 0 && haScore > 50))
: (vtHits > 5);
string haText = UseHybridAnalysis ? (haScore + "%") : "OFF";
if (isThreat)
{
MarkMalicious(hash);
Log("[THREAT] " + item.DisplayName + " -> VT: " + vtHits + " | HA: " + haText, "#F87171");
WriteHistory("THREAT_DETECTED", item.FilePath, item.DisplayName + " (VT: " + vtHits + ", HA: " + haText + ")");
NotifyTray("WatchGuard AV Threat Detected!", item.DisplayName + " flagged (VT: " + vtHits + ")", WinForms.ToolTipIcon.Error);
HandleThreat(item.FilePath, item.DisplayName, hash, vtHits, haScore);
}
                    else if (vtUnknown && (!UseHybridAnalysis || haUnknown) && (item.Source == "Download" || item.Source == "ZIP Download" || item.Source == "Manual Scan"))
                    {
                        Log("[UNKNOWN 404 FILE] Never seen before on VT/HA: " + item.DisplayName, "#FBBF24");
                        WriteHistory("UNKNOWN_404", item.FilePath, item.DisplayName + " prompted for Offline Sandbox");
                        PromptUnknownSandbox(item.FilePath, item.DisplayName, hash);
                    }

else{
Log("[Clean] " + item.DisplayName + " -> VT: " + vtHits + " | HA: " + haText, "#94A3B8");
MarkClean(hash);
}
if (HighPriorityQueue.IsEmpty)
{
QueueSignal.WaitOne(15000);
}
}
catch { }
}
}
private static int CheckVirusTotal(string hash, string fileName, out bool rateLimited, out bool notFound)
{
rateLimited = false;
notFound = false;
try
{
string host = "www" + ".virustotal" + ".com";
string url = "https://" + host + "/api/v3/files/" + hash;
HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Get, url);
req.Headers.Add("x-apikey", VT_ApiKey);
HttpResponseMessage resp = Http.SendAsync(req).GetAwaiter().GetResult();
if ((int)resp.StatusCode == 429) { rateLimited = true; return 0; }
if (resp.StatusCode == HttpStatusCode.NotFound) { notFound = true; return 0; }
if (!resp.IsSuccessStatusCode)
{
Log("[VT Error] " + fileName + ": HTTP " + (int)resp.StatusCode, "#FBBF24");
return 0;
}
string json = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
JavaScriptSerializer serializer = new JavaScriptSerializer();
var root = serializer.Deserialize<Dictionary<string, object>>(json);
var data = (Dictionary<string, object>)root["data"];
var attributes = (Dictionary<string, object>)data["attributes"];
var stats = (Dictionary<string, object>)attributes["last_analysis_stats"];
return Convert.ToInt32(stats["malicious"]);
}
catch { return 0; }
}
private static int CheckHybridAnalysis(string hash, string fileName, out bool notFound)
{
notFound = false;
try
{
string host = "www" + ".hybrid-analysis" + ".com";
string url = "https://" + host + "/api/v2/overview/" + hash;
HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Get, url);
req.Headers.Add("api-key", HA_ApiKey);
req.Headers.Add("user-agent", "Falcon Sandbox");
req.Headers.Add("accept", "application/json");
HttpResponseMessage resp = Http.SendAsync(req).GetAwaiter().GetResult();
if (resp.StatusCode == HttpStatusCode.NotFound) { notFound = true; return 0; }
if (!resp.IsSuccessStatusCode)
{
Log("[HA Error] " + fileName + ": HTTP " + (int)resp.StatusCode, "#FBBF24");
return 0;
}
string json = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
JavaScriptSerializer serializer = new JavaScriptSerializer();
var root = serializer.Deserialize<Dictionary<string, object>>(json);
if (root != null && root.ContainsKey("threat_score") && root["threat_score"] != null)
{
return Convert.ToInt32(root["threat_score"]);
}
return 0;
}
catch { return 0; }
}
private static void PromptUnknownSandbox(string filePath, string displayName, string hash)
{
MessageBoxResult choice = MessageBox.Show(
"UNKNOWN FILE DETECTED (HTTP 404)!\n\n" +
"Target: " + displayName + "\n" +
"Location: " + filePath + "\n\n" +
"This file has NEVER been scanned on VirusTotal or Hybrid Analysis.\n" +
"• Click YES to detonate it safely inside your OFFLINE Windows Sandbox VM.\n" +
"• Click NO to permanently whitelist this file.\n" +
"• Click CANCEL to ignore for now.",
"WatchGuard AV Zero-Day Sandbox",
MessageBoxButton.YesNoCancel,
MessageBoxImage.Question,
MessageBoxResult.Yes,
MessageBoxOptions.DefaultDesktopOnly
);
if (choice == MessageBoxResult.Yes)
{
QueueForOfflineSandbox(filePath);
}
else if (choice == MessageBoxResult.No)
{
MarkClean(hash);
try { File.AppendAllLines(ExclusionsFile, new[] { filePath }); } catch { }
Log("[EXCEPTION ADDED] Whitelisted unknown file: " + displayName, "#4ADE80");
if (UI != null) UI.RefreshLists();
}
}
private static void HandleThreat(string filePath, string displayName, string hash, int vtHits, int haScore)
{
MessageBoxResult choice = MessageBox.Show(
"THREAT DETECTED!\n\n" +
"Target: " + displayName + "\n" +
"File on Disk: " + filePath + "\n" +
"VirusTotal Detections: " + vtHits + "\n" +
"Hybrid Analysis Score: " + (UseHybridAnalysis ? haScore + "%" : "OFF") + "\n\n" +
"• Click YES to Kill & Quarantine immediately.\n" +
"• Click NO to add a Permanent Exception (Whitelist).\n" +
"• Click CANCEL to ignore once.",
"WatchGuard AV Alert",
MessageBoxButton.YesNoCancel,
MessageBoxImage.Warning,
MessageBoxResult.Yes,
MessageBoxOptions.DefaultDesktopOnly
);
if (choice == MessageBoxResult.Yes)
{
KillAndQuarantine(filePath);
}
else if (choice == MessageBoxResult.No)
{
MarkClean(hash);
try { File.AppendAllLines(ExclusionsFile, new[] { filePath }); } catch { }
Log("[EXCEPTION ADDED] Permanently whitelisted: " + displayName, "#4ADE80");
WriteHistory("EXCEPTION_ADDED", filePath, displayName + " whitelisted by user");
if (UI != null) UI.RefreshLists();
}
else
{
Log("[Ignored Once] Dismissed alert for: " + displayName, "#64748B");
WriteHistory("IGNORED_ONCE", filePath, displayName);
}
}


        public static void ManualScanFile(string filePath)
        {
            if (!File.Exists(filePath))
            {
                Log("[MANUAL SCAN] File not found: " + filePath, "#F87171");
                return;
            }

            string hash = ComputeSha256(filePath);
            if (string.IsNullOrEmpty(hash)) return;

            // Force a fresh check even if it was previously in CleanHashes or QueuedHashes
            lock (CleanHashes) { CleanHashes.Remove(hash); }
            bool dummy;
            QueuedHashes.TryRemove(hash, out dummy);

            if (Path.GetExtension(filePath).Equals(".zip", StringComparison.OrdinalIgnoreCase))
            {
                ScanZipArchive(filePath);
            }
            else
            {
                Log("[MANUAL SCAN] Starting deep scan on: " + Path.GetFileName(filePath), "#C084FC");
                EnqueueFile(filePath, Path.GetFileName(filePath), "Manual Scan", null, true);
            }
        }




public static void QueueForOfflineSandbox(string filePath)
{
if (!File.Exists(filePath))
{
Log("[SANDBOX SKIPPED] File not found: " + filePath, "#F87171");
return;
}
if (IsExcluded(filePath))
{
Log("[SANDBOX SKIPPED] File is in Whitelist Exceptions: " + Path.GetFileName(filePath), "#FBBF24");
return;
}
SandboxQueue.Enqueue(filePath);
SandboxSignal.Set();
Log("[SANDBOX QUEUED] Queued for Offline Windows Sandbox: " + Path.GetFileName(filePath), "#38BDF8");
}
private static void ProcessSandboxQueue()
{
while (true)
{
string targetFile;
if (!SandboxQueue.TryDequeue(out targetFile))
{
SandboxSignal.WaitOne(1000);
continue;
}
if (!File.Exists(targetFile)) continue;
try
{
string sandboxRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "WatchGuard_Sandbox");
string stagingDir = Path.Combine(sandboxRoot, "Stage");
string reportDir = Path.Combine(sandboxRoot, "Report");
string droppedExportDir = Path.Combine(reportDir, "Dropped");
foreach (string dir in new[] { stagingDir, reportDir, droppedExportDir })
{
if (Directory.Exists(dir))
{
foreach (string old in Directory.GetFiles(dir))
{
try { File.Delete(old); } catch { }
}
}
Directory.CreateDirectory(dir);
}
string fileName = Path.GetFileName(targetFile);
string stagedFile = Path.Combine(stagingDir, fileName);
File.Copy(targetFile, stagedFile, true);
/*
string monitorScript =
"$out = 'C:\Users\WDAGUtilityAccount\Desktop\Report\analysis.txt'\r\n" +
"$dropExport = 'C:\Users\WDAGUtilityAccount\Desktop\Report\Dropped'\r\n" +
"try {\r\n" +
"    New-Item -ItemType Directory -Path $dropExport -Force | Out-Null\r\n" +
"    $src = 'C:\Users\WDAGUtilityAccount\Desktop\Detonate\" + fileName.Replace("'", "''") + "'\r\n" +
"    New-Item -ItemType Directory -Path 'C:\SandboxRun' -Force | Out-Null\r\n" +
"    $target = 'C:\SandboxRun\" + fileName.Replace("'", "''") + "'\r\n" +
"    Copy-Item -Path $src -Destination $target -Force\r\n" +
"    Unblock-File -Path $target -ErrorAction SilentlyContinue\r\n" +
"    $score = 0\r\n" +
"    $findings = New-Object System.Collections.Generic.List[string]\r\n" +
"    $beforeProcs = (Get-Process).Id\r\n" +
"    $beforeRun = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue).PSObject.Properties.Name\r\n" +
"    $beforeFiles = Get-ChildItem 'C:\Users\WDAGUtilityAccount\AppData' -Recurse -File -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName\r\n" +
"    if ($target -match '\.zip$') {\r\n" +
"        Expand-Archive -Path $target -DestinationPath 'C:\SandboxRun\Unzipped' -Force -ErrorAction SilentlyContinue\r\n" +
"        $exe = Get-ChildItem 'C:\SandboxRun\Unzipped' -Recurse -Include .exe,.bat,.ps1,.vbs,*.msi | Select-Object -First 1\r\n" +
"        if ($exe) { Unblock-File -Path $exe.FullName -ErrorAction SilentlyContinue; Start-Process $exe.FullName -ErrorAction SilentlyContinue }\r\n" +
"    } elseif ($target -match '\.(bat|cmd)$') {\r\n" +
"        Start-Process 'cmd.exe' -ArgumentList "/c \"$target"" -ErrorAction SilentlyContinue\r\n" +
"    } else {\r\n" +
"        Start-Process $target -ErrorAction SilentlyContinue\r\n" +
"    }\r\n" +
"    Start-Sleep -Seconds 15\r\n" +
"    $newProcs = Get-CimInstance Win32_Process | Where-Object { $beforeProcs -notcontains $.ProcessId }\r\n" +
"    foreach ($p in $newProcs) {\r\n" +
"        $pname = $p.Name\r\n" +
"        $cmd = [string]$p.CommandLine\r\n" +
"        if ($pname -match 'conhost|WerFault|SearchProtocolHost|WmiPrvSE|backgroundTaskHost') { continue }\r\n" +
"        if ($pname -match 'powershell|cmd|mshta|rundll32|regsvr32|wscript|cscript|bitsadmin|certutil') {\r\n" +
"            if ($cmd -match '-enc|-encodedcommand|frombase64string|downloadstring|invoke-webrequest|iwr |curl |iex |invoke-expression|add-mppreference|vssadmin|schtasks|reg add|netsh|bitsadmin|-urlcache') {\r\n" +
"                $score += 45\r\n" +
"                $findings.Add("[MALICIOUS COMMAND] $pname ran: $cmd")\r\n" +
"            } elseif ($cmd -match '-w hidden|-windowstyle hidden') {\r\n" +
"                $score += 25\r\n" +
"                $findings.Add("[HIDDEN SHELL] $pname ran hidden: $cmd")\r\n" +
"            } else {\r\n" +
"                $score += 5\r\n" +
"                $findings.Add("[BENIGN SHELL] $pname ran: $cmd")\r\n" +
"            }\r\n" +
"        } else {\r\n" +
"            $score += 10\r\n" +
"            $findings.Add("[PROCESS] Spawned: $pname ($cmd)")\r\n" +
"        }\r\n" +
"    }\r\n" +
"    $afterRun = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue).PSObject.Properties.Name\r\n" +
"    foreach ($r in $afterRun) {\r\n" +
"        if ($beforeRun -notcontains $r) {\r\n" +
"            $score += 45\r\n" +
"            $findings.Add("[PERSISTENCE] Added Startup Registry Key: $r")\r\n" +
"        }\r\n" +
"    }\r\n" +
"    $afterFiles = Get-ChildItem 'C:\Users\WDAGUtilityAccount\AppData' -Recurse -File -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName\r\n" +
"    foreach ($f in $afterFiles) {\r\n" +
"        if ($beforeFiles -notcontains $f -and $f -match '\.(exe|dll|bat|ps1|vbs|scr|cmd)$') {\r\n" +
"            $sig = Get-AuthenticodeSignature -FilePath $f -ErrorAction SilentlyContinue\r\n" +
"            if ($sig -and $sig.Status -eq 'Valid') {\r\n" +
"                $score += 0\r\n" +
"                $findings.Add("[SIGNED DROPPED BINARY] Verified publisher ($($sig.SignerCertificate.Subject)): $f")\r\n" +
"            } else {\r\n" +
"                $rawText = [System.IO.File]::ReadAllText($f)\r\n" +
"                if ($rawText -match 'discord\.com/api/webhooks|CryptUnprotectData|Login Data|Local State') {\r\n" +
"                    $score += 45\r\n" +
"                    $findings.Add("[INFOSTEALER PAYLOAD] Unsigned binary with credential/webhook strings: $f")\r\n" +
"                } else {\r\n" +
"                    $score += 25\r\n" +
"                    $findings.Add("[UNSIGNED DROPPED BINARY] Exported for VT/HA scan: $f")\r\n" +
"                }\r\n" +
"                $exportName = [System.Guid]::NewGuid().ToString('N').Substring(0,6) + '' + [System.IO.Path]::GetFileName($f)\r\n" +
"                Copy-Item -Path $f -Destination (Join-Path $dropExport $exportName) -Force -ErrorAction SilentlyContinue\r\n" +
"            }\r\n" +
"        }\r\n" +
"    }\r\n" +
"    $conns = Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $.RemoteAddress -notmatch '^(0\.0\.0\.0|127\.|::)' }\r\n" +
"    foreach ($c in $conns) {\r\n" +
"        $score += 25\r\n" +
"        $findings.Add("[NETWORK ATTEMPT] Tried connecting to: $($c.RemoteAddress):$($c.RemotePort)")\r\n" +
"    }\r\n" +
"    if ($score -gt 100) { $score = 100 }\r\n" +
"    $summary = @("SCORE=$score", "DONE=1") + $findings\r\n" +
"    $summary | Out-File -FilePath $out -Encoding UTF8\r\n" +
"} catch {\r\n" +
"    @("SCORE=0", "DONE=1", "[AGENT ERROR] $($.Exception.Message)") | Out-File -FilePath $out -Encoding UTF8\r\n" +
"}\r\n" +
"shutdown.exe /s /t 0 /f\r\n";
*/
            string safeFileName = fileName.Replace("'", "''");
            string monitorScript = @"$out = 'C:\Users\WDAGUtilityAccount\Desktop\Report\analysis.txt'
$dropExport = 'C:\Users\WDAGUtilityAccount\Desktop\Report\Dropped'
try {
    New-Item -ItemType Directory -Path $dropExport -Force | Out-Null
    $src = 'C:\Users\WDAGUtilityAccount\Desktop\Detonate\{FILE_NAME}'
    New-Item -ItemType Directory -Path 'C:\SandboxRun' -Force | Out-Null
    $target = 'C:\SandboxRun\{FILE_NAME}'
    Copy-Item -Path $src -Destination $target -Force
    Unblock-File -Path $target -ErrorAction SilentlyContinue
    $score = 0
    $findings = New-Object System.Collections.Generic.List[string]
    $beforeProcs = (Get-Process).Id
    $beforeRun = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue).PSObject.Properties.Name
    $beforeFiles = Get-ChildItem 'C:\Users\WDAGUtilityAccount\AppData' -Recurse -File -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
    if ($target -match '\.zip$') {
        Expand-Archive -Path $target -DestinationPath 'C:\SandboxRun\Unzipped' -Force -ErrorAction SilentlyContinue
        $exe = Get-ChildItem 'C:\SandboxRun\Unzipped' -Recurse -Include *.exe,*.bat,*.ps1,*.vbs,*.msi | Select-Object -First 1
        if ($exe) { Unblock-File -Path $exe.FullName -ErrorAction SilentlyContinue; Start-Process $exe.FullName -ErrorAction SilentlyContinue }
    } elseif ($target -match '\.(bat|cmd)$') {
        Start-Process 'cmd.exe' -ArgumentList '/c ""$target""' -ErrorAction SilentlyContinue
    } else {
        Start-Process $target -ErrorAction SilentlyContinue
    }
    Start-Sleep -Seconds 15
    $newProcs = Get-CimInstance Win32_Process | Where-Object { $beforeProcs -notcontains $_.ProcessId }
    foreach ($p in $newProcs) {
        $pname = $p.Name
        $cmd = [string]$p.CommandLine
        if ($pname -match 'conhost|WerFault|SearchProtocolHost|WmiPrvSE|backgroundTaskHost') { continue }
        $score += 10
        $findings.Add(""[PROCESS] Spawned: $pname ($cmd)"")
    }
    $afterRun = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue).PSObject.Properties.Name
    foreach ($r in $afterRun) {
        if ($beforeRun -notcontains $r) {
            $score += 45
            $findings.Add(""[PERSISTENCE] Added Startup Registry Key: $r"")
        }
    }
    $afterFiles = Get-ChildItem 'C:\Users\WDAGUtilityAccount\AppData' -Recurse -File -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
    foreach ($f in $afterFiles) {
        if ($beforeFiles -notcontains $f -and $f -match '\.(exe|dll|bat|ps1|vbs|scr|cmd)$') {
            $score += 25
            $findings.Add(""[UNSIGNED DROPPED BINARY] Exported for VT/HA scan: $f"")
            $exportName = [System.Guid]::NewGuid().ToString('N').Substring(0,6) + '_' + [System.IO.Path]::GetFileName($f)
            Copy-Item -Path $f -Destination (Join-Path $dropExport $exportName) -Force -ErrorAction SilentlyContinue
        }
    }
    $conns = Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress -notmatch '^(0\.0\.0\.0|127\.|::)' }
    foreach ($c in $conns) {
        $score += 25
        $findings.Add(""[NETWORK ATTEMPT] Tried connecting to: $($c.RemoteAddress):$($c.RemotePort)"")
    }
    if ($score -gt 100) { $score = 100 }
    $summary = @(""SCORE=$score"", ""DONE=1"") + $findings
    $summary | Out-File -FilePath $out -Encoding UTF8
} catch {
    @(""SCORE=0"", ""DONE=1"", ""[AGENT ERROR] $($_.Exception.Message)"") | Out-File -FilePath $out -Encoding UTF8
}
shutdown.exe /s /t 0 /f";
            monitorScript = monitorScript.Replace("{FILE_NAME}", safeFileName);
File.WriteAllText(Path.Combine(stagingDir, "agent.ps1"), monitorScript);
string wsbPath = Path.Combine(sandboxRoot, "detonate_offline.wsb");
/*
string wsbXml =
"\r\n" +
"  Disable\r\n" +
"  Disable\r\n" +
"  Enable\r\n" +
"  Disable\r\n" +
"  Disable\r\n" +
"  \r\n" +
"    \r\n" +
"      " + stagingDir + "\r\n" +
"      C:\Users\WDAGUtilityAccount\Desktop\Detonate\r\n" +
"      true\r\n" +
"    \r\n" +
"    \r\n" +
"      " + reportDir + "\r\n" +
"      C:\Users\WDAGUtilityAccount\Desktop\Report\r\n" +
"      false\r\n" +
"    \r\n" +
"  \r\n" +
"  \r\n" +
"    cmd.exe /c "for /L %i in (1,1,15) do (if exist C:\Users\WDAGUtilityAccount\Desktop\Detonate\agent.ps1 (powershell.exe -ExecutionPolicy Bypass -File C:\Users\WDAGUtilityAccount\Desktop\Detonate\agent.ps1 & exit) else (timeout /t 1 /nobreak >nul))"\r\n" +
"  \r\n" +
"";
*/
string wsbXml = @"<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>Disable</Networking>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{STAGING_DIR}</HostFolder>
      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\Detonate</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{REPORT_DIR}</HostFolder>
      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\Report</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>cmd.exe /c for /L %i in (1,1,15) do (if exist C:\Users\WDAGUtilityAccount\Desktop\Detonate\agent.ps1 (powershell.exe -ExecutionPolicy Bypass -File C:\Users\WDAGUtilityAccount\Desktop\Detonate\agent.ps1 &amp; exit) else (timeout /t 1 /nobreak ^&gt;nul))</Command>
  </LogonCommand>
</Configuration>";
wsbXml = wsbXml.Replace("{STAGING_DIR}", stagingDir).Replace("{REPORT_DIR}", reportDir);
File.WriteAllText(wsbPath, wsbXml);
Log("[SANDBOX DETONATING] Running behavioral analysis on " + fileName + " (Offline VM)...", "#38BDF8");
Process.Start(new ProcessStartInfo(wsbPath) { UseShellExecute = true });
string reportFile = Path.Combine(reportDir, "analysis.txt");
for (int sec = 0; sec < 90; sec++)
{
if (File.Exists(reportFile))
{
try
{
string content = File.ReadAllText(reportFile);
if (content.Contains("DONE=1")) break;
}
catch { }
}
Thread.Sleep(1000);
}
Thread.Sleep(500);
if (File.Exists(reportFile))
{
string[] lines = File.ReadAllLines(reportFile);
int sbScore = 0;
var details = new System.Collections.Generic.List<string>();
foreach (string line in lines)
{
string clean = line.Trim();
if (clean.StartsWith("SCORE=")) int.TryParse(clean.Substring(6), out sbScore);
else if (clean == "DONE=1" || string.IsNullOrEmpty(clean)) continue;
else details.Add(clean);
}
string resHex = sbScore >= 40 ? "#F87171" : (sbScore > 0 ? "#FBBF24" : "#4ADE80");
Log("[SANDBOX REPORT] " + fileName + " -> Behavioral Score: " + sbScore + "% (" + details.Count + " events)", resHex);
foreach (string d in details)
{
Log("   -> " + d, "#CBD5E1");
}
WriteHistory("SANDBOX_REPORT", targetFile, "Score: " + sbScore + "% | " + string.Join("; ", details));
if (Directory.Exists(droppedExportDir))
{
foreach (string droppedFile in Directory.GetFiles(droppedExportDir))
{
string dropDisplay = "SandboxDrop(" + fileName + ") -> " + Path.GetFileName(droppedFile);
Log("[SANDBOX DROP SCAN] Sending unsigned dropped binary to VirusTotal/HA: " + Path.GetFileName(droppedFile), "#C084FC");
EnqueueFile(droppedFile, dropDisplay, "Sandbox Dropped File", null, true);
}
}
if (sbScore >= 40)
{
NotifyTray("WatchGuard AV Sandbox Verdict", fileName + " scored " + sbScore + "% malicious behavior!", WinForms.ToolTipIcon.Error);
string summaryText = string.Join("\n", details);
MessageBoxResult choice = MessageBox.Show(
"OFFLINE SANDBOX DETECTED MALICIOUS BEHAVIOR!\n\n" +
"File: " + fileName + "\n" +
"Behavioral Threat Score: " + sbScore + "%\n\n" +
"Observed Actions:\n" + summaryText + "\n\n" +
"Click YES to Quarantine this file immediately.",
"WatchGuard AV Sandbox Verdict",
MessageBoxButton.YesNo,
MessageBoxImage.Warning,
MessageBoxResult.Yes,
MessageBoxOptions.DefaultDesktopOnly
);
if (choice == MessageBoxResult.Yes)
{
string h = ComputeSha256(targetFile);
if (!string.IsNullOrEmpty(h)) MarkMalicious(h);
KillAndQuarantine(targetFile);
}
}
}
else
{
Log("[SANDBOX REPORT] Timed out waiting for VM report on: " + fileName, "#FBBF24");
}
}
catch (Exception ex)
{
Log("[SANDBOX ERROR] " + ex.Message, "#F87171");
}
}
}
public static void ScanUrlAsync(string rawUrl)
{
if (string.IsNullOrWhiteSpace(rawUrl)) return;
string url = rawUrl.Trim();
if (!url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
{
url = "http://" + url;
}
Task.Run(() =>
{
Log("[URL SCAN] Checking reputation on VirusTotal: " + url, "#38BDF8");
int malicious = 0;
int suspicious = 0;
bool unknown = false;
if (QueryVirusTotalUrl(url, out malicious, out suspicious, out unknown))
{
if (malicious >= 1 || suspicious >= 2)
{
Log("[MALICIOUS URL] Flagged by " + malicious + " engines (" + suspicious + " suspicious): " + url, "#F87171");
WriteHistory("MALICIOUS_URL", url, "Malicious: " + malicious + ", Suspicious: " + suspicious);
NotifyTray("WatchGuard AV Malicious URL", "Flagged by " + malicious + " engines: " + url, WinForms.ToolTipIcon.Error);
string host = GetHostFromUrl(url);
MessageBoxResult choice = MessageBox.Show(
"MALICIOUS / PHISHING URL DETECTED!\n\n" +
"URL: " + url + "\n" +
"Domain: " + host + "\n" +
"Malicious Detections: " + malicious + "\n" +
"Suspicious Detections: " + suspicious + "\n\n" +
"Click YES to block this domain in your Windows hosts file (0.0.0.0).",
"WatchGuard AV URL Guard",
MessageBoxButton.YesNo,
MessageBoxImage.Warning,
MessageBoxResult.Yes,
MessageBoxOptions.DefaultDesktopOnly
);
if (choice == MessageBoxResult.Yes && !string.IsNullOrEmpty(host))
{
BlockDomainInHosts(host);
}
}
else if (unknown)
{
Log("[URL UNKNOWN] URL not yet indexed in VirusTotal: " + url, "#FBBF24");
}
else
{
Log("[URL CLEAN] 0 detections for: " + url, "#4ADE80");
}
}
});
}
private static bool QueryVirusTotalUrl(string url, out int malicious, out int suspicious, out bool notFound)
{
malicious = 0;
suspicious = 0;
notFound = false;
try
{
byte[] urlBytes = System.Text.Encoding.UTF8.GetBytes(url);
string urlId = Convert.ToBase64String(urlBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
string host = "www" + ".virustotal" + ".com";
string endpoint = "https://" + host + "/api/v3/urls/" + urlId;
HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Get, endpoint);
req.Headers.Add("x-apikey", VT_ApiKey);
HttpResponseMessage resp = Http.SendAsync(req).GetAwaiter().GetResult();
if (resp.StatusCode == HttpStatusCode.NotFound)
{
Log("[URL SCAN] New URL — submitting to VirusTotal for live analysis...", "#38BDF8");
var form = new FormUrlEncodedContent(new[] { new KeyValuePair<string, string>("url", url) });
HttpRequestMessage postReq = new HttpRequestMessage(HttpMethod.Post, "https://" + host + "/api/v3/urls") { Content = form };
postReq.Headers.Add("x-apikey", VT_ApiKey);
HttpResponseMessage postResp = Http.SendAsync(postReq).GetAwaiter().GetResult();
if (!postResp.IsSuccessStatusCode)
{
notFound = true;
return true;
}
Thread.Sleep(5000);
HttpRequestMessage retryReq = new HttpRequestMessage(HttpMethod.Get, endpoint);
retryReq.Headers.Add("x-apikey", VT_ApiKey);
resp = Http.SendAsync(retryReq).GetAwaiter().GetResult();
if (resp.StatusCode == HttpStatusCode.NotFound)
{
notFound = true;
return true;
}
}
if ((int)resp.StatusCode == 429)
{
Log("[URL Scan Rate Limited] VirusTotal free quota busy — wait 15s and retry.", "#FBBF24");
return false;
}
if (!resp.IsSuccessStatusCode)
{
Log("[URL Scan Error] HTTP " + (int)resp.StatusCode + " (check VT API key)", "#FBBF24");
return false;
}
string json = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
JavaScriptSerializer serializer = new JavaScriptSerializer();
var root = serializer.Deserialize<Dictionary<string, object>>(json);
var data = (Dictionary<string, object>)root["data"];
var attributes = (Dictionary<string, object>)data["attributes"];
var stats = (Dictionary<string, object>)attributes["last_analysis_stats"];
malicious = Convert.ToInt32(stats["malicious"]);
suspicious = Convert.ToInt32(stats["suspicious"]);
return true;
}
catch (Exception ex)
{
string realErr = (ex.InnerException != null) ? ex.InnerException.Message : ex.Message;
Log("[URL Scan Exception] " + realErr, "#FBBF24");
return false;
}
}
private static void MonitorDnsCache()
{
SeedExistingDnsCache();
Log("[DNS C2 Guard] Monitoring high-risk TLDs for infostealer/phishing callbacks...", "#4ADE80");
while (true)
{
Thread.Sleep(12000);
try
{
foreach (string domain in GetCurrentDnsDomains())
{
if (!CheckedDomains.TryAdd(domain, true)) continue;
if (!IsHighRiskDomain(domain)) continue;
Log("[DNS WATCH] Inspecting high-risk domain resolution: " + domain, "#C084FC");
int mal = 0, susp = 0;
bool unk = false;
if (QueryVirusTotalUrl("http://" + domain + "/", out mal, out susp, out unk))
{
if (mal >= 1 || susp >= 2)
{
Log("[C2 / PHISHING ALERT] PC contacted malicious domain: " + domain + " (" + mal + " hits)", "#F87171");
WriteHistory("DNS_C2_DETECTED", domain, "VT Malicious: " + mal);
NotifyTray("WatchGuard AV C2 Domain Alert", "Blocked/flagged C2 callback: " + domain, WinForms.ToolTipIcon.Error);
MessageBoxResult res = MessageBox.Show(
"MALICIOUS C2 / PHISHING DOMAIN RESOLVED ON YOUR PC!\n\n" +
"Domain: " + domain + "\n" +
"VirusTotal Detections: " + mal + "\n\n" +
"Click YES to sinkhole & block this domain immediately in your Windows hosts file.",
"WatchGuard AV Network Guard",
MessageBoxButton.YesNo,
MessageBoxImage.Warning,
MessageBoxResult.Yes,
MessageBoxOptions.DefaultDesktopOnly
);
if (res == MessageBoxResult.Yes)
{
BlockDomainInHosts(domain);
}
}
}
Thread.Sleep(16000);
}
}
catch { }
}
}
private static void SeedExistingDnsCache()
{
foreach (string d in GetCurrentDnsDomains())
{
CheckedDomains[d] = true;
}
}
private static IEnumerable<string> GetCurrentDnsDomains()
{
var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
try
{
Process p = Process.Start(new ProcessStartInfo("ipconfig.exe", "/displaydns")
{
UseShellExecute = false,
RedirectStandardOutput = true,
CreateNoWindow = true
});
string output = p.StandardOutput.ReadToEnd();
p.WaitForExit(3000);
foreach (string rawLine in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
{
string line = rawLine.Trim();
if (line.StartsWith("Record Name", StringComparison.OrdinalIgnoreCase))
{
int colon = line.IndexOf(':');
if (colon > 0 && colon + 1 < line.Length)
{
string host = line.Substring(colon + 1).Trim().TrimEnd('.');
if (host.Contains(".")) domains.Add(host);
}
}
}
}
catch { }
return domains;
}
private static bool IsHighRiskDomain(string domain)
{
string lower = domain.ToLowerInvariant();
if (lower.EndsWith(".local") || lower.EndsWith(".arpa") || lower.EndsWith(".microsoft.com") || lower.EndsWith(".windows.com")) return false;
foreach (string tld in HighRiskTlds)
{
if (lower.EndsWith(tld)) return true;
}
return false;
}
private static string GetHostFromUrl(string url)
{
try { return new Uri(url).Host; }
catch { return ""; }
}
private static void BlockDomainInHosts(string domain)
{
try
{
string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
string existing = File.Exists(hostsPath) ? File.ReadAllText(hostsPath) : "";
if (existing.IndexOf(domain, StringComparison.OrdinalIgnoreCase) < 0)
{
File.AppendAllText(hostsPath, Environment.NewLine + "0.0.0.0 " + domain + " # Blocked by WatchGuard AV" + Environment.NewLine);
Process.Start(new ProcessStartInfo("ipconfig.exe", "/flushdns") { UseShellExecute = false, CreateNoWindow = true }).WaitForExit(2000);
Log("[SINKHOLED] Blocked malicious domain in hosts file & flushed DNS: " + domain, "#4ADE80");
WriteHistory("DOMAIN_BLOCKED", domain, "Sinkholed to 0.0.0.0 in hosts file");
}
}
catch (Exception ex)
{
Log("[Hosts Block Error] Run WatchGuard AV as Administrator to block domains in hosts file: " + ex.Message, "#F87171");
}
}
public static void KillAndQuarantine(string filePath)
{
try
{
foreach (Process p in Process.GetProcesses())
{
try
{
if (string.Equals(p.MainModule.FileName, filePath, StringComparison.OrdinalIgnoreCase))
{
p.Kill();
p.WaitForExit(3000);
Log("[Killed] Terminated process PID " + p.Id, "#FBBF24");
}
}
catch { }
}
if (File.Exists(filePath))
{
string qName = DateTime.Now.ToString("yyyyMMdd_HHmmss_") + Path.GetFileName(filePath) + ".quarantined";
string dest = Path.Combine(QuarantineDir, qName);
File.Move(filePath, dest);
File.WriteAllText(dest + ".meta", filePath);
Log("[QUARANTINED] Moved to " + dest, "#4ADE80");
WriteHistory("QUARANTINED", filePath, "Saved as " + qName);
if (UI != null) UI.RefreshLists();
}
}
catch (Exception ex)
{
Log("[Quarantine Error] Could not move file (run as Administrator): " + ex.Message, "#F87171");
}
}
public static bool IsAutoStartEnabled()
{
try
{
Process check = Process.Start(new ProcessStartInfo("schtasks.exe", "/Query /TN \"WatchGuardAV_AutoStart\"")
{
UseShellExecute = false,
RedirectStandardOutput = true,
RedirectStandardError = true,
CreateNoWindow = true
});
check.WaitForExit();
return check.ExitCode == 0;
}
catch { return false; }
}
public static void ToggleAutoStartTask()
{
try
{
string taskName = "WatchGuardAV_AutoStart";
if (IsAutoStartEnabled())
{
Process.Start(new ProcessStartInfo("schtasks.exe", "/Delete /TN \"" + taskName + "\" /F") { UseShellExecute = false, CreateNoWindow = true }).WaitForExit();
Log("[Auto-Start] Disabled Windows boot startup task.", "#FBBF24");
}
else
{
string exePath = Process.GetCurrentProcess().MainModule.FileName;
string args = "/Create /TN \"" + taskName + "\" /TR \"" + exePath + "\" /SC ONLOGON /RL HIGHEST /F";
Process create = Process.Start(new ProcessStartInfo("schtasks.exe", args)
{
UseShellExecute = false,
RedirectStandardError = true,
CreateNoWindow = true
});
string err = create.StandardError.ReadToEnd();
create.WaitForExit();
if (create.ExitCode == 0)
Log("[Auto-Start] Enabled! Launches automatically as Admin on login.", "#4ADE80");
else
Log("[Auto-Start Error] " + (string.IsNullOrWhiteSpace(err) ? "Run WatchGuard AV as Administrator first." : err.Trim()), "#F87171");
}
if (UI != null) UI.UpdateStats();
}
catch (Exception ex)
{
Log("[Auto-Start Exception] " + ex.Message, "#F87171");
}
}
public static bool IsExcluded(string filePath)
{
if (string.IsNullOrEmpty(filePath) || !File.Exists(ExclusionsFile)) return false;
if (filePath.Equals(Process.GetCurrentProcess().MainModule.FileName, StringComparison.OrdinalIgnoreCase)) return true;

try
{
foreach (string line in File.ReadAllLines(ExclusionsFile))
{
string rule = line.Trim();
if (string.IsNullOrEmpty(rule) || rule.StartsWith("#")) continue;
if (filePath.IndexOf(rule, StringComparison.OrdinalIgnoreCase) >= 0) return true;
}
}
catch { }
return false;
}
[DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
private static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, IntPtr pWVTData);
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
private struct WINTRUST_FILE_INFO
{
public uint cbStruct;
[MarshalAs(UnmanagedType.LPTStr)] public string pcwszFilePath;
public IntPtr hFile;
public IntPtr pgKnownSubject;
}
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
private struct WINTRUST_DATA
{
public uint cbStruct;
public IntPtr pPolicyCallbackData;
public IntPtr pSIPClientData;
public uint dwUIChoice;
public uint fdwRevocationChecks;
public uint dwUnionChoice;
public IntPtr pFile;
public uint dwStateAction;
public IntPtr hWVTStateData;
public IntPtr pwszURLReference;
public uint dwProvFlags;
public uint dwUIContext;
}
public static bool VerifyCodeSignature(string filePath)
{
IntPtr filePtr = IntPtr.Zero;
IntPtr dataPtr = IntPtr.Zero;
try
{
Guid actionId = new Guid("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}");
WINTRUST_FILE_INFO fileInfo = new WINTRUST_FILE_INFO
{
cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
pcwszFilePath = filePath,
hFile = IntPtr.Zero,
pgKnownSubject = IntPtr.Zero
};
filePtr = Marshal.AllocCoTaskMem(Marshal.SizeOf(fileInfo));
Marshal.StructureToPtr(fileInfo, filePtr, false);
WINTRUST_DATA trustData = new WINTRUST_DATA
{
cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
dwUIChoice = 2,
fdwRevocationChecks = 0,
dwUnionChoice = 1,
pFile = filePtr,
dwStateAction = 0,
dwProvFlags = 0x00000010
};
dataPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf(trustData));
Marshal.StructureToPtr(trustData, dataPtr, false);
return WinVerifyTrust(IntPtr.Zero, actionId, dataPtr) == 0;
}
catch { return false; }
finally
{
if (filePtr != IntPtr.Zero) Marshal.FreeCoTaskMem(filePtr);
if (dataPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(dataPtr);
}
}
public static string ComputeSha256(string filePath)
{
for (int attempt = 0; attempt < 15; attempt++)
{
try
{
using (FileStream stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
using (SHA256 sha = SHA256.Create())
{
byte[] hashBytes = sha.ComputeHash(stream);
return BitConverter.ToString(hashBytes).Replace("-", "").ToLowerInvariant();
}
}
catch (IOException) { Thread.Sleep(500); }
catch { return null; }
}
return null;
}

        public static void LoadHashCache()
        {
            lock (MaliciousHashes)
            {
                MaliciousHashes.Clear();
                if (File.Exists(MaliciousCacheFile))
                {
                    foreach (string raw in File.ReadAllLines(MaliciousCacheFile))
                    {
                        string h = raw.Trim().ToLowerInvariant();
                        if (h.Length == 64 && !h.StartsWith("#"))
                        {
                            MaliciousHashes.Add(h);
                        }
                    }
                }
            }

            lock (CleanHashes)
            {
                CleanHashes.Clear();
                if (File.Exists(CacheFile))
                {
                    foreach (string raw in File.ReadAllLines(CacheFile))
                    {
                        string h = raw.Trim().ToLowerInvariant();
                        if (h.Length == 64 && !h.StartsWith("#"))
                        {
                            lock (MaliciousHashes)
                            {
                                if (MaliciousHashes.Contains(h)) continue;
                            }
                            CleanHashes.Add(h);
                        }
                    }
                }
            }

            if (UI != null) UI.UpdateStats();
        }


        public static void MarkClean(string hash)
        {
            if (string.IsNullOrEmpty(hash)) return;
           
            lock (CleanHashes)
            {
                if (CleanHashes.Add(hash))
                {
                    File.WriteAllLines(CacheFile, CleanHashes);
                }
            }
            if (UI != null) UI.UpdateStats();
        }

        public static void MarkMalicious(string hash)
        {               

            
            lock (CleanHashes)
            {
                if (CleanHashes.Remove(hash))
                {
                    File.WriteAllLines(CacheFile, CleanHashes);
                }
            }
            lock (MaliciousHashes)
            {
                if (MaliciousHashes.Add(hash))
                {
                    File.WriteAllLines(MaliciousCacheFile, MaliciousHashes);
                }
            }
            if (UI != null) UI.UpdateStats();
        }

public static void WriteHistory(string action, string target, string details)
{
try
{
string line = "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] [" + action + "] " + target + " | " + details;
File.AppendAllLines(HistoryLogFile, new[] { line });
if (UI != null) UI.RefreshLists();
}
catch { }
}
public static void NotifyTray(string title, string message, WinForms.ToolTipIcon icon)
{
if (UI != null) UI.ShowTrayBalloon(title, message, icon);
}
public static void Log(string message, string hexColor)
{
if (UI != null)
{
UI.AppendLog("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + message, hexColor);
}
}
}
public class MainWindow : Window
{
private RichTextBox logBox;
private ListBox quarantineList;
private ListBox exceptionsList;
private ListBox historyList;
private TextBlock cardTrustedVal, cardImmuneVal, cardCachesVal, cardQuarantineVal;
private Button btnAutoStart, btnHybrid, btnDownloads, btnCache;
private Grid viewDashboard, viewQuarantine, viewExceptions, viewHistory;

private Grid viewProcesses;
private ListBox processList;
private List<string> processPaths = new List<string>();

private WinForms.NotifyIcon trayIcon;
private bool isExiting = false;
public MainWindow()
{
Title = "WatchGuard AV v7.0";
Width = 1120;
Height = 680;
MinWidth = 940;
MinHeight = 560;
WindowStartupLocation = WindowStartupLocation.CenterScreen;
Background = BrushFromHex("#0B0F19");
FontFamily = new System.Windows.Media.FontFamily("Segoe UI");
try
{
string exePath = Process.GetCurrentProcess().MainModule.FileName;
Icon appIcon = System.Drawing.Icon.ExtractAssociatedIcon(exePath);
if (appIcon != null)
{
using (MemoryStream ms = new MemoryStream())
{
appIcon.Save(ms);
ms.Position = 0;
this.Icon = BitmapFrame.Create(ms, BitmapCreateOptions.None, BitmapCacheOption.OnLoad);
}
}
SetupTrayIcon(appIcon ?? SystemIcons.Shield);
}
catch
{
SetupTrayIcon(SystemIcons.Shield);
}
BuildLayout();
AllowDrop = true;
Drop += (s, e) =>
{
    if (e.Data.GetDataPresent(DataFormats.FileDrop))
    {
        string[] files = (string[])e.Data.GetData(DataFormats.FileDrop);
        if (files != null)
        {
            foreach (string f in files)
            {
                if (File.Exists(f)) Task.Run(() => Engine.ManualScanFile(f));
            }
        }
    }
};

Closing += (s, e) =>
{
if (!isExiting)
{
e.Cancel = true;
Hide();
ShowTrayBalloon("WatchGuard AV Minimized to Tray", "Real-time full-system & immune protection continues silently in the background.", WinForms.ToolTipIcon.Info);
}
};
Loaded += (s, e) =>
{
RefreshLists();
UpdateStats();
Engine.StartBackgroundServices();
};
}
private void SetupTrayIcon(Icon icon)
{
trayIcon = new WinForms.NotifyIcon();
trayIcon.Icon = icon;
trayIcon.Text = "WatchGuard AV v7.0 — Active Protection";
trayIcon.Visible = true;
trayIcon.DoubleClick += (s, e) => RestoreFromTray();
var menu = new WinForms.ContextMenuStrip();
menu.Items.Add("Open WatchGuard Dashboard", null, (s, e) => RestoreFromTray());
menu.Items.Add("Sweep Downloads", null, (s, e) => Task.Run(() => Engine.SweepDownloadsFolder()));
menu.Items.Add("Sweep Browser Cache", null, (s, e) => Task.Run(() => Engine.SweepAllBrowserCaches()));
menu.Items.Add("-");
menu.Items.Add("Exit WatchGuard AV", null, (s, e) =>
{
isExiting = true;
trayIcon.Visible = false;
trayIcon.Dispose();
Application.Current.Shutdown();
});
trayIcon.ContextMenuStrip = menu;
}
private void RestoreFromTray()
{
Show();
WindowState = WindowState.Normal;
Activate();
}
public void ShowTrayBalloon(string title, string text, WinForms.ToolTipIcon icon)
{
Dispatcher.BeginInvoke(new Action(() =>
{
if (trayIcon != null && trayIcon.Visible)
{
trayIcon.ShowBalloonTip(4000, title, text, icon);
}
}));
}
private SolidColorBrush BrushFromHex(string hex)
{
return (SolidColorBrush)(new BrushConverter().ConvertFrom(hex));
}
private void BuildLayout()
{
Grid root = new Grid();
root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(230) });
root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
Border sidebar = new Border
{
Background = BrushFromHex("#111827"),
BorderBrush = BrushFromHex("#1E293B"),
BorderThickness = new Thickness(0, 0, 1, 0),
Padding = new Thickness(18, 22, 18, 18)
};
DockPanel sideDock = new DockPanel();
StackPanel brandBox = new StackPanel { Margin = new Thickness(0, 0, 0, 26) };
brandBox.Children.Add(new TextBlock
{
Text = "WatchGuard AV",
FontSize = 20,
FontWeight = FontWeights.Bold,
Foreground = System.Windows.Media.Brushes.White
});
brandBox.Children.Add(new TextBlock
{
Text = "v7.0 Full-System EDR",
FontSize = 12,
Foreground = BrushFromHex("#38BDF8"),
Margin = new Thickness(0, 2, 0, 0)
});
DockPanel.SetDock(brandBox, Dock.Top);
sideDock.Children.Add(brandBox);
btnAutoStart = MakePillButton("Boot Auto-Start: Checking...", "#1E293B", "#E2E8F0");
btnAutoStart.Click += (s, e) => Task.Run(() => Engine.ToggleAutoStartTask());
DockPanel.SetDock(btnAutoStart, Dock.Bottom);
sideDock.Children.Add(btnAutoStart);
btnHybrid = MakePillButton(Engine.UseHybridAnalysis ? "Hybrid Analysis: ON" : "Hybrid Analysis: OFF", Engine.UseHybridAnalysis ? "#059669" : "#1E293B", "#FFFFFF");
btnHybrid.Margin = new Thickness(0, 0, 0, 8);
btnHybrid.Click += (s, e) =>
{
Engine.UseHybridAnalysis = !Engine.UseHybridAnalysis;
Engine.SaveConfig();
btnHybrid.Content = Engine.UseHybridAnalysis ? "Hybrid Analysis: ON" : "Hybrid Analysis: OFF";
btnHybrid.Background = BrushFromHex(Engine.UseHybridAnalysis ? "#059669" : "#1E293B");
Engine.Log("[Settings] Hybrid Analysis cloud scoring saved as " + (Engine.UseHybridAnalysis ? "ON" : "OFF"), "#38BDF8");
};
DockPanel.SetDock(btnHybrid, Dock.Bottom);
sideDock.Children.Add(btnHybrid);
            StackPanel navStack = new StackPanel();
            Button navDash = MakeNavButton("Dashboard & Feed", true);
            Button navProc = MakeNavButton("Live Processes", false);
            Button navQuar = MakeNavButton("Quarantine Vault", false);
            Button navExcl = MakeNavButton("Whitelist Exceptions", false);
            Button navHist = MakeNavButton("Audit History", false);

            Button[] allNavs = new[] { navDash, navProc, navQuar, navExcl, navHist };
            navDash.Click += (s, e) => SwitchView(0, allNavs);
            navProc.Click += (s, e) => SwitchView(1, allNavs);
            navQuar.Click += (s, e) => SwitchView(2, allNavs);
            navExcl.Click += (s, e) => SwitchView(3, allNavs);
            navHist.Click += (s, e) => SwitchView(4, allNavs);

            navStack.Children.Add(navDash);
            navStack.Children.Add(navProc);
            navStack.Children.Add(navQuar);
            navStack.Children.Add(navExcl);
            navStack.Children.Add(navHist);
            sideDock.Children.Add(navStack);

            sidebar.Child = sideDock;
            Grid.SetColumn(sidebar, 0);
            root.Children.Add(sidebar);

            Grid contentHost = new Grid { Margin = new Thickness(24, 20, 24, 20) };
            Grid.SetColumn(contentHost, 1);

            viewDashboard = BuildDashboardView();
            viewProcesses = BuildProcessesView();
            viewQuarantine = BuildQuarantineView();
            viewExceptions = BuildExceptionsView();
            viewHistory = BuildHistoryView();

            viewProcesses.Visibility = Visibility.Collapsed;
            viewQuarantine.Visibility = Visibility.Collapsed;
            viewExceptions.Visibility = Visibility.Collapsed;
            viewHistory.Visibility = Visibility.Collapsed;

            contentHost.Children.Add(viewDashboard);
            contentHost.Children.Add(viewProcesses);
            contentHost.Children.Add(viewQuarantine);
            contentHost.Children.Add(viewExceptions);
            contentHost.Children.Add(viewHistory);

            root.Children.Add(contentHost);
            Content = root;

}

private Grid BuildDashboardView()
{
Grid g = new Grid();
g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
g.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
Border statusCard = new Border
{
Background = BrushFromHex("#0F2922"),
BorderBrush = BrushFromHex("#15803D"),
BorderThickness = new Thickness(1),
CornerRadius = new CornerRadius(10),
Padding = new Thickness(16, 12, 16, 12),
Margin = new Thickness(0, 0, 0, 16)
};
StackPanel stRow = new StackPanel { Orientation = Orientation.Horizontal };
stRow.Children.Add(new TextBlock { Text = "● ", Foreground = BrushFromHex("#4ADE80"), FontSize = 14, VerticalAlignment = VerticalAlignment.Center });
stRow.Children.Add(new TextBlock { Text = "REAL-TIME PROTECTION ACTIVE  •  FULL-SYSTEM EDR, IMMUNE MEMORY & OFFLINE SANDBOX", Foreground = BrushFromHex("#DCFCE7"), FontWeight = FontWeights.SemiBold, FontSize = 13, VerticalAlignment = VerticalAlignment.Center });
statusCard.Child = stRow;
Grid.SetRow(statusCard, 0);
g.Children.Add(statusCard);
Grid cards = new Grid { Margin = new Thickness(0, 0, 0, 16) };
cards.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
cards.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
cards.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
cards.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
cards.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
cards.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
cards.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
Border c1 = MakeStatCard("TRUSTED HASHES", "0", "#38BDF8", out cardTrustedVal);
Border c2 = MakeStatCard("IMMUNE MEMORY", "0", "#FBBF24", out cardImmuneVal);
Border c3 = MakeStatCard("BROWSER CACHES", "0", "#C084FC", out cardCachesVal);
Border c4 = MakeStatCard("QUARANTINED", "0", "#F87171", out cardQuarantineVal);
Grid.SetColumn(c1, 0); cards.Children.Add(c1);
Grid.SetColumn(c2, 2); cards.Children.Add(c2);
Grid.SetColumn(c3, 4); cards.Children.Add(c3);
Grid.SetColumn(c4, 6); cards.Children.Add(c4);
Grid.SetRow(cards, 1);
g.Children.Add(cards);
WrapPanel actions = new WrapPanel { Margin = new Thickness(0, 0, 0, 14) };
btnDownloads = MakePillButton("Sweep Downloads", "#2563EB", "#FFFFFF");
btnDownloads.Margin = new Thickness(0, 0, 8, 6);
btnDownloads.Click += (s, e) =>
{
btnDownloads.IsEnabled = false;
Task.Run(() =>
{
Engine.SweepDownloadsFolder();
Dispatcher.BeginInvoke(new Action(() => btnDownloads.IsEnabled = true));
});
};
btnCache = MakePillButton("Sweep Browser Cache", "#7C3AED", "#FFFFFF");
btnCache.Margin = new Thickness(0, 0, 8, 6);
btnCache.Click += (s, e) =>
{
btnCache.IsEnabled = false;
Task.Run(() =>
{
Engine.SweepAllBrowserCaches();
Dispatcher.BeginInvoke(new Action(() => btnCache.IsEnabled = true));
});
};

         Button btnScanFile = MakePillButton("Scan File...", "#0D9488", "#FFFFFF");
         btnScanFile.Margin = new Thickness(0, 0, 8, 6);
         btnScanFile.Click += (s, e) => PickFileForManualScan();


Button btnSandbox = MakePillButton("Offline Sandbox...", "#059669", "#FFFFFF");
btnSandbox.Margin = new Thickness(0, 0, 12, 6);
btnSandbox.Click += (s, e) => PickFileForSandbox();
TextBox urlInput = new TextBox
{
Width = 235,
Height = 36,
Padding = new Thickness(10, 7, 10, 7),
Margin = new Thickness(0, 0, 8, 6),
Background = BrushFromHex("#111827"),
Foreground = System.Windows.Media.Brushes.White,
BorderBrush = BrushFromHex("#334155"),
BorderThickness = new Thickness(1),
FontSize = 13,
Text = "https://"
};
Button btnScanUrl = MakePillButton("Scan URL", "#0284C7", "#FFFFFF");
btnScanUrl.Margin = new Thickness(0, 0, 0, 6);
btnScanUrl.Click += (s, e) => Engine.ScanUrlAsync(urlInput.Text);
         actions.Children.Add(btnDownloads);
         actions.Children.Add(btnCache);
         actions.Children.Add(btnScanFile);
         actions.Children.Add(btnSandbox);
         actions.Children.Add(urlInput);
         actions.Children.Add(btnScanUrl);

Grid.SetRow(actions, 2);
g.Children.Add(actions);
Border logBorder = new Border
{
Background = BrushFromHex("#0F172A"),
BorderBrush = BrushFromHex("#1E293B"),
BorderThickness = new Thickness(1),
CornerRadius = new CornerRadius(10),
Padding = new Thickness(10)
};
logBox = new RichTextBox
{
Background = System.Windows.Media.Brushes.Transparent,
BorderThickness = new Thickness(0),
IsReadOnly = true,
FontFamily = new System.Windows.Media.FontFamily("Consolas"),
FontSize = 12.5,
VerticalScrollBarVisibility = ScrollBarVisibility.Auto
};
logBox.Document = new FlowDocument();
logBorder.Child = logBox;
Grid.SetRow(logBorder, 3);
g.Children.Add(logBorder);
return g;
}
private Grid BuildQuarantineView()
{
Grid g = new Grid();
g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
g.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
TextBlock hdr = new TextBlock { Text = "Quarantine Vault", FontSize = 18, FontWeight = FontWeights.Bold, Foreground = System.Windows.Media.Brushes.White, Margin = new Thickness(0, 0, 0, 14) };
Grid.SetRow(hdr, 0); g.Children.Add(hdr);
quarantineList = new ListBox
{
Background = BrushFromHex("#0F172A"),
Foreground = System.Windows.Media.Brushes.White,
BorderBrush = BrushFromHex("#1E293B"),
FontFamily = new System.Windows.Media.FontFamily("Consolas"),
FontSize = 13,
Padding = new Thickness(8)
};
Grid.SetRow(quarantineList, 1); g.Children.Add(quarantineList);
StackPanel btns = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 14, 0, 0) };
Button bRes = MakePillButton("Restore & Whitelist Selected", "#059669", "#FFFFFF");
bRes.Margin = new Thickness(0, 0, 10, 0);
bRes.Click += (s, e) => RestoreSelectedQuarantine();
Button bDel = MakePillButton("Delete Permanently", "#DC2626", "#FFFFFF");
bDel.Click += (s, e) => DeleteSelectedQuarantine();
btns.Children.Add(bRes);
btns.Children.Add(bDel);
Grid.SetRow(btns, 2); g.Children.Add(btns);
return g;
}
private Grid BuildExceptionsView()
{
Grid g = new Grid();
g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
g.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
TextBlock hdr = new TextBlock { Text = "Whitelist Exceptions", FontSize = 18, FontWeight = FontWeights.Bold, Foreground = System.Windows.Media.Brushes.White, Margin = new Thickness(0, 0, 0, 14) };
Grid.SetRow(hdr, 0); g.Children.Add(hdr);
exceptionsList = new ListBox
{
Background = BrushFromHex("#0F172A"),
Foreground = System.Windows.Media.Brushes.White,
BorderBrush = BrushFromHex("#1E293B"),
FontFamily = new System.Windows.Media.FontFamily("Consolas"),
FontSize = 13,
Padding = new Thickness(8)
};
Grid.SetRow(exceptionsList, 1); g.Children.Add(exceptionsList);
StackPanel btns = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 14, 0, 0) };
Button bAdd = MakePillButton("Add File to Whitelist...", "#2563EB", "#FFFFFF");
bAdd.Margin = new Thickness(0, 0, 10, 0);
bAdd.Click += (s, e) => AddExceptionFile();
Button bRem = MakePillButton("Remove Selected Exception", "#D97706", "#FFFFFF");
bRem.Click += (s, e) => RemoveSelectedException();
btns.Children.Add(bAdd);
btns.Children.Add(bRem);
Grid.SetRow(btns, 2); g.Children.Add(btns);
return g;
}
private Grid BuildHistoryView()
{
Grid g = new Grid();
g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
g.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
TextBlock hdr = new TextBlock { Text = "Security & Threat Audit History", FontSize = 18, FontWeight = FontWeights.Bold, Foreground = System.Windows.Media.Brushes.White, Margin = new Thickness(0, 0, 0, 14) };
Grid.SetRow(hdr, 0); g.Children.Add(hdr);
historyList = new ListBox
{
Background = BrushFromHex("#0F172A"),
Foreground = BrushFromHex("#CBD5E1"),
BorderBrush = BrushFromHex("#1E293B"),
FontFamily = new System.Windows.Media.FontFamily("Consolas"),
FontSize = 12.5,
Padding = new Thickness(8)
};
Grid.SetRow(historyList, 1); g.Children.Add(historyList);
StackPanel btns = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 14, 0, 0) };
Button bClear = MakePillButton("Clear Audit Log", "#334155", "#FFFFFF");
bClear.Click += (s, e) =>
{
try { File.WriteAllText(Engine.HistoryLogFile, ""); } catch { }
RefreshLists();
};
btns.Children.Add(bClear);
Grid.SetRow(btns, 2); g.Children.Add(btns);
return g;
}
private Border MakeStatCard(string label, string val, string accentHex, out TextBlock valBlock)
{
Border b = new Border
{
Background = BrushFromHex("#111827"),
BorderBrush = BrushFromHex("#1E293B"),
BorderThickness = new Thickness(1),
CornerRadius = new CornerRadius(10),
Padding = new Thickness(14, 12, 14, 12)
};
StackPanel sp = new StackPanel();
sp.Children.Add(new TextBlock { Text = label, FontSize = 10.5, FontWeight = FontWeights.SemiBold, Foreground = BrushFromHex("#94A3B8") });
valBlock = new TextBlock { Text = val, FontSize = 21, FontWeight = FontWeights.Bold, Foreground = BrushFromHex(accentHex), Margin = new Thickness(0, 4, 0, 0) };
sp.Children.Add(valBlock);
b.Child = sp;
return b;
}
private Button MakeNavButton(string text, bool active)
{
return new Button
{
Content = text,
HorizontalAlignment = HorizontalAlignment.Stretch,
HorizontalContentAlignment = HorizontalAlignment.Left,
Padding = new Thickness(14, 10, 14, 10),
Margin = new Thickness(0, 0, 0, 6),
Background = active ? BrushFromHex("#1E293B") : System.Windows.Media.Brushes.Transparent,
Foreground = active ? System.Windows.Media.Brushes.White : BrushFromHex("#94A3B8"),
BorderThickness = new Thickness(0),
FontSize = 13.5,
FontWeight = active ? FontWeights.SemiBold : FontWeights.Normal,
Cursor = System.Windows.Input.Cursors.Hand
};
}
private Button MakePillButton(string text, string bgHex, string fgHex)
{
return new Button
{
Content = text,
Padding = new Thickness(14, 9, 14, 9),
Background = BrushFromHex(bgHex),
Foreground = BrushFromHex(fgHex),
BorderThickness = new Thickness(0),
FontSize = 12.5,
FontWeight = FontWeights.SemiBold,
Cursor = System.Windows.Input.Cursors.Hand
};
}

private Grid BuildProcessesView()
{
    Grid g = new Grid();
    g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
    g.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
    g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

    TextBlock hdr = new TextBlock { Text = "Live Process Inspector", FontSize = 18, FontWeight = FontWeights.Bold, Foreground = System.Windows.Media.Brushes.White, Margin = new Thickness(0, 0, 0, 14) };
    Grid.SetRow(hdr, 0); g.Children.Add(hdr);

    processList = new ListBox
    {
        Background = BrushFromHex("#0F172A"),
        Foreground = System.Windows.Media.Brushes.White,
        BorderBrush = BrushFromHex("#1E293B"),
        FontFamily = new System.Windows.Media.FontFamily("Consolas"),
        FontSize = 12.5,
        Padding = new Thickness(8)
    };
    Grid.SetRow(processList, 1); g.Children.Add(processList);

    StackPanel btns = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 14, 0, 0) };
    Button bRef = MakePillButton("Refresh Processes", "#2563EB", "#FFFFFF");
    bRef.Margin = new Thickness(0, 0, 10, 0);
    bRef.Click += (s, e) => RefreshProcesses();

    Button bScan = MakePillButton("Deep Scan Selected", "#0D9488", "#FFFFFF");
    bScan.Margin = new Thickness(0, 0, 10, 0);
    bScan.Click += (s, e) =>
    {
        int idx = processList.SelectedIndex;
        if (idx >= 0 && idx < processPaths.Count)
        {
            string target = processPaths[idx];
            Task.Run(() => Engine.ManualScanFile(target));
        }
    };

    Button bKill = MakePillButton("Kill & Quarantine Selected", "#DC2626", "#FFFFFF");
    bKill.Click += (s, e) =>
    {
        int idx = processList.SelectedIndex;
        if (idx >= 0 && idx < processPaths.Count)
        {
            string target = processPaths[idx];
            Task.Run(() => { Engine.KillAndQuarantine(target); RefreshProcesses(); });
        }
    };

    btns.Children.Add(bRef);
    btns.Children.Add(bScan);
    btns.Children.Add(bKill);
    Grid.SetRow(btns, 2); g.Children.Add(btns);

    return g;
}

public void RefreshProcesses()
{
    if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action(RefreshProcesses)); return; }
    processList.ItemsSource = new[] { "Inspecting running processes & Authenticode signatures..." };

    Task.Run(() =>
    {
        var rows = new List<string>();
        var paths = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (Process p in Process.GetProcesses())
        {
            try
            {
                string path = p.MainModule.FileName;
                if (string.IsNullOrEmpty(path) || !File.Exists(path) || !seen.Add(path)) continue;
                bool signed = Engine.VerifyCodeSignature(path);
                string tag = signed ? "[SIGNED]  " : "[UNSIGNED]";
                rows.Add(tag + "  PID " + p.Id.ToString().PadRight(6) + "  " + p.ProcessName.PadRight(22) + "  " + path);
                paths.Add(path);
            }
            catch { }
        }

        Dispatcher.BeginInvoke(new Action(() =>
        {
            processPaths = paths;
            processList.ItemsSource = rows;
        }));
    });
}

        private void SwitchView(int idx, Button[] allNavs)
        {
            viewDashboard.Visibility = (idx == 0) ? Visibility.Visible : Visibility.Collapsed;
            viewProcesses.Visibility = (idx == 1) ? Visibility.Visible : Visibility.Collapsed;
            viewQuarantine.Visibility = (idx == 2) ? Visibility.Visible : Visibility.Collapsed;
            viewExceptions.Visibility = (idx == 3) ? Visibility.Visible : Visibility.Collapsed;
            viewHistory.Visibility = (idx == 4) ? Visibility.Visible : Visibility.Collapsed;

            for (int i = 0; i < allNavs.Length; i++)
            {
                bool active = (i == idx);
                allNavs[i].Background = active ? BrushFromHex("#1E293B") : System.Windows.Media.Brushes.Transparent;
                allNavs[i].Foreground = active ? System.Windows.Media.Brushes.White : BrushFromHex("#94A3B8");
                allNavs[i].FontWeight = active ? FontWeights.SemiBold : FontWeights.Normal;
            }

            if (idx == 1) RefreshProcesses();
            else RefreshLists();
        }


        private void PickFileForManualScan()
        {
            var dlg = new Microsoft.Win32.OpenFileDialog
            {
                Title = "Select File for Deep VirusTotal & Immune Scan",
                Filter = "All Files (*.*)|*.*|Executables & Archives (*.exe;*.zip;*.dll;*.bat;*.ps1;*.msi)|*.exe;*.zip;*.dll;*.bat;*.ps1;*.msi"
            };
            if (dlg.ShowDialog() == true)
            {
                Task.Run(() => Engine.ManualScanFile(dlg.FileName));
            }
        }




private void PickFileForSandbox()
{
var dlg = new Microsoft.Win32.OpenFileDialog
{
Title = "Select File to Detonate in Offline Windows Sandbox",
Filter = "Executables & Archives (.exe;.zip;.bat;.ps1;.vbs;.msi)|.exe;.zip;.bat;.ps1;.vbs;.msi|All Files (.)|."
};
if (dlg.ShowDialog() == true)
{
Engine.QueueForOfflineSandbox(dlg.FileName);
}
}
private void RestoreSelectedQuarantine()
{
if (quarantineList.SelectedIndex < 0) return;
string[] files = Directory.GetFiles(Engine.QuarantineDir, "*.quarantined");
if (quarantineList.SelectedIndex >= files.Length) return;
string qFile = files[quarantineList.SelectedIndex];
string metaFile = qFile + ".meta";
string restoreDest = File.Exists(metaFile)
? File.ReadAllText(metaFile)
: Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Desktop), Path.GetFileNameWithoutExtension(qFile));
try
{
Directory.CreateDirectory(Path.GetDirectoryName(restoreDest));
File.Move(qFile, restoreDest);
if (File.Exists(metaFile)) File.Delete(metaFile);
string hash = Engine.ComputeSha256(restoreDest);
if (!string.IsNullOrEmpty(hash))
{
lock (Engine.MaliciousHashes)
{
if (Engine.MaliciousHashes.Remove(hash))
{
File.WriteAllLines(Engine.MaliciousCacheFile, Engine.MaliciousHashes);
}
}
Engine.MarkClean(hash);
}
Engine.Log("[RESTORED] Recovered & whitelisted: " + restoreDest, "#4ADE80");
Engine.WriteHistory("RESTORED", restoreDest, "Recovered from quarantine & cleared from immune memory");
RefreshLists();
UpdateStats();
}
catch (Exception ex)
{
Engine.Log("[Restore Error] " + ex.Message, "#F87171");
}
}
private void DeleteSelectedQuarantine()
{
if (quarantineList.SelectedIndex < 0) return;
string[] files = Directory.GetFiles(Engine.QuarantineDir, "*.quarantined");
if (quarantineList.SelectedIndex >= files.Length) return;
string qFile = files[quarantineList.SelectedIndex];
try
{
File.Delete(qFile);
if (File.Exists(qFile + ".meta")) File.Delete(qFile + ".meta");
Engine.Log("[DELETED] Permanently destroyed quarantined file: " + Path.GetFileName(qFile), "#F87171");
RefreshLists();
}
catch { }
}
private void AddExceptionFile()
{
var dlg = new Microsoft.Win32.OpenFileDialog
{
Title = "Select File to Permanently Whitelist",
Filter = "All Files (.)|."
};
if (dlg.ShowDialog() == true)
{
File.AppendAllLines(Engine.ExclusionsFile, new[] { dlg.FileName });
string hash = Engine.ComputeSha256(dlg.FileName);
if (!string.IsNullOrEmpty(hash)) Engine.MarkClean(hash);
Engine.Log("[EXCEPTION ADDED] Whitelisted: " + dlg.FileName, "#4ADE80");
RefreshLists();
}
}
private void RemoveSelectedException()
{
if (exceptionsList.SelectedItem == null) return;
string target = exceptionsList.SelectedItem.ToString();
var lines = new List<string>(File.ReadAllLines(Engine.ExclusionsFile));
lines.RemoveAll(l => l.Trim().Equals(target, StringComparison.OrdinalIgnoreCase));
File.WriteAllLines(Engine.ExclusionsFile, lines);
if (File.Exists(target))
{
string hash = Engine.ComputeSha256(target);
if (!string.IsNullOrEmpty(hash))
{
lock (Engine.CleanHashes)
{
Engine.CleanHashes.Remove(hash);
File.WriteAllLines(Engine.CacheFile, Engine.CleanHashes);
}
bool dummy;
Engine.QueuedHashes.TryRemove(hash, out dummy);
}
}
Engine.Log("[REMOVED EXCEPTION] Re-enabled scanning for: " + target, "#FBBF24");
RefreshLists();
UpdateStats();
}
        public void RefreshLists()
        {
            if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action(RefreshLists)); return; }

            var qItems = new List<string>();
            if (Directory.Exists(Engine.QuarantineDir))
            {
                foreach (string f in Directory.GetFiles(Engine.QuarantineDir, "*.quarantined"))
                {
                    string meta = f + ".meta";
                    string orig = File.Exists(meta) ? File.ReadAllText(meta) : "Unknown origin";
                    qItems.Add(Path.GetFileName(f) + "   --->   " + orig);
                }
            }
            quarantineList.ItemsSource = qItems;
            if (cardQuarantineVal != null) cardQuarantineVal.Text = qItems.Count.ToString();

            var eItems = new List<string>();
            if (File.Exists(Engine.ExclusionsFile))
            {
                foreach (string line in File.ReadAllLines(Engine.ExclusionsFile))
                {
                    string r = line.Trim();
                    if (!string.IsNullOrEmpty(r) && !r.StartsWith("#")) eItems.Add(r);
                }
            }
            exceptionsList.ItemsSource = eItems;

            var hItems = new List<string>();
            if (File.Exists(Engine.HistoryLogFile))
            {
                string[] allLines = File.ReadAllLines(Engine.HistoryLogFile);
                for (int i = allLines.Length - 1; i >= 0 && hItems.Count < 300; i--)
                {
                    if (!string.IsNullOrWhiteSpace(allLines[i])) hItems.Add(allLines[i]);
                }
            }
            if (historyList != null) historyList.ItemsSource = hItems;
        }

public void UpdateStats()
{
if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action(UpdateStats)); return; }
if (cardTrustedVal != null) cardTrustedVal.Text = Engine.CleanHashes.Count.ToString();
if (cardImmuneVal != null) cardImmuneVal.Text = Engine.MaliciousHashes.Count.ToString();
if (cardCachesVal != null) cardCachesVal.Text = Engine.BrowserCacheDirs.Count.ToString();
bool auto = Engine.IsAutoStartEnabled();
btnAutoStart.Content = auto ? "Boot Auto-Start: ON" : "Boot Auto-Start: OFF";
btnAutoStart.Background = BrushFromHex(auto ? "#059669" : "#1E293B");
}
public void AppendLog(string line, string hexColor)
{
if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action<string, string>(AppendLog), line, hexColor); return; }
if (logBox.Document.Blocks.Count > 500)
{
logBox.Document.Blocks.Remove(logBox.Document.Blocks.FirstBlock);
}
Paragraph p = new Paragraph(new Run(line))
{
Margin = new Thickness(0, 1.5, 0, 1.5),
Foreground = BrushFromHex(hexColor)
};
logBox.Document.Blocks.Add(p);
logBox.ScrollToEnd();
}
}
}
