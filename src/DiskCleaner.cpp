// DiskCleaner - 磁盘垃圾扫描与清理工具 (Win32 / MinGW-w64)
// 设计参照 Dism++（空间回收/CBS 组件清理）、360 清理与悟空安全（智能/深度分层）
// 安全模型：先扫描预览 → 逐项勾选 → 二次确认 → 清理；绝不自动删除用户文档。
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <algorithm>
#include <string>
#include <vector>
#include <unordered_map>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "advapi32.lib")

static const wchar_t* APP_NAME   = L"DiskCleaner";
static const wchar_t* MUTEX_NAME = L"Local\\DiskCleaner_SingleInstance";

static const UINT WM_WORKER_DONE = WM_APP + 1;
static const UINT WM_LOG_REFRESH = WM_APP + 2;
static const UINT WM_CLEAN_DONE  = WM_APP + 3;
static const UINT IDC_LIST       = 2001;
static const UINT IDC_SCAN       = 2002;
static const UINT IDC_CLEAN      = 2003;
static const UINT IDC_DISM       = 2004;
static const UINT IDC_ANALYZE    = 2005;
static const UINT IDC_SELF_SAFE  = 2006;
static const UINT IDC_ELEVATE    = 2007;
static const UINT IDC_SUMMARY    = 2008;
static const UINT IDC_LOG        = 2009;
static const UINT IDC_PATH       = 2010;
static const UINT IDC_MODE       = 2011;
static const UINT IDC_BACK       = 2012;

static const UINT IDM_DISM_STD   = 3001;
static const UINT IDM_DISM_RESET = 3002;

enum RiskLevel { RISK_SAFE = 0, RISK_CAUTION = 1, RISK_HIGH = 2 };
static const wchar_t* RiskName(RiskLevel r) {
    switch (r) {
    case RISK_SAFE:    return L"安全";
    case RISK_CAUTION: return L"注意";
    default:           return L"高风险";
    }
}

struct CleanRule {
    int id;
    const wchar_t* category;
    const wchar_t* name;
    const wchar_t* desc;
    const wchar_t* pathTpl;
    const wchar_t* pattern;   // nullptr 或 L"*" 表示全部文件
    RiskLevel risk;
    bool needAdmin;
    bool recursive;
    bool defaultChecked;
};

// 清理规则库：路径模板支持 %ENV% 展开与目录段通配符（如 *\cache）
static const CleanRule g_rules[] = {
    // 一、系统与用户垃圾
    { 1,  L"系统垃圾", L"用户临时文件", L"应用程序临时数据，通常可安全删除",
          L"%LOCALAPPDATA%\\Temp", L"*", RISK_SAFE, false, true, true },
    { 2,  L"系统垃圾", L"系统临时文件", L"Windows 临时目录，需管理员",
          L"%WINDIR%\\Temp", L"*", RISK_SAFE, true, true, true },
    { 3,  L"系统垃圾", L"Windows 更新下载缓存", L"清理后无法卸载已安装更新",
          L"%WINDIR%\\SoftwareDistribution\\Download", L"*", RISK_CAUTION, true, true, false },
    { 4,  L"系统垃圾", L"缩略图缓存", L"资源管理器图标缩略图，会自动重建",
          L"%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer", L"thumbcache_*.db", RISK_SAFE, false, false, true },
    { 5,  L"系统垃圾", L"Windows 错误报告", L"崩溃报告与诊断数据",
          L"%LOCALAPPDATA%\\Microsoft\\Windows\\WER", L"*", RISK_SAFE, false, true, true },
    { 6,  L"系统垃圾", L"崩溃转储", L"程序崩溃内存转储文件",
          L"%LOCALAPPDATA%\\CrashDumps", L"*", RISK_SAFE, false, true, true },
    { 7,  L"系统垃圾", L"传递优化缓存", L"Windows 更新 P2P 分发缓存",
          L"%LOCALAPPDATA%\\Microsoft\\Windows\\DeliveryOptimization\\Cache", L"*", RISK_SAFE, false, true, true },
    { 8,  L"系统垃圾", L"DirectX 着色器缓存", L"图形驱动着色器缓存，会自动重建",
          L"%LOCALAPPDATA%\\Microsoft\\DirectX\\UserStateManagement", L"*", RISK_SAFE, false, true, true },
    { 9,  L"系统垃圾", L"事件日志", L"系统事件日志，清理后不利故障排查",
          L"%WINDIR%\\System32\\winevt\\Logs", L"*.evtx", RISK_CAUTION, true, false, false },
    { 10, L"系统垃圾", L"预取文件", L"程序启动预读记录，清理后首次启动变慢",
          L"%WINDIR%\\Prefetch", L"*.pf", RISK_CAUTION, true, false, false },
    { 11, L"系统垃圾", L"回收站", L"清空所有磁盘回收站，不可恢复",
          L"", nullptr, RISK_CAUTION, false, false, false },

    // 二、浏览器与软件缓存
    { 20, L"软件缓存", L"Edge 浏览器缓存", L"仅缓存，不删书签与密码",
          L"%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Cache", L"*", RISK_SAFE, false, true, true },
    { 21, L"软件缓存", L"Chrome 浏览器缓存", L"仅缓存，不删书签与密码",
          L"%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\Cache", L"*", RISK_SAFE, false, true, true },
    { 22, L"软件缓存", L"Firefox 缓存", L"各配置文件的 cache2 目录",
          L"%LOCALAPPDATA%\\Mozilla\\Firefox\\Profiles\\*\\cache2", L"*", RISK_SAFE, false, true, true },
    { 23, L"软件缓存", L"pip 缓存", L"Python 包下载缓存",
          L"%LOCALAPPDATA%\\pip\\Cache", L"*", RISK_SAFE, false, true, true },
    { 24, L"软件缓存", L"npm 缓存", L"Node.js 包缓存",
          L"%LOCALAPPDATA%\\npm-cache", L"*", RISK_SAFE, false, true, true },
    { 25, L"软件缓存", L"NuGet 包缓存", L".NET 包缓存，清理后还原需重新下载",
          L"%USERPROFILE%\\.nuget\\packages", L"*", RISK_CAUTION, false, true, false },
    { 26, L"软件缓存", L"WPS 缓存", L"WPS Office 各版本缓存",
          L"%LOCALAPPDATA%\\Kingsoft\\WPS Office\\*\\cache", L"*", RISK_SAFE, false, true, true },
    { 27, L"软件缓存", L"QQ 缓存", L"QQ 缓存目录",
          L"%APPDATA%\\Tencent\\QQ\\Cache", L"*", RISK_SAFE, false, true, false },
    { 28, L"软件缓存", L"微信文件缓存", L"微信缓存，可能影响聊天图片加载",
          L"%APPDATA%\\Tencent\\WeChat\\FileStorage\\Cache", L"*", RISK_CAUTION, false, true, false },
};
static const int g_ruleCount = sizeof(g_rules) / sizeof(g_rules[0]);

struct RuleResult {
    int id = 0;
    std::vector<std::wstring> paths;
    ULONGLONG bytes = 0;
    int count = 0;
};

struct BigFile {
    std::wstring path;
    ULONGLONG size = 0;
    std::wstring category;   // L"大文件" 或 L"重复副本"
};

static HINSTANCE        g_hInst = nullptr;
static HWND             g_hWnd  = nullptr;
static HFONT            g_hFont = nullptr;
static bool             g_elevated = false;
static int              g_mode = 0;   // 0 = 垃圾扫描, 1 = 大文件/重复文件分析
static std::vector<RuleResult> g_results;
static std::vector<BigFile>    g_bigFiles;
static ULONGLONG        g_lastFreed = 0;
static std::wstring     g_scanDir;

// 后台工作线程：所有耗时扫描/分析/清理/提权等待都在工作线程执行，UI 线程只处理消息
enum WorkKind { WORK_SCAN, WORK_ANALYZE, WORK_CLEAN, WORK_DISM };
struct WorkRequest {
    WorkKind kind = WORK_SCAN;
    std::vector<std::wstring> paths;
    std::vector<int> recycleIds;
    std::wstring analyzeDir;
    bool needAdmin = false;
    bool resetBase = false;
    ULONGLONG freed = 0;
    int okCount = 0, failCount = 0;
};
static HANDLE g_worker = nullptr;

static std::wstring AppDataDir() {
    wchar_t buf[MAX_PATH] = {};
    DWORD n = GetEnvironmentVariableW(L"APPDATA", buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L"";
    std::wstring dir = std::wstring(buf) + L"\\DiskCleaner";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}
static std::wstring LogPath()     { return AppDataDir() + L"\\cleaner.log"; }
static std::wstring PendingPath() { return AppDataDir() + L"\\pending.txt"; }
static std::wstring ResultPath()  { return AppDataDir() + L"\\last_clean.txt"; }
static std::wstring ConfigPath()  { return AppDataDir() + L"\\config.ini"; }

static void AppendLog(const std::wstring& msg) {
    SYSTEMTIME st; GetLocalTime(&st);
    wchar_t ts[64];
    swprintf(ts, 64, L"[%04d-%02d-%02d %02d:%02d:%02d] ",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::wstring line = ts + msg + L"\r\n";
    HANDLE h = CreateFileW(LogPath().c_str(), FILE_APPEND_DATA, FILE_SHARE_READ,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(h, line.c_str(), static_cast<DWORD>(line.size() * sizeof(wchar_t)), &written, nullptr);
    CloseHandle(h);
    if (g_hWnd) PostMessageW(g_hWnd, WM_LOG_REFRESH, 0, 0);
}

static void FormatSize(ULONGLONG bytes, wchar_t* out, size_t cap) {
    double mb = static_cast<double>(bytes) / (1024.0 * 1024.0);
    if (mb >= 1024.0)
        swprintf(out, cap, L"%.2f GB", mb / 1024.0);
    else if (mb >= 1.0)
        swprintf(out, cap, L"%.1f MB", mb);
    else
        swprintf(out, cap, L"%.0f KB", static_cast<double>(bytes) / 1024.0);
}

static bool IsElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev = {}; DWORD len = 0;
    bool ok = GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &len) != FALSE &&
              elev.TokenIsElevated != 0;
    CloseHandle(token);
    return ok;
}

static bool EnablePrivilege(const wchar_t* name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return false;
    LUID luid = {};
    bool ok = LookupPrivilegeValueW(nullptr, name, &luid) != FALSE;
    if (ok) {
        TOKEN_PRIVILEGES tp = {};
        tp.PrivilegeCount = 1; tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(token);
    return ok;
}

// ---------------- 路径模板展开（支持 %ENV% 与目录段 *） ----------------

static std::wstring ExpandEnvStr(const std::wstring& s) {
    DWORD n = ExpandEnvironmentStringsW(s.c_str(), nullptr, 0);
    if (n == 0) return s;
    std::vector<wchar_t> buf(n);
    ExpandEnvironmentStringsW(s.c_str(), buf.data(), n);
    return std::wstring(buf.data());
}

static std::vector<std::wstring> ExpandPathTpl(const std::wstring& tpl) {
    std::vector<std::wstring> result;
    std::wstring s = ExpandEnvStr(tpl);
    std::vector<std::wstring> cur;
    cur.push_back(L"");
    size_t start = 0;
    while (start <= s.size()) {
        size_t slash = s.find(L'\\', start);
        std::wstring part = (slash == std::wstring::npos) ? s.substr(start) : s.substr(start, slash - start);
        if (!part.empty() && part.find(L'*') != std::wstring::npos) {
            std::vector<std::wstring> next;
            for (const auto& base : cur) {
                std::wstring search = base.empty() ? part : base + L"\\" + part;
                WIN32_FIND_DATAW fd;
                HANDLE h = FindFirstFileW(search.c_str(), &fd);
                if (h != INVALID_HANDLE_VALUE) {
                    do {
                        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                            wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) {
                            std::wstring dir = (base.empty() ? L"" : base + L"\\") + fd.cFileName;
                            next.push_back(dir);
                        }
                    } while (FindNextFileW(h, &fd));
                    FindClose(h);
                }
            }
            cur = next;
        } else {
            for (auto& b : cur) {
                if (b.empty()) b = part;
                else if (!part.empty()) b += L"\\" + part;
            }
        }
        if (slash == std::wstring::npos) break;
        start = slash + 1;
    }
    for (const auto& p : cur) if (!p.empty()) result.push_back(p);
    return result;
}

static ULONGLONG FileSizeOf(const WIN32_FIND_DATAW& fd) {
    return (static_cast<ULONGLONG>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
}

// 扫描单个目录，收集符合条件的文件路径
static void ScanOneDir(const std::wstring& dir, const std::wstring& pattern, bool recursive,
                       std::vector<std::wstring>& paths, ULONGLONG& bytes, int depth = 0) {
    if (depth > 8) return;
    std::wstring search = dir + L"\\*";
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(search.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;  // 不跟随链接，避免越界
        std::wstring full = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (recursive) ScanOneDir(full, pattern, recursive, paths, bytes, depth + 1);
        } else {
            if (pattern.empty() || pattern == L"*" || PathMatchSpecW(fd.cFileName, pattern.c_str())) {
                paths.push_back(full);
                bytes += FileSizeOf(fd);
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void ScanRecycleBin(ULONGLONG& bytes, int& count) {
    SHQUERYRBINFO info = {};
    info.cbSize = sizeof(info);
    if (SUCCEEDED(SHQueryRecycleBinW(nullptr, &info))) {
        bytes = static_cast<ULONGLONG>(info.i64Size);
        count = static_cast<int>(info.i64NumItems);
    }
}

// ---------------- 清理执行 ----------------

static bool DeleteFilePath(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return true;
    if (attr & FILE_ATTRIBUTE_DIRECTORY) return RemoveDirectoryW(path.c_str()) != FALSE;
    if (attr & FILE_ATTRIBUTE_READONLY) SetFileAttributesW(path.c_str(), attr & ~FILE_ATTRIBUTE_READONLY);
    return DeleteFileW(path.c_str()) != FALSE;
}

// 把待删路径写入 pending.txt，供按需提权子实例执行
static bool WritePendingList(const std::vector<std::wstring>& paths) {
    HANDLE h = CreateFileW(PendingPath().c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    for (const auto& p : paths) {
        std::wstring line = p + L"\r\n";
        DWORD written = 0;
        WriteFile(h, line.c_str(), static_cast<DWORD>(line.size() * sizeof(wchar_t)), &written, nullptr);
    }
    CloseHandle(h);
    return true;
}

static bool ReadPendingList(std::vector<std::wstring>& paths) {
    HANDLE h = CreateFileW(PendingPath().c_str(), GENERIC_READ, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(h, &size)) { CloseHandle(h); return false; }
    std::vector<wchar_t> data(static_cast<size_t>(size.QuadPart) / sizeof(wchar_t) + 1, 0);
    DWORD got = 0;
    ReadFile(h, data.data(), static_cast<DWORD>(size.QuadPart), &got, nullptr);
    CloseHandle(h);
    std::wstring all(data.data(), got / sizeof(wchar_t));
    size_t pos = 0;
    while (pos < all.size()) {
        size_t end = all.find(L'\n', pos);
        std::wstring line = all.substr(pos, end == std::wstring::npos ? end : end - pos);
        while (!line.empty() && (line.back() == L'\r' || line.back() == L'\n')) line.pop_back();
        if (!line.empty()) paths.push_back(line);
        if (end == std::wstring::npos) break;
        pos = end + 1;
    }
    return true;
}

static void WriteCleanResult(ULONGLONG freed, int okCount, int failCount) {
    HANDLE h = CreateFileW(ResultPath().c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    wchar_t buf[128];
    swprintf(buf, 128, L"%llu|%d|%d", static_cast<unsigned long long>(freed), okCount, failCount);
    DWORD written = 0;
    WriteFile(h, buf, static_cast<DWORD>(wcslen(buf) * sizeof(wchar_t)), &written, nullptr);
    CloseHandle(h);
}

static bool ReadCleanResult(ULONGLONG& freed, int& okCount, int& failCount) {
    HANDLE h = CreateFileW(ResultPath().c_str(), GENERIC_READ, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    wchar_t buf[128] = {};
    DWORD got = 0;
    ReadFile(h, buf, sizeof(buf) - sizeof(wchar_t), &got, nullptr);
    CloseHandle(h);
    return swscanf(buf, L"%llu|%d|%d", static_cast<unsigned long long*>(&freed), &okCount, &failCount) == 3;
}

// 在提权子实例里执行删除清单
static int RunElevatedCleanList() {
    std::vector<std::wstring> paths;
    if (!ReadPendingList(paths)) {
        AppendLog(L"提权清理：无法读取待删清单");
        return 1;
    }
    DeleteFileW(PendingPath().c_str());
    EnablePrivilege(SE_BACKUP_NAME);
    EnablePrivilege(SE_RESTORE_NAME);
    ULONGLONG freed = 0;
    int ok = 0, fail = 0;
    for (const auto& p : paths) {
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(p.c_str(), &fd);
        ULONGLONG sz = 0;
        if (h != INVALID_HANDLE_VALUE) { sz = FileSizeOf(fd); FindClose(h); }
        if (DeleteFilePath(p)) { freed += sz; ok++; }
        else fail++;
    }
    WriteCleanResult(freed, ok, fail);
    wchar_t szStr[32]; FormatSize(freed, szStr, 32);
    wchar_t msg[256];
    swprintf(msg, 256, L"提权清理完成：成功 %d 项、失败 %d 项（占用中），释放 %ls", ok, fail, szStr);
    AppendLog(msg);
    HWND parent = FindWindowW(L"DiskCleanerClass", nullptr);
    if (parent) PostMessageW(parent, WM_CLEAN_DONE, 0, 0);
    return 0;
}

// 执行 DISM 组件清理（标准 / ResetBase）
static int RunDism(bool resetBase) {
    EnablePrivilege(SE_PROF_SINGLE_PROCESS_NAME);
    wchar_t sysDir[MAX_PATH] = {};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring cmd = std::wstring(sysDir) + L"\\Dism.exe /Online /Cleanup-Image /StartComponentCleanup";
    if (resetBase) cmd += L" /ResetBase";

    AppendLog(L"执行 DISM：" + cmd);
    STARTUPINFOW si = {}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    std::vector<wchar_t> mutableCmd(cmd.begin(), cmd.end());
    mutableCmd.push_back(L'\0');
    BOOL started = CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE,
                                  CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (!started) {
        AppendLog(L"DISM 启动失败");
        return 1;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    wchar_t msg[128];
    swprintf(msg, 128, L"DISM 组件清理结束，退出码 %lu", code);
    AppendLog(msg);
    return static_cast<int>(code);
}

// ---------------- 大文件与重复文件分析 ----------------

static ULONGLONG HashFileSample(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER size = {};
    GetFileSizeEx(h, &size);
    unsigned char buf[65536];
    DWORD got = 0;
    ULONGLONG h1 = 1469598103934665603ULL, h2 = h1;
    auto mix = [](ULONGLONG& acc, const unsigned char* data, DWORD n) {
        for (DWORD i = 0; i < n; ++i) {
            acc ^= data[i];
            acc *= 1099511628211ULL;
        }
    };
    ReadFile(h, buf, sizeof(buf), &got, nullptr);
    mix(h1, buf, got);
    if (size.QuadPart > static_cast<LONGLONG>(sizeof(buf))) {
        LARGE_INTEGER off = {};
        off.QuadPart = size.QuadPart - sizeof(buf);
        SetFilePointerEx(h, off, nullptr, FILE_BEGIN);
        got = 0;
        ReadFile(h, buf, sizeof(buf), &got, nullptr);
        mix(h2, buf, got);
    }
    CloseHandle(h);
    return h1 ^ (h2 * 0x9E3779B97F4A7C15ULL);
}

static void AnalyzeFiles(const std::wstring& root) {
    g_bigFiles.clear();
    if (root.empty() || GetFileAttributesW(root.c_str()) == INVALID_FILE_ATTRIBUTES) return;

    struct Entry { std::wstring path; ULONGLONG size; std::wstring name; };
    std::vector<Entry> all;
    std::vector<std::wstring> stack;
    stack.push_back(root);
    const ULONGLONG BIG_THRESHOLD = 100ULL * 1024 * 1024;
    const ULONGLONG DUP_THRESHOLD = 10ULL * 1024 * 1024;

    int scanned = 0;
    while (!stack.empty()) {
        std::wstring dir = stack.back(); stack.pop_back();
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            std::wstring full = dir + L"\\" + fd.cFileName;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                stack.push_back(full);
            } else {
                ULONGLONG sz = FileSizeOf(fd);
                scanned++;
                if (sz >= DUP_THRESHOLD) all.push_back({ full, sz, fd.cFileName });
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        if (scanned > 200000) break;  // 防止全盘扫描过久
    }

    // 大文件
    for (const auto& e : all) {
        if (e.size >= BIG_THRESHOLD) g_bigFiles.push_back({ e.path, e.size, L"大文件" });
    }
    // 重复文件：按 (大小, 文件名) 分组 → 哈希确认 → 保留首份，其余标为重复副本
    std::unordered_map<std::wstring, std::vector<size_t>> groups;
    for (size_t i = 0; i < all.size(); ++i) {
        wchar_t key[80];
        swprintf(key, 80, L"%llu|%ls", static_cast<unsigned long long>(all[i].size), all[i].name.c_str());
        groups[key].push_back(i);
    }
    for (auto& kv : groups) {
        if (kv.second.size() < 2) continue;
        std::unordered_map<ULONGLONG, bool> seenHash;
        for (size_t idx : kv.second) {
            ULONGLONG hash = HashFileSample(all[idx].path);
            if (hash == 0) continue;
            if (seenHash[hash]) {
                g_bigFiles.push_back({ all[idx].path, all[idx].size, L"重复副本" });
            } else {
                seenHash[hash] = true;
            }
        }
    }
    std::sort(g_bigFiles.begin(), g_bigFiles.end(),
              [](const BigFile& a, const BigFile& b) { return a.size > b.size; });
    wchar_t msg[192];
    swprintf(msg, 192, L"分析完成：扫描 %d 个大文件候选，列出 %zu 项（大文件/重复副本）",
             scanned, g_bigFiles.size());
    AppendLog(msg);
}

// ---------------- GUI ----------------

static void AddControl(HWND parent, const wchar_t* cls, const wchar_t* text, DWORD style,
                       int x, int y, int w, int h, UINT id) {
    HWND c = CreateWindowW(cls, text, style | WS_VISIBLE, x, y, w, h, parent,
                           reinterpret_cast<HMENU>(static_cast<UINT_PTR>(id)), g_hInst, nullptr);
    if (c && g_hFont) SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(g_hFont), TRUE);
}

static void SetText(UINT id, const std::wstring& s) {
    HWND c = GetDlgItem(g_hWnd, id);
    if (c) SetWindowTextW(c, s.c_str());
}

static LPARAM GetItemParam(HWND lv, int i) {
    LVITEMW item = {};
    item.mask = LVIF_PARAM;
    item.iItem = i;
    return ListView_GetItem(lv, &item) ? item.lParam : -1;
}

// 仅由 UI 线程调用：读取日志文件末尾更新显示，避免跨线程操作控件
static void RefreshLogView() {
    if (!g_hWnd) return;
    HWND log = GetDlgItem(g_hWnd, IDC_LOG);
    if (!log) return;
    HANDLE h = CreateFileW(LogPath().c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(h, &size) || size.QuadPart <= 0) { CloseHandle(h); return; }
    const ULONGLONG MAX_SHOW = 16 * 1024;   // 字节
    ULONGLONG offset = (size.QuadPart > static_cast<LONGLONG>(MAX_SHOW))
                     ? static_cast<ULONGLONG>(size.QuadPart) - MAX_SHOW : 0;
    LARGE_INTEGER off = {}; off.QuadPart = static_cast<LONGLONG>(offset);
    SetFilePointerEx(h, off, nullptr, FILE_BEGIN);
    DWORD len = static_cast<DWORD>(size.QuadPart - static_cast<LONGLONG>(offset));
    std::vector<wchar_t> data(len / sizeof(wchar_t) + 1, 0);
    DWORD got = 0;
    ReadFile(h, data.data(), len, &got, nullptr);
    CloseHandle(h);
    SetWindowTextW(log, std::wstring(data.data(), got / sizeof(wchar_t)).c_str());
    int n = GetWindowTextLengthW(log);
    SendMessageW(log, EM_SETSEL, n, n);
    SendMessageW(log, EM_SCROLLCARET, 0, 0);
}

static void InitListView() {
    HWND lv = GetDlgItem(g_hWnd, IDC_LIST);
    ListView_SetExtendedListViewStyle(lv, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
    struct Col { const wchar_t* name; int width; };
    const Col cols[] = {
        { L"分类", 96 }, { L"清理项 / 文件", 330 }, { L"大小", 105 },
        { L"文件数", 76 }, { L"风险", 70 }, { L"说明", 180 }
    };
    for (int i = 0; i < 6; ++i) {
        LVCOLUMNW col = {};
        col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
        col.pszText = const_cast<LPWSTR>(cols[i].name);
        col.cx = cols[i].width;
        ListView_InsertColumn(lv, i, &col);
    }
}

static void PopulateRuleList() {
    HWND lv = GetDlgItem(g_hWnd, IDC_LIST);
    ListView_DeleteAllItems(lv);
    for (size_t i = 0; i < g_results.size(); ++i) {
        const auto& r = g_results[i];
        const CleanRule* spec = nullptr;
        for (int k = 0; k < g_ruleCount; ++k)
            if (g_rules[k].id == r.id) { spec = &g_rules[k]; break; }
        if (!spec) continue;

        wchar_t sz[32]; FormatSize(r.bytes, sz, 32);
        wchar_t cnt[32]; swprintf(cnt, 32, L"%d", r.count);
        std::wstring desc = spec->desc;
        if (spec->needAdmin && !g_elevated) desc += L"（需管理员）";

        LVITEMW item = {};
        item.mask = LVIF_TEXT | LVIF_PARAM;
        item.iItem = static_cast<int>(i);
        item.iSubItem = 0;
        item.pszText = const_cast<LPWSTR>(spec->category);
        item.lParam = static_cast<LPARAM>(i);
        int row = ListView_InsertItem(lv, &item);
        if (row < 0) continue;
        ListView_SetItemText(lv, row, 1, const_cast<LPWSTR>(spec->name));
        ListView_SetItemText(lv, row, 2, sz);
        ListView_SetItemText(lv, row, 3, cnt);
        ListView_SetItemText(lv, row, 4, const_cast<LPWSTR>(RiskName(spec->risk)));
        ListView_SetItemText(lv, row, 5, const_cast<LPWSTR>(desc.c_str()));
        ListView_SetCheckState(lv, row, spec->defaultChecked ? TRUE : FALSE);
    }
}

static void PopulateBigFileList() {
    HWND lv = GetDlgItem(g_hWnd, IDC_LIST);
    ListView_DeleteAllItems(lv);
    for (size_t i = 0; i < g_bigFiles.size(); ++i) {
        const auto& f = g_bigFiles[i];
        wchar_t sz[32]; FormatSize(f.size, sz, 32);
        LVITEMW item = {};
        item.mask = LVIF_TEXT | LVIF_PARAM;
        item.iItem = static_cast<int>(i);
        item.pszText = const_cast<LPWSTR>(f.category.c_str());
        item.lParam = static_cast<LPARAM>(i);
        int row = ListView_InsertItem(lv, &item);
        if (row < 0) continue;
        ListView_SetItemText(lv, row, 1, const_cast<LPWSTR>(f.path.c_str()));
        ListView_SetItemText(lv, row, 2, sz);
        ListView_SetItemText(lv, row, 3, const_cast<LPWSTR>(L"-"));
        ListView_SetItemText(lv, row, 4, const_cast<LPWSTR>(f.category == L"重复副本" ? L"注意" : L"安全"));
        ListView_SetItemText(lv, row, 5, const_cast<LPWSTR>(L"勾选后将删除此文件"));
        ListView_SetCheckState(lv, row, FALSE);
    }
}

static void UpdateSummary() {
    HWND lv = GetDlgItem(g_hWnd, IDC_LIST);
    int n = ListView_GetItemCount(lv);
    ULONGLONG total = 0, selected = 0;
    int selectedCount = 0;
    for (int i = 0; i < n; ++i) {
        int idx = static_cast<int>(GetItemParam(lv, i));
        ULONGLONG bytes = 0;
        if (g_mode == 0) {
            if (idx >= 0 && idx < static_cast<int>(g_results.size())) bytes = g_results[idx].bytes;
        } else {
            if (idx >= 0 && idx < static_cast<int>(g_bigFiles.size())) bytes = g_bigFiles[idx].size;
        }
        total += bytes;
        if (ListView_GetCheckState(lv, i)) { selected += bytes; selectedCount++; }
    }
    wchar_t t[32], s[32], f[32];
    FormatSize(total, t, 32); FormatSize(selected, s, 32); FormatSize(g_lastFreed, f, 32);
    wchar_t summary[256];
    swprintf(summary, 256,
             L"共 %d 项，可释放 %ls    |    已勾选 %d 项 / %ls    |    上次已释放 %ls",
             n, t, selectedCount, s, f);
    SetText(IDC_SUMMARY, summary);
}

// 工作线程中执行的扫描，不触碰任何 UI 控件
static void DoScanInternal() {
    g_results.clear();
    AppendLog(L"开始扫描…");
    for (int i = 0; i < g_ruleCount; ++i) {
        const CleanRule& rule = g_rules[i];
        RuleResult r; r.id = rule.id;
        if (rule.id == 11) {
            ScanRecycleBin(r.bytes, r.count);
        } else if (rule.pathTpl && rule.pathTpl[0]) {
            std::vector<std::wstring> dirs = ExpandPathTpl(rule.pathTpl);
            for (const auto& d : dirs) {
                ScanOneDir(d, rule.pattern, rule.recursive, r.paths, r.bytes);
            }
            r.count = static_cast<int>(r.paths.size());
        }
        g_results.push_back(r);
    }
    ULONGLONG total = 0;
    for (const auto& r : g_results) total += r.bytes;
    wchar_t t[32]; FormatSize(total, t, 32);
    wchar_t msg[128];
    swprintf(msg, 128, L"扫描完成：共发现 %ls 可清理数据", t);
    AppendLog(msg);
}

static void SetButtonsEnabled(BOOL enabled) {
    const UINT ids[] = { IDC_SCAN, IDC_CLEAN, IDC_DISM, IDC_ANALYZE, IDC_SELF_SAFE, IDC_ELEVATE };
    for (UINT id : ids) EnableWindow(GetDlgItem(g_hWnd, id), enabled);
}

static DWORD WINAPI WorkerThread(LPVOID param) {
    WorkRequest* req = static_cast<WorkRequest*>(param);
    switch (req->kind) {
    case WORK_SCAN:
        DoScanInternal();
        break;
    case WORK_ANALYZE:
        AnalyzeFiles(req->analyzeDir);
        break;
    case WORK_CLEAN:
        req->freed = 0; req->okCount = 0; req->failCount = 0;
        if (!req->paths.empty()) {
            EnablePrivilege(SE_BACKUP_NAME);
            EnablePrivilege(SE_RESTORE_NAME);
            for (const auto& p : req->paths) {
                WIN32_FIND_DATAW fd;
                HANDLE h = FindFirstFileW(p.c_str(), &fd);
                ULONGLONG sz = 0;
                if (h != INVALID_HANDLE_VALUE) { sz = FileSizeOf(fd); FindClose(h); }
                if (DeleteFilePath(p)) { req->freed += sz; req->okCount++; }
                else req->failCount++;
            }
            wchar_t msg[192];
            swprintf(msg, 192, L"清理完成：成功 %d 项、失败 %d 项（占用中）",
                     req->okCount, req->failCount);
            AppendLog(msg);
        }
        for (int id : req->recycleIds) {
            if (id == 11) {
                SHQUERYRBINFO info = {}; info.cbSize = sizeof(info);
                if (SUCCEEDED(SHQueryRecycleBinW(nullptr, &info)))
                    req->freed += static_cast<ULONGLONG>(info.i64Size);
                DWORD flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
                AppendLog(SUCCEEDED(SHEmptyRecycleBinW(g_hWnd, nullptr, flags))
                          ? L"回收站已清空" : L"清空回收站失败");
            }
        }
        {
            wchar_t fStr[32]; FormatSize(req->freed, fStr, 32);
            wchar_t done[192];
            swprintf(done, 192, L"已释放 %ls（成功 %d，跳过占用 %d）",
                     fStr, req->okCount, req->failCount);
            AppendLog(done);
        }
        break;
    case WORK_DISM:
        RunDism(req->resetBase);
        break;
    }
    if (g_hWnd) PostMessageW(g_hWnd, WM_WORKER_DONE, 0, reinterpret_cast<LPARAM>(req));
    else delete req;
    return 0;
}

static void StartWork(WorkRequest* req) {
    if (g_worker) {
        MessageBoxW(g_hWnd, L"已有任务正在执行，请稍候。", APP_NAME, MB_ICONINFORMATION);
        delete req;
        return;
    }
    SetText(IDC_SUMMARY, L"正在后台执行任务，窗口可正常响应…");
    SetButtonsEnabled(FALSE);
    g_worker = CreateThread(nullptr, 0, WorkerThread, req, 0, nullptr);
    if (!g_worker) {
        SetButtonsEnabled(TRUE);
        AppendLog(L"无法创建后台工作线程");
        delete req;
    }
}

static void StartScan() {
    WorkRequest* req = new WorkRequest();
    req->kind = WORK_SCAN;
    StartWork(req);
}

// UI 线程只负责收集勾选与二次确认，实际删除交给工作线程
static void DoCleanSelected() {
    HWND lv = GetDlgItem(g_hWnd, IDC_LIST);
    int n = ListView_GetItemCount(lv);
    WorkRequest* req = new WorkRequest();
    req->kind = WORK_CLEAN;
    ULONGLONG est = 0;

    for (int i = 0; i < n; ++i) {
        if (!ListView_GetCheckState(lv, i)) continue;
        int idx = static_cast<int>(GetItemParam(lv, i));
        if (g_mode == 0) {
            if (idx < 0 || idx >= static_cast<int>(g_results.size())) continue;
            const auto& r = g_results[idx];
            const CleanRule* spec = nullptr;
            for (int k = 0; k < g_ruleCount; ++k)
                if (g_rules[k].id == r.id) { spec = &g_rules[k]; break; }
            if (!spec) continue;
            if (spec->needAdmin && !g_elevated) req->needAdmin = true;
            if (r.id == 11) {
                req->recycleIds.push_back(11);
                est += r.bytes;
            } else {
                req->paths.insert(req->paths.end(), r.paths.begin(), r.paths.end());
                est += r.bytes;
            }
        } else {
            if (idx < 0 || idx >= static_cast<int>(g_bigFiles.size())) continue;
            req->paths.push_back(g_bigFiles[idx].path);
            est += g_bigFiles[idx].size;
        }
    }
    if (req->paths.empty() && req->recycleIds.empty()) {
        MessageBoxW(g_hWnd, L"请先勾选要清理的项目。", APP_NAME, MB_ICONINFORMATION);
        delete req;
        return;
    }
    wchar_t estStr[32]; FormatSize(est, estStr, 32);
    wchar_t confirm[256];
    swprintf(confirm, 256,
             L"即将删除所选 %zu 个文件，预计释放 %ls。\n\n"
             L"请确认没有需要保留的数据（浏览器缓存清理后首次打开会变慢）。\n确定继续吗？",
             req->paths.size(), estStr);
    if (MessageBoxW(g_hWnd, confirm, APP_NAME, MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES) {
        delete req;
        return;
    }
    if (req->needAdmin) {
        // UAC 提权必须在 UI 线程发起；子实例完成后通过 WM_CLEAN_DONE 回传结果，不轮询等待
        if (WritePendingList(req->paths)) {
            DeleteFileW(ResultPath().c_str());
            wchar_t exe[MAX_PATH] = {}; GetModuleFileNameW(nullptr, exe, MAX_PATH);
            HINSTANCE h = ShellExecuteW(nullptr, L"runas", exe, L"/cleanlist", nullptr, SW_HIDE);
            if (reinterpret_cast<INT_PTR>(h) > 32)
                AppendLog(L"已请求管理员权限执行清理，等待子实例完成…");
            else {
                DeleteFileW(PendingPath().c_str());
                AppendLog(L"提权被取消，清理已中止");
            }
        } else {
            AppendLog(L"无法写入待删清单");
        }
        for (int id : req->recycleIds) {
            if (id == 11) {
                DWORD flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
                AppendLog(SUCCEEDED(SHEmptyRecycleBinW(g_hWnd, nullptr, flags))
                          ? L"回收站已清空" : L"清空回收站失败");
            }
        }
        delete req;
        return;
    }
    StartWork(req);
}

static void TriggerDism(bool resetBase) {
    wchar_t msg[256];
    swprintf(msg, 256,
             resetBase
                 ? L"深度组件清理将执行 DISM /StartComponentCleanup /ResetBase。\n该操作不可逆，清理后将无法卸载已安装的 Windows 更新。\n\n确定继续吗？"
                 : L"即将执行 DISM /Online /Cleanup-Image /StartComponentCleanup。\n此操作需管理员权限，可能耗时数分钟且不可撤销。\n\n确定继续吗？");
    if (MessageBoxW(g_hWnd, msg, APP_NAME, MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES)
        return;
    if (g_elevated) {
        WorkRequest* req = new WorkRequest();
        req->kind = WORK_DISM;
        req->resetBase = resetBase;
        StartWork(req);
        return;
    }
    wchar_t exe[MAX_PATH] = {}; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    HINSTANCE h = ShellExecuteW(nullptr, L"runas", exe,
                                resetBase ? L"/dism 1" : L"/dism 0", nullptr, SW_HIDE);
    if (reinterpret_cast<INT_PTR>(h) <= 32) AppendLog(L"DISM 提权被取消");
    else AppendLog(L"已请求管理员权限执行 DISM 组件清理，请稍候查看日志");
}

static void ShowDismMenu() {
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, IDM_DISM_STD,   L"标准组件清理（StartComponentCleanup）");
    AppendMenuW(menu, MF_STRING, IDM_DISM_RESET, L"深度组件清理（含 /ResetBase，不可逆）");
    RECT rc; GetWindowRect(GetDlgItem(g_hWnd, IDC_DISM), &rc);
    SetForegroundWindow(g_hWnd);
    TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_TOPALIGN, rc.left, rc.bottom, 0, g_hWnd, nullptr);
    DestroyMenu(menu);
}

static void SetModeAnalyze() {
    g_mode = 1;
    ShowWindow(GetDlgItem(g_hWnd, IDC_PATH), SW_SHOW);
    ShowWindow(GetDlgItem(g_hWnd, IDC_BACK), SW_SHOW);
    SetText(IDC_MODE, L"当前视图：大文件(>100MB) / 重复文件(>10MB)，勾选后点「清理选中」");
    wchar_t buf[MAX_PATH] = {};
    GetWindowTextW(GetDlgItem(g_hWnd, IDC_PATH), buf, MAX_PATH);
    std::wstring dir = ExpandEnvStr(buf);
    AppendLog(L"开始分析目录：" + dir);
    WorkRequest* req = new WorkRequest();
    req->kind = WORK_ANALYZE;
    req->analyzeDir = dir;
    StartWork(req);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS };
        InitCommonControlsEx(&icc);
        g_hFont = CreateFontW(-13, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
                              OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                              DEFAULT_PITCH | FF_DONTCARE, L"Microsoft YaHei UI");

        AddControl(hwnd, L"STATIC", L"DiskCleaner  ·  磁盘空间回收与垃圾清理", WS_CHILD | SS_LEFT,
                   20, 14, 500, 26, 0);
        wchar_t perm[128];
        swprintf(perm, 128, L"权限：%ls", g_elevated ? L"管理员" : L"普通（系统级清理按需提权）");
        AddControl(hwnd, L"STATIC", perm, WS_CHILD | SS_LEFT, 540, 18, 340, 20, 0);

        ULONGLONG freeC = 0, totalC = 0;
        wchar_t windir[MAX_PATH] = {};
        GetWindowsDirectoryW(windir, MAX_PATH);
        ULARGE_INTEGER fc = {}, tc = {};
        if (GetDiskFreeSpaceExW(windir, &fc, &tc, nullptr)) { freeC = fc.QuadPart; totalC = tc.QuadPart; }
        wchar_t fStr[32], tStr[32]; FormatSize(freeC, fStr, 32); FormatSize(totalC, tStr, 32);
        wchar_t diskInfo[256];
        swprintf(diskInfo, 256, L"系统盘剩余 %ls / %ls      ·      先扫描预览，再勾选清理，不自动删除个人文档",
                 fStr, tStr);
        AddControl(hwnd, L"STATIC", diskInfo, WS_CHILD | SS_LEFT, 20, 44, 860, 20, 0);

        AddControl(hwnd, L"BUTTON", L"扫描垃圾", WS_CHILD | BS_PUSHBUTTON, 20, 72, 100, 30, IDC_SCAN);
        AddControl(hwnd, L"BUTTON", L"清理选中", WS_CHILD | BS_PUSHBUTTON, 130, 72, 100, 30, IDC_CLEAN);
        AddControl(hwnd, L"BUTTON", L"DISM 组件清理 ▾", WS_CHILD | BS_PUSHBUTTON, 240, 72, 140, 30, IDC_DISM);
        AddControl(hwnd, L"BUTTON", L"大文件 / 重复文件", WS_CHILD | BS_PUSHBUTTON, 390, 72, 145, 30, IDC_ANALYZE);
        AddControl(hwnd, L"BUTTON", L"全选安全项", WS_CHILD | BS_PUSHBUTTON, 545, 72, 105, 30, IDC_SELF_SAFE);
        AddControl(hwnd, L"BUTTON", L"以管理员运行", WS_CHILD | BS_PUSHBUTTON, 660, 72, 120, 30, IDC_ELEVATE);

        AddControl(hwnd, L"STATIC", L"当前视图：垃圾扫描", WS_CHILD | SS_LEFT, 20, 110, 360, 20, IDC_MODE);
        AddControl(hwnd, L"EDIT", L"%USERPROFILE%", WS_CHILD | ES_AUTOHSCROLL | WS_BORDER,
                   540, 108, 280, 24, IDC_PATH);
        AddControl(hwnd, L"BUTTON", L"返回垃圾视图", WS_CHILD | BS_PUSHBUTTON,
                   830, 107, 130, 26, IDC_BACK);
        ShowWindow(GetDlgItem(hwnd, IDC_PATH), SW_HIDE);
        ShowWindow(GetDlgItem(hwnd, IDC_BACK), SW_HIDE);

        HWND lv = CreateWindowW(WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | WS_BORDER |
                                LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                                20, 136, 940, 340, hwnd,
                                reinterpret_cast<HMENU>(static_cast<UINT_PTR>(IDC_LIST)), g_hInst, nullptr);
        if (lv) SendMessageW(lv, WM_SETFONT, reinterpret_cast<WPARAM>(g_hFont), TRUE);
        // InitListView 需在 wWinMain 中 g_hWnd 赋值后调用

        AddControl(hwnd, L"STATIC", L"", WS_CHILD | SS_LEFT, 20, 484, 940, 22, IDC_SUMMARY);
        AddControl(hwnd, L"EDIT", L"", WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_BORDER,
                   20, 510, 940, 96, IDC_LOG);
        AddControl(hwnd, L"STATIC", L"提示：绿色「安全」为缓存/临时文件；黄色「注意」需手动勾选；组件清理与删除均为不可撤销操作。",
                   WS_CHILD | SS_LEFT, 20, 614, 940, 20, 0);
        return 0;
    }
    case WM_COMMAND: {
        WORD id = LOWORD(wParam);
        if (id == IDC_SCAN) StartScan();
        else if (id == IDC_CLEAN) DoCleanSelected();
        else if (id == IDC_DISM) ShowDismMenu();
        else if (id == IDC_ANALYZE) SetModeAnalyze();
        else if (id == IDC_BACK) {
            g_mode = 0;
            ShowWindow(GetDlgItem(g_hWnd, IDC_PATH), SW_HIDE);
            ShowWindow(GetDlgItem(g_hWnd, IDC_BACK), SW_HIDE);
            SetText(IDC_MODE, L"当前视图：垃圾扫描");
            PopulateRuleList();
            UpdateSummary();
        }
        else if (id == IDC_SELF_SAFE) {
            HWND lv = GetDlgItem(g_hWnd, IDC_LIST);
            int n = ListView_GetItemCount(lv);
            for (int i = 0; i < n; ++i) {
                wchar_t risk[16] = {};
                ListView_GetItemText(lv, i, 4, risk, 16);
                ListView_SetCheckState(lv, i, wcscmp(risk, L"安全") == 0 ? TRUE : FALSE);
            }
            UpdateSummary();
        }
        else if (id == IDC_ELEVATE) {
            if (g_elevated) MessageBoxW(g_hWnd, L"当前已以管理员权限运行。", APP_NAME, MB_ICONINFORMATION);
            else {
                wchar_t exe[MAX_PATH] = {}; GetModuleFileNameW(nullptr, exe, MAX_PATH);
                ShellExecuteW(nullptr, L"runas", exe, nullptr, nullptr, SW_SHOWNORMAL);
            }
        }
        else if (id == IDM_DISM_STD) TriggerDism(false);
        else if (id == IDM_DISM_RESET) TriggerDism(true);
        return 0;
    }
    case WM_NOTIFY: {
        NMHDR* hdr = reinterpret_cast<NMHDR*>(lParam);
        if (hdr->idFrom == IDC_LIST &&
            (hdr->code == LVN_ITEMCHANGED || hdr->code == NM_CLICK)) {
            UpdateSummary();
        }
        return 0;
    }
    case WM_WORKER_DONE: {
        WorkRequest* req = reinterpret_cast<WorkRequest*>(lParam);
        if (g_worker) { CloseHandle(g_worker); g_worker = nullptr; }
        SetButtonsEnabled(TRUE);
        if (req->kind == WORK_SCAN) {
            g_mode = 0;
            PopulateRuleList();
            SetText(IDC_MODE, L"当前视图：垃圾扫描（勾选后点「清理选中」）");
            ShowWindow(GetDlgItem(g_hWnd, IDC_PATH), SW_HIDE);
            ShowWindow(GetDlgItem(g_hWnd, IDC_BACK), SW_HIDE);
            UpdateSummary();
        } else if (req->kind == WORK_ANALYZE) {
            PopulateBigFileList();
            UpdateSummary();
        } else if (req->kind == WORK_CLEAN) {
            g_lastFreed = req->freed;
            StartScan();   // 清理完成后自动重新扫描
        }
        delete req;
        return 0;
    }
    case WM_LOG_REFRESH:
        RefreshLogView();
        return 0;
    case WM_CLEAN_DONE: {
        ULONGLONG freed = 0; int ok = 0, fail = 0;
        if (ReadCleanResult(freed, ok, fail)) {
            g_lastFreed = freed;
            DeleteFileW(ResultPath().c_str());
            wchar_t fStr[32]; FormatSize(freed, fStr, 32);
            wchar_t msg[192];
            swprintf(msg, 192, L"提权清理结果：已释放 %ls（成功 %d，跳过占用 %d）", fStr, ok, fail);
            AppendLog(msg);
        }
        StartScan();
        return 0;
    }
    case WM_CLOSE:
        if (g_worker) {
            MessageBoxW(hwnd, L"后台任务仍在执行，请等待完成后再关闭窗口。", APP_NAME, MB_ICONINFORMATION);
            return 0;
        }
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (g_hFont) DeleteObject(g_hFont);
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

// ---------------- 入口（含一次性提权子命令） ----------------

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int) {
    g_hInst = hInst;
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    // 提权子命令必须在单实例互斥体之前分发
    if (argv && argc >= 2) {
        if (wcscmp(argv[1], L"/cleanlist") == 0) {
            int code = RunElevatedCleanList();
            LocalFree(argv);
            return code;
        }
        if (wcscmp(argv[1], L"/dism") == 0 && argc >= 3) {
            int code = RunDism(_wtoi(argv[2]) != 0);
            LocalFree(argv);
            return code;
        }
    }

    HANDLE hMutex = CreateMutexW(nullptr, TRUE, MUTEX_NAME);
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowW(L"DiskCleanerClass", nullptr);
        if (existing) { ShowWindow(existing, SW_SHOW); SetForegroundWindow(existing); }
        if (hMutex) CloseHandle(hMutex);
        if (argv) LocalFree(argv);
        return 0;
    }
    g_elevated = IsElevated();

    WNDCLASSW wc = {};
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = hInst;
    wc.lpszClassName = L"DiskCleanerClass";
    wc.hIcon         = LoadIconW(hInst, MAKEINTRESOURCEW(1));
    wc.hCursor       = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    if (!RegisterClassW(&wc)) return 1;

    g_hWnd = CreateWindowW(L"DiskCleanerClass", L"DiskCleaner - 磁盘清理工具",
                           WS_OVERLAPPEDWINDOW,
                           CW_USEDEFAULT, CW_USEDEFAULT, 990, 680,
                           nullptr, nullptr, hInst, nullptr);
    if (!g_hWnd) return 1;

    wchar_t dir[MAX_PATH] = {};
    GetEnvironmentVariableW(L"USERPROFILE", dir, MAX_PATH);
    g_scanDir = dir;
    wchar_t buf[512];
    GetPrivateProfileStringW(L"Settings", L"AnalyzeDir", dir, buf, 512, ConfigPath().c_str());
    SetWindowTextW(GetDlgItem(g_hWnd, IDC_PATH), buf);

    InitListView();   // 此处 g_hWnd 已赋值，初始化列与复选框样式
    ShowWindow(g_hWnd, SW_SHOW);
    AppendLog(g_elevated ? L"DiskCleaner 启动（管理员权限）" : L"DiskCleaner 启动（普通权限）");
    StartScan();

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    wchar_t saveDir[MAX_PATH] = {};
    GetWindowTextW(GetDlgItem(g_hWnd, IDC_PATH), saveDir, MAX_PATH);
    WritePrivateProfileStringW(L"Settings", L"AnalyzeDir", saveDir, ConfigPath().c_str());

    if (argv) LocalFree(argv);
    if (hMutex) CloseHandle(hMutex);
    return static_cast<int>(msg.wParam);
}
