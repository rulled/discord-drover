#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <shlwapi.h>

#include <algorithm>
#include <fstream>
#include <string>
#include <vector>

#pragma comment(lib, "shlwapi.lib")

#ifdef DROVER_EMBED_VERSION_DLL
#include "embedded_version_dll.h"
#endif

static constexpr int IDC_HTTP = 1001;
static constexpr int IDC_SOCKS = 1002;
static constexpr int IDC_HOST = 1003;
static constexpr int IDC_PORT = 1004;
static constexpr int IDC_INSTALL = 1005;
static constexpr int IDC_UNINSTALL = 1006;
static constexpr int IDC_STATUS = 1007;

static HINSTANCE g_instance = nullptr;
static HWND g_http = nullptr;
static HWND g_socks = nullptr;
static HWND g_host = nullptr;
static HWND g_port = nullptr;
static HWND g_status = nullptr;

static HMENU ControlId(int id) {
    return reinterpret_cast<HMENU>(static_cast<INT_PTR>(id));
}

static std::wstring ExeDir() {
    wchar_t path[MAX_PATH]{};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    PathRemoveFileSpecW(path);
    std::wstring dir(path);
    if (!dir.empty() && dir.back() != L'\\') dir += L'\\';
    return dir;
}

static std::string Narrow(const std::wstring& value) {
    if (value.empty()) return "";
    const int size = WideCharToMultiByte(CP_UTF8, 0, value.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string result(size ? size - 1 : 0, '\0');
    if (size > 1) WideCharToMultiByte(CP_UTF8, 0, value.c_str(), -1, result.data(), size, nullptr, nullptr);
    return result;
}

static std::wstring GetText(HWND hwnd) {
    wchar_t buf[512]{};
    GetWindowTextW(hwnd, buf, static_cast<int>(std::size(buf)));
    return buf;
}

static bool FileExists(const std::wstring& path) {
    const DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

static bool DirExists(const std::wstring& path) {
    const DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

static std::wstring WithSlash(std::wstring path) {
    if (!path.empty() && path.back() != L'\\' && path.back() != L'/') path += L'\\';
    return path;
}

static bool ReadRegString(HKEY root, const std::wstring& subkey, const std::wstring& name, std::wstring* value) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return false;
    wchar_t buffer[MAX_PATH * 4]{};
    DWORD type = 0;
    DWORD bytes = sizeof(buffer);
    const LONG rc = RegQueryValueExW(key, name.empty() ? nullptr : name.c_str(), nullptr, &type, reinterpret_cast<BYTE*>(buffer), &bytes);
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) return false;
    *value = buffer;
    return true;
}

static bool HasDiscordExe(const std::wstring& dir) {
    return FileExists(dir + L"Discord.exe") || FileExists(dir + L"DiscordCanary.exe") || FileExists(dir + L"DiscordPTB.exe");
}

static void AddUnique(std::vector<std::wstring>* list, std::wstring value) {
    value = WithSlash(value);
    if (!DirExists(value)) return;
    const auto it = std::find_if(list->begin(), list->end(), [&](const std::wstring& item) { return _wcsicmp(item.c_str(), value.c_str()) == 0; });
    if (it == list->end()) list->push_back(value);
}

static std::vector<std::wstring> FindDiscordBaseDirs() {
    std::vector<std::wstring> bases;
    const wchar_t* apps[] = { L"Discord", L"DiscordCanary", L"DiscordPTB" };

    for (const auto* app : apps) {
        std::wstring value;
        if (ReadRegString(HKEY_CURRENT_USER, std::wstring(L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\") + app, L"InstallLocation", &value)) {
            AddUnique(&bases, value);
        }
    }

    std::wstring command;
    if (ReadRegString(HKEY_CURRENT_USER, L"Software\\Classes\\Discord\\shell\\open\\command", L"", &command)) {
        const size_t appPos = command.find(L"\\app-");
        if (appPos != std::wstring::npos) {
            AddUnique(&bases, command.substr(1, appPos));
        }
    }

    wchar_t localAppData[MAX_PATH]{};
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", localAppData, MAX_PATH) > 0) {
        AddUnique(&bases, std::wstring(localAppData) + L"\\Discord");
        AddUnique(&bases, std::wstring(localAppData) + L"\\DiscordCanary");
        AddUnique(&bases, std::wstring(localAppData) + L"\\DiscordPTB");
    }

    return bases;
}

static std::vector<std::wstring> FindDiscordDirs() {
    std::vector<std::wstring> dirs;
    for (const auto& base : FindDiscordBaseDirs()) {
        WIN32_FIND_DATAW data{};
        HANDLE find = FindFirstFileW((base + L"app-*").c_str(), &data);
        if (find == INVALID_HANDLE_VALUE) continue;
        do {
            if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
            const std::wstring dir = WithSlash(base + data.cFileName);
            if (HasDiscordExe(dir)) AddUnique(&dirs, dir);
        } while (FindNextFileW(find, &data));
        FindClose(find);
    }
    return dirs;
}

static bool IsDiscordRunning() {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    bool found = false;
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, L"Discord.exe") == 0 || _wcsicmp(entry.szExeFile, L"DiscordCanary.exe") == 0 || _wcsicmp(entry.szExeFile, L"DiscordPTB.exe") == 0) {
                found = true;
                break;
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return found;
}

static bool BuildProxy(std::wstring* proxy) {
    const bool http = SendMessageW(g_http, BM_GETCHECK, 0, 0) == BST_CHECKED;
    const bool socks = SendMessageW(g_socks, BM_GETCHECK, 0, 0) == BST_CHECKED;
    const std::wstring host = GetText(g_host);
    const int port = _wtoi(GetText(g_port).c_str());

    if (!http && !socks) {
        MessageBoxW(nullptr, L"Select HTTP or SOCKS5 proxy type.", L"Drover", MB_ICONERROR);
        return false;
    }
    if (host.empty()) {
        MessageBoxW(nullptr, L"Host is required.", L"Drover", MB_ICONERROR);
        return false;
    }
    if (port < 1 || port > 65535) {
        MessageBoxW(nullptr, L"Port must be between 1 and 65535.", L"Drover", MB_ICONERROR);
        return false;
    }

    *proxy = std::wstring(http ? L"http://" : L"socks5://") + host + L":" + std::to_wstring(port);
    return true;
}

static bool WriteConfig(const std::wstring& path, const std::wstring& proxy) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) return false;
    file << "proxy = " << Narrow(proxy) << "\r\n";
    file << "udp-bypass = socks5-udp\r\n";
    return true;
}

static bool WriteVersionDll(const std::wstring& path) {
#ifdef DROVER_EMBED_VERSION_DLL
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) return false;
    file.write(reinterpret_cast<const char*>(kEmbeddedVersionDll), static_cast<std::streamsize>(kEmbeddedVersionDllSize));
    return file.good();
#else
    const std::wstring dll = ExeDir() + L"version.dll";
    return FileExists(dll) && CopyFileW(dll.c_str(), path.c_str(), FALSE);
#endif
}

static void Install() {
    std::wstring proxy;
    if (!BuildProxy(&proxy)) return;
    if (IsDiscordRunning()) {
        MessageBoxW(nullptr, L"Please exit Discord before installing.", L"Drover", MB_ICONERROR);
        return;
    }

#ifndef DROVER_EMBED_VERSION_DLL
    if (!FileExists(ExeDir() + L"version.dll")) {
        MessageBoxW(nullptr, L"version.dll must be in the same folder as drover.exe.", L"Drover", MB_ICONERROR);
        return;
    }
#endif

    const auto dirs = FindDiscordDirs();
    if (dirs.empty()) {
        MessageBoxW(nullptr, L"Discord app-* folder was not found.", L"Drover", MB_ICONERROR);
        return;
    }

    std::wstring errors;
    WriteConfig(ExeDir() + L"drover.ini", proxy);
    for (const auto& dir : dirs) {
        if (!WriteConfig(dir + L"drover.ini", proxy)) errors += dir + L"drover.ini\r\n";
        if (!WriteVersionDll(dir + L"version.dll")) errors += dir + L"version.dll\r\n";
    }

    if (!errors.empty()) {
        MessageBoxW(nullptr, (L"Some files could not be written:\r\n" + errors).c_str(), L"Drover", MB_ICONERROR);
        return;
    }

    SetWindowTextW(g_status, (L"Installed to " + std::to_wstring(dirs.size()) + L" Discord folder(s).").c_str());
    MessageBoxW(nullptr, L"Installation complete. Start Discord and test voice.", L"Drover", MB_ICONINFORMATION);
}

static void Uninstall() {
    if (IsDiscordRunning()) {
        MessageBoxW(nullptr, L"Please exit Discord before uninstalling.", L"Drover", MB_ICONERROR);
        return;
    }

    const auto dirs = FindDiscordDirs();
    std::wstring errors;
    for (const auto& dir : dirs) {
        const std::wstring ini = dir + L"drover.ini";
        const std::wstring dll = dir + L"version.dll";
        if (FileExists(ini) && !DeleteFileW(ini.c_str())) errors += ini + L"\r\n";
        if (FileExists(dll) && !DeleteFileW(dll.c_str())) errors += dll + L"\r\n";
    }

    if (!errors.empty()) {
        MessageBoxW(nullptr, (L"Some files could not be deleted:\r\n" + errors).c_str(), L"Drover", MB_ICONERROR);
        return;
    }

    SetWindowTextW(g_status, L"Uninstalled.");
    MessageBoxW(nullptr, L"Uninstallation complete.", L"Drover", MB_ICONINFORMATION);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    switch (msg) {
    case WM_CREATE: {
        CreateWindowW(L"STATIC", L"Discord Drover", WS_CHILD | WS_VISIBLE, 20, 16, 250, 22, hwnd, nullptr, g_instance, nullptr);
        g_http = CreateWindowW(L"BUTTON", L"HTTP", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON | WS_GROUP, 20, 50, 80, 24, hwnd, ControlId(IDC_HTTP), g_instance, nullptr);
        g_socks = CreateWindowW(L"BUTTON", L"SOCKS5", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON, 110, 50, 90, 24, hwnd, ControlId(IDC_SOCKS), g_instance, nullptr);
        SendMessageW(g_http, BM_SETCHECK, BST_CHECKED, 0);
        CreateWindowW(L"STATIC", L"Host", WS_CHILD | WS_VISIBLE, 20, 88, 60, 22, hwnd, nullptr, g_instance, nullptr);
        g_host = CreateWindowW(L"EDIT", L"127.0.0.1", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 80, 86, 170, 24, hwnd, ControlId(IDC_HOST), g_instance, nullptr);
        CreateWindowW(L"STATIC", L"Port", WS_CHILD | WS_VISIBLE, 20, 120, 60, 22, hwnd, nullptr, g_instance, nullptr);
        g_port = CreateWindowW(L"EDIT", L"10808", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_NUMBER, 80, 118, 90, 24, hwnd, ControlId(IDC_PORT), g_instance, nullptr);
        CreateWindowW(L"BUTTON", L"Install", WS_CHILD | WS_VISIBLE, 20, 158, 105, 30, hwnd, ControlId(IDC_INSTALL), g_instance, nullptr);
        CreateWindowW(L"BUTTON", L"Uninstall", WS_CHILD | WS_VISIBLE, 145, 158, 105, 30, hwnd, ControlId(IDC_UNINSTALL), g_instance, nullptr);
        g_status = CreateWindowW(L"STATIC", L"UDP voice mode: SOCKS5 UDP ASSOCIATE", WS_CHILD | WS_VISIBLE, 20, 204, 330, 24, hwnd, ControlId(IDC_STATUS), g_instance, nullptr);
        break;
    }
    case WM_COMMAND:
        if (LOWORD(wparam) == IDC_INSTALL) Install();
        if (LOWORD(wparam) == IDC_UNINSTALL) Uninstall();
        break;
    case WM_DESTROY:
        PostQuitMessage(0);
        break;
    default:
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    return 0;
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    g_instance = instance;
    WNDCLASSW wc{};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = instance;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"DroverInstallerWindow";
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"Drover", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, CW_USEDEFAULT, CW_USEDEFAULT, 380, 290, nullptr, nullptr, instance, nullptr);
    ShowWindow(hwnd, show);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}
