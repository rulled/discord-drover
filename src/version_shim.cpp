#define WIN32_LEAN_AND_MEAN
#define VER_H
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <cstdarg>
#include <cstdlib>
#include <cstdint>
#include <fstream>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "MinHook.h"

static HMODULE g_originalVersion = nullptr;
static std::wstring g_proxy = L"http://127.0.0.1:10808";
static std::string g_udpBypass = "quic-initial";
static std::string g_socksHost = "127.0.0.1";
static uint16_t g_socksPort = 10808;
static std::wstring g_commandLine;
static std::mutex g_socketMutex;
static std::mutex g_logMutex;
static std::wstring g_logPath;
static bool g_enableLog = false;

struct SocketInfo {
    bool udp = false;
    bool firstSent = false;
    bool hasRemote = false;
    bool socksReady = false;
    SOCKET socksControl = INVALID_SOCKET;
    sockaddr_storage relay{};
    int relayLen = 0;
    sockaddr_storage remote{};
    int remoteLen = 0;
};

static std::unordered_map<SOCKET, SocketInfo> g_sockets;

static decltype(&GetCommandLineW) RealGetCommandLineW = GetCommandLineW;
static decltype(&GetEnvironmentVariableW) RealGetEnvironmentVariableW = GetEnvironmentVariableW;
static decltype(&socket) RealSocket = socket;
static decltype(&WSASocketW) RealWSASocketW = WSASocketW;
static decltype(&WSASocketA) RealWSASocketA = WSASocketA;
static decltype(&connect) RealConnect = connect;
static decltype(&WSAConnect) RealWSAConnect = WSAConnect;
static decltype(&send) RealSend = send;
static decltype(&WSASend) RealWSASend = WSASend;
static decltype(&sendto) RealSendTo = sendto;
static decltype(&WSASendTo) RealWSASendTo = WSASendTo;
static decltype(&recv) RealRecv = recv;
static decltype(&WSARecv) RealWSARecv = WSARecv;
static decltype(&recvfrom) RealRecvFrom = recvfrom;
static decltype(&WSARecvFrom) RealWSARecvFrom = WSARecvFrom;
static decltype(&closesocket) RealCloseSocket = closesocket;

static std::wstring DllDirectory(HMODULE module) {
    wchar_t path[MAX_PATH]{};
    GetModuleFileNameW(module, path, MAX_PATH);
    std::wstring value(path);
    const auto slash = value.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"" : value.substr(0, slash + 1);
}

static void Log(const char* format, ...) {
    if (!g_enableLog || g_logPath.empty()) return;

    char message[1024]{};
    va_list args;
    va_start(args, format);
    vsnprintf_s(message, sizeof(message), _TRUNCATE, format, args);
    va_end(args);

    SYSTEMTIME now{};
    GetLocalTime(&now);

    std::lock_guard<std::mutex> lock(g_logMutex);
    std::ofstream file(g_logPath, std::ios::app);
    if (!file) return;
    file << now.wHour << ':' << now.wMinute << ':' << now.wSecond << '.' << now.wMilliseconds << ' ' << message << '\n';
}

static std::string AddrToString(const sockaddr* addr, int len) {
    if (!addr || len <= 0) return "none";

    char host[NI_MAXHOST]{};
    char service[NI_MAXSERV]{};
    if (getnameinfo(addr, len, host, sizeof(host), service, sizeof(service), NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
        return "unknown";
    }
    return std::string(host) + ":" + service;
}

static std::string Trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

static std::wstring Widen(const std::string& value) {
    if (value.empty()) return L"";
    const int size = MultiByteToWideChar(CP_UTF8, 0, value.c_str(), -1, nullptr, 0);
    std::wstring result(size ? size - 1 : 0, L'\0');
    if (size > 1) MultiByteToWideChar(CP_UTF8, 0, value.c_str(), -1, result.data(), size);
    return result;
}

static void ParseProxyEndpoint(const std::string& value) {
    std::string endpoint = value;
    const auto scheme = endpoint.find("://");
    if (scheme != std::string::npos) endpoint = endpoint.substr(scheme + 3);

    const auto slash = endpoint.find('/');
    if (slash != std::string::npos) endpoint = endpoint.substr(0, slash);

    const auto at = endpoint.find('@');
    if (at != std::string::npos) endpoint = endpoint.substr(at + 1);

    const auto colon = endpoint.rfind(':');
    if (colon == std::string::npos) return;

    const auto host = endpoint.substr(0, colon);
    const auto port = endpoint.substr(colon + 1);
    if (!host.empty() && !port.empty()) {
        const int parsed = atoi(port.c_str());
        if (parsed > 0 && parsed <= 65535) {
            g_socksHost = host;
            g_socksPort = static_cast<uint16_t>(parsed);
        }
    }
}

static void LoadConfig(HMODULE module) {
    const auto dir = DllDirectory(module);
    g_logPath = dir + L"drover.log";

    std::ifstream file(dir + L"drover.ini");
    std::string line;
    while (std::getline(file, line)) {
        line = Trim(line);
        if (line.empty() || line[0] == ';' || line[0] == '[') continue;

        const auto eq = line.find('=');
        if (eq == std::string::npos) continue;

        auto key = Trim(line.substr(0, eq));
        auto value = Trim(line.substr(eq + 1));
        std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) { return (char)std::tolower(c); });
        std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) { return (char)std::tolower(c); });

        if (key == "proxy" && !value.empty()) {
            g_proxy = Widen(value);
            ParseProxyEndpoint(value);
        } else if (key == "udp-bypass" && !value.empty()) {
            g_udpBypass = value;
        } else if (key == "log" && (value == "1" || value == "true" || value == "yes" || value == "on")) {
            g_enableLog = true;
        }
    }

    if (g_enableLog) std::ofstream(g_logPath, std::ios::trunc) << "discord-drover cpp shim log\n";

    Log("config proxy=%ls udp-bypass=%s socks=%s:%u", g_proxy.c_str(), g_udpBypass.c_str(), g_socksHost.c_str(), g_socksPort);
}

static bool IsUdpSocket(int type, int protocol) {
    return type == SOCK_DGRAM && (protocol == IPPROTO_UDP || protocol == 0);
}

static void TrackSocket(SOCKET s, int type, int protocol) {
    if (s == INVALID_SOCKET) return;
    std::lock_guard<std::mutex> lock(g_socketMutex);
    const bool udp = IsUdpSocket(type, protocol);
    g_sockets[s] = SocketInfo{ udp };
    if (udp) Log("udp socket created s=%llu type=%d protocol=%d", static_cast<unsigned long long>(s), type, protocol);
}

static void ForgetSocket(SOCKET s) {
    SOCKET control = INVALID_SOCKET;
    {
        std::lock_guard<std::mutex> lock(g_socketMutex);
        auto it = g_sockets.find(s);
        if (it != g_sockets.end()) {
            control = it->second.socksControl;
            g_sockets.erase(it);
        }
    }
    if (control != INVALID_SOCKET) RealCloseSocket(control);
}

static bool ShouldBypass(SOCKET s) {
    std::lock_guard<std::mutex> lock(g_socketMutex);
    auto it = g_sockets.find(s);
    if (it == g_sockets.end() || !it->second.udp || it->second.firstSent) return false;
    it->second.firstSent = true;
    return true;
}

static bool SaveRemote(SOCKET s, const sockaddr* addr, int addrLen) {
    if (!addr || addrLen <= 0 || addrLen > static_cast<int>(sizeof(sockaddr_storage))) return false;

    std::lock_guard<std::mutex> lock(g_socketMutex);
    auto it = g_sockets.find(s);
    if (it == g_sockets.end() || !it->second.udp) return false;

    memcpy(&it->second.remote, addr, addrLen);
    it->second.remoteLen = addrLen;
    it->second.hasRemote = true;
    return true;
}

static bool GetRemote(SOCKET s, sockaddr_storage* addr, int* addrLen) {
    std::lock_guard<std::mutex> lock(g_socketMutex);
    auto it = g_sockets.find(s);
    if (it == g_sockets.end() || !it->second.udp || !it->second.hasRemote) return false;
    *addr = it->second.remote;
    *addrLen = it->second.remoteLen;
    return true;
}

static bool IsSocksUdpMode() {
    return g_udpBypass == "socks5-udp" || g_udpBypass == "socks-udp";
}

static bool IsTrackedUdpSocket(SOCKET s) {
    std::lock_guard<std::mutex> lock(g_socketMutex);
    auto it = g_sockets.find(s);
    return it != g_sockets.end() && it->second.udp;
}

static bool ReadExactSocket(SOCKET s, uint8_t* out, int len) {
    int offset = 0;
    while (offset < len) {
        const int got = RealRecv(s, reinterpret_cast<char*>(out + offset), len - offset, 0);
        if (got <= 0) return false;
        offset += got;
    }
    return true;
}

static bool ResolveEndpoint(const std::string& host, uint16_t port, sockaddr_storage* out, int* outLen) {
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_family = AF_UNSPEC;

    char portText[16]{};
    _snprintf_s(portText, sizeof(portText), _TRUNCATE, "%u", port);

    addrinfo* result = nullptr;
    if (getaddrinfo(host.c_str(), portText, &hints, &result) != 0 || !result) return false;

    memcpy(out, result->ai_addr, result->ai_addrlen);
    *outLen = static_cast<int>(result->ai_addrlen);
    freeaddrinfo(result);
    return true;
}

static bool BuildSocksUdpPacket(const sockaddr* target, int targetLen, const char* payload, int payloadLen, std::vector<char>* out) {
    if (!target || !payload || payloadLen < 0 || !out) return false;

    out->clear();
    out->push_back(0);
    out->push_back(0);
    out->push_back(0);

    if (target->sa_family == AF_INET && targetLen >= static_cast<int>(sizeof(sockaddr_in))) {
        const auto* in = reinterpret_cast<const sockaddr_in*>(target);
        out->push_back(0x01);
        const auto* addr = reinterpret_cast<const char*>(&in->sin_addr);
        out->insert(out->end(), addr, addr + 4);
        const auto* port = reinterpret_cast<const char*>(&in->sin_port);
        out->insert(out->end(), port, port + 2);
    } else if (target->sa_family == AF_INET6 && targetLen >= static_cast<int>(sizeof(sockaddr_in6))) {
        const auto* in6 = reinterpret_cast<const sockaddr_in6*>(target);
        out->push_back(0x04);
        const auto* addr = reinterpret_cast<const char*>(&in6->sin6_addr);
        out->insert(out->end(), addr, addr + 16);
        const auto* port = reinterpret_cast<const char*>(&in6->sin6_port);
        out->insert(out->end(), port, port + 2);
    } else {
        return false;
    }

    out->insert(out->end(), payload, payload + payloadLen);
    return true;
}

static int ParseSocksUdpPacket(char* buffer, int len, sockaddr_storage* from, int* fromLen) {
    if (!buffer || len < 10 || buffer[0] != 0 || buffer[1] != 0 || buffer[2] != 0) return -1;

    int offset = 4;
    memset(from, 0, sizeof(*from));

    if (buffer[3] == 0x01) {
        if (len < offset + 4 + 2) return -1;
        auto* in = reinterpret_cast<sockaddr_in*>(from);
        in->sin_family = AF_INET;
        memcpy(&in->sin_addr, buffer + offset, 4);
        offset += 4;
        memcpy(&in->sin_port, buffer + offset, 2);
        offset += 2;
        *fromLen = sizeof(sockaddr_in);
    } else if (buffer[3] == 0x04) {
        if (len < offset + 16 + 2) return -1;
        auto* in6 = reinterpret_cast<sockaddr_in6*>(from);
        in6->sin6_family = AF_INET6;
        memcpy(&in6->sin6_addr, buffer + offset, 16);
        offset += 16;
        memcpy(&in6->sin6_port, buffer + offset, 2);
        offset += 2;
        *fromLen = sizeof(sockaddr_in6);
    } else {
        return -1;
    }

    const int payloadLen = len - offset;
    if (payloadLen <= 0) return -1;
    memmove(buffer, buffer + offset, payloadLen);
    return payloadLen;
}

static bool EnsureSocksUdpRelay(SOCKET s, const sockaddr* target, int targetLen) {
    if (!IsSocksUdpMode() || !target || targetLen <= 0) return false;

    {
        std::lock_guard<std::mutex> lock(g_socketMutex);
        auto it = g_sockets.find(s);
        if (it != g_sockets.end() && it->second.socksReady) return true;
    }

    sockaddr_storage proxyAddr{};
    int proxyLen = 0;
    if (!ResolveEndpoint(g_socksHost, g_socksPort, &proxyAddr, &proxyLen)) {
        Log("socks udp resolve failed host=%s port=%u", g_socksHost.c_str(), g_socksPort);
        return false;
    }

    SOCKET control = RealSocket(proxyAddr.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (control == INVALID_SOCKET) return false;

    if (RealConnect(control, reinterpret_cast<const sockaddr*>(&proxyAddr), proxyLen) != 0) {
        Log("socks udp control connect failed err=%d", WSAGetLastError());
        RealCloseSocket(control);
        return false;
    }
    Log("socks udp control connected s=%llu proxy=%s target=%s", static_cast<unsigned long long>(s), AddrToString(reinterpret_cast<const sockaddr*>(&proxyAddr), proxyLen).c_str(), AddrToString(target, targetLen).c_str());

    uint8_t greeting[3]{ 0x05, 0x01, 0x00 };
    if (RealSend(control, reinterpret_cast<const char*>(greeting), sizeof(greeting), 0) != sizeof(greeting)) {
        RealCloseSocket(control);
        return false;
    }
    uint8_t greetingReply[2]{};
    if (!ReadExactSocket(control, greetingReply, sizeof(greetingReply)) || greetingReply[0] != 0x05 || greetingReply[1] != 0x00) {
        Log("socks udp greeting failed reply=%u,%u", greetingReply[0], greetingReply[1]);
        RealCloseSocket(control);
        return false;
    }

    uint8_t associate[10]{ 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    if (RealSend(control, reinterpret_cast<const char*>(associate), sizeof(associate), 0) != sizeof(associate)) {
        RealCloseSocket(control);
        return false;
    }

    uint8_t head[4]{};
    if (!ReadExactSocket(control, head, sizeof(head)) || head[0] != 0x05 || head[1] != 0x00) {
        Log("socks udp associate failed reply=%u,%u,%u,%u", head[0], head[1], head[2], head[3]);
        RealCloseSocket(control);
        return false;
    }

    sockaddr_storage relay{};
    int relayLen = 0;
    if (head[3] == 0x01) {
        uint8_t addr[4]{};
        uint8_t port[2]{};
        if (!ReadExactSocket(control, addr, 4) || !ReadExactSocket(control, port, 2)) {
            RealCloseSocket(control);
            return false;
        }
        auto* in = reinterpret_cast<sockaddr_in*>(&relay);
        in->sin_family = AF_INET;
        memcpy(&in->sin_addr, addr, 4);
        memcpy(&in->sin_port, port, 2);
        if (in->sin_addr.s_addr == 0) in->sin_addr = reinterpret_cast<const sockaddr_in*>(&proxyAddr)->sin_addr;
        relayLen = sizeof(sockaddr_in);
    } else {
        Log("socks udp unsupported relay atyp=%u", head[3]);
        RealCloseSocket(control);
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(g_socketMutex);
        auto it = g_sockets.find(s);
        if (it == g_sockets.end() || !it->second.udp) {
            RealCloseSocket(control);
            return false;
        }
        it->second.socksReady = true;
        it->second.socksControl = control;
        memcpy(&it->second.relay, &relay, relayLen);
        it->second.relayLen = relayLen;
        memcpy(&it->second.remote, target, targetLen);
        it->second.remoteLen = targetLen;
        it->second.hasRemote = true;
    }

    Log("socks udp ready s=%llu relay=%s target=%s", static_cast<unsigned long long>(s), AddrToString(reinterpret_cast<const sockaddr*>(&relay), relayLen).c_str(), AddrToString(target, targetLen).c_str());
    return true;
}

static bool GetSocksRelay(SOCKET s, sockaddr_storage* relay, int* relayLen, sockaddr_storage* remote, int* remoteLen) {
    std::lock_guard<std::mutex> lock(g_socketMutex);
    auto it = g_sockets.find(s);
    if (it == g_sockets.end() || !it->second.socksReady) return false;
    *relay = it->second.relay;
    *relayLen = it->second.relayLen;
    *remote = it->second.remote;
    *remoteLen = it->second.remoteLen;
    return true;
}

static bool IsDiscordIpDiscovery(const char* buf, int len) {
    if (!buf || len != 74) return false;

    const auto* bytes = reinterpret_cast<const uint8_t*>(buf);
    if (bytes[0] != 0x00 || bytes[1] != 0x01 || bytes[2] != 0x00 || bytes[3] != 0x46) return false;

    for (int i = 8; i < 72; ++i) {
        if (bytes[i] != 0x00) return false;
    }
    return true;
}

static void SendLegacyBypass(SOCKET s, const sockaddr* to, int tolen) {
    uint8_t payload = 0;
    if (to) RealSendTo(s, reinterpret_cast<const char*>(&payload), 1, 0, to, tolen);
    else RealSend(s, reinterpret_cast<const char*>(&payload), 1, 0);
    payload = 1;
    if (to) RealSendTo(s, reinterpret_cast<const char*>(&payload), 1, 0, to, tolen);
    else RealSend(s, reinterpret_cast<const char*>(&payload), 1, 0);
    Sleep(50);
}

static void SendDiscordZero16Bypass(SOCKET s, const sockaddr* to, int tolen, int repeats) {
    uint8_t payload[16]{};
    for (int i = 0; i < repeats; ++i) {
        if (to) RealSendTo(s, reinterpret_cast<const char*>(payload), sizeof(payload), 0, to, tolen);
        else RealSend(s, reinterpret_cast<const char*>(payload), sizeof(payload), 0);
        if (i + 1 < repeats) Sleep(20);
    }
    Sleep(50);
}

static void SendOneQuicInitialBypass(SOCKET s, const sockaddr* to, int tolen, uint8_t nonce) {
    uint8_t packet[1200]{};
    const uint64_t tick = GetTickCount64() + nonce * 0x10001ULL;
    const uint16_t payloadLen = static_cast<uint16_t>(sizeof(packet) - 26);
    const uint16_t encodedLen = static_cast<uint16_t>(0x4000 | payloadLen);

    packet[0] = 0xC3;
    packet[1] = 0x00;
    packet[2] = 0x00;
    packet[3] = 0x00;
    packet[4] = 0x01;
    packet[5] = 0x08;
    for (int i = 0; i < 8; ++i) packet[6 + i] = static_cast<uint8_t>((tick >> ((i % 8) * 8)) ^ (0xA5 + i * 17));
    packet[14] = 0x08;
    for (int i = 0; i < 8; ++i) packet[15 + i] = static_cast<uint8_t>((tick >> (((7 - i) % 8) * 8)) ^ (0x5A + i * 13));
    packet[23] = 0x00;
    packet[24] = static_cast<uint8_t>(encodedLen >> 8);
    packet[25] = static_cast<uint8_t>(encodedLen);
    packet[26] = static_cast<uint8_t>(tick);
    packet[27] = static_cast<uint8_t>(tick >> 8);
    packet[28] = static_cast<uint8_t>(tick >> 16);
    packet[29] = static_cast<uint8_t>(tick >> 24);
    for (int i = 30; i < static_cast<int>(sizeof(packet)); ++i) packet[i] = static_cast<uint8_t>(i * 31 + tick);

    if (to) RealSendTo(s, reinterpret_cast<const char*>(packet), sizeof(packet), 0, to, tolen);
    else RealSend(s, reinterpret_cast<const char*>(packet), sizeof(packet), 0);
}

static void SendQuicInitialBypass(SOCKET s, const sockaddr* to, int tolen) {
    SendOneQuicInitialBypass(s, to, tolen, 0);
    Sleep(50);
}

static void SendQuicInitialBurstBypass(SOCKET s, const sockaddr* to, int tolen) {
    SendOneQuicInitialBypass(s, to, tolen, 0);
    Sleep(20);
    SendOneQuicInitialBypass(s, to, tolen, 1);
    Sleep(20);
    SendOneQuicInitialBypass(s, to, tolen, 2);
    Sleep(50);
}

static void SendUdpBypass(SOCKET s, const sockaddr* to, int tolen, int originalLen) {
    if (g_udpBypass == "off") return;
    if (IsSocksUdpMode()) return;
    Log("udp bypass mode=%s s=%llu target=%s original-len=%d", g_udpBypass.c_str(), static_cast<unsigned long long>(s), AddrToString(to, tolen).c_str(), originalLen);
    if (g_udpBypass == "legacy") {
        if (originalLen == 74) SendLegacyBypass(s, to, tolen);
        return;
    }
    if (g_udpBypass == "discord-zero16") {
        if (originalLen == 74) SendDiscordZero16Bypass(s, to, tolen, 2);
        return;
    }
    if (g_udpBypass == "discord-zero16-r5") {
        if (originalLen == 74) SendDiscordZero16Bypass(s, to, tolen, 5);
        return;
    }
    if (g_udpBypass == "discord-zero16-r10") {
        if (originalLen == 74) SendDiscordZero16Bypass(s, to, tolen, 10);
        return;
    }
    if (g_udpBypass == "quic-initial-burst") {
        SendQuicInitialBurstBypass(s, to, tolen);
        return;
    }
    SendQuicInitialBypass(s, to, tolen);
}

static void SendDiscordDiscoveryBypass(SOCKET s, const sockaddr* to, int tolen, int originalLen) {
    if (g_udpBypass.rfind("discord-zero16", 0) != 0) return;

    Log("discord discovery bypass mode=%s s=%llu target=%s original-len=%d", g_udpBypass.c_str(), static_cast<unsigned long long>(s), AddrToString(to, tolen).c_str(), originalLen);
    SendUdpBypass(s, to, tolen, originalLen);
}

static LPWSTR WINAPI MineGetCommandLineW() {
    const wchar_t* real = RealGetCommandLineW();
    g_commandLine = real ? real : L"";
    if (!g_proxy.empty() && g_commandLine.find(L"--proxy-server=") == std::wstring::npos) {
        g_commandLine += L" --proxy-server=" + g_proxy;
    }
    return g_commandLine.data();
}

static DWORD WINAPI MineGetEnvironmentVariableW(LPCWSTR name, LPWSTR buffer, DWORD size) {
    std::wstring key = name ? name : L"";
    std::transform(key.begin(), key.end(), key.begin(), [](wchar_t c) { return (wchar_t)towlower(c); });
    if (!g_proxy.empty() && (key == L"http_proxy" || key == L"https_proxy" || key == L"HTTP_PROXY" || key == L"HTTPS_PROXY")) {
        if (buffer && size > 0) lstrcpynW(buffer, g_proxy.c_str(), size);
        return static_cast<DWORD>(g_proxy.size());
    }
    return RealGetEnvironmentVariableW(name, buffer, size);
}

static int SendViaSocksUdp(SOCKET s, const char* buf, int len, int flags, const sockaddr* to, int tolen, bool connected) {
    sockaddr_storage relay{};
    sockaddr_storage remote{};
    int relayLen = 0;
    int remoteLen = 0;

    const sockaddr* target = to;
    int targetLen = tolen;
    if (!target && GetRemote(s, &remote, &remoteLen)) {
        target = reinterpret_cast<const sockaddr*>(&remote);
        targetLen = remoteLen;
    }

    if (!target) {
        Log("socks udp send failed s=%llu no target len=%d", static_cast<unsigned long long>(s), len);
        return SOCKET_ERROR;
    }
    if (!EnsureSocksUdpRelay(s, target, targetLen)) {
        Log("socks udp send failed s=%llu relay not ready target=%s len=%d err=%d", static_cast<unsigned long long>(s), AddrToString(target, targetLen).c_str(), len, WSAGetLastError());
        return SOCKET_ERROR;
    }
    if (!GetSocksRelay(s, &relay, &relayLen, &remote, &remoteLen)) {
        Log("socks udp send failed s=%llu no relay state", static_cast<unsigned long long>(s));
        return SOCKET_ERROR;
    }

    std::vector<char> packet;
    if (!BuildSocksUdpPacket(reinterpret_cast<const sockaddr*>(&remote), remoteLen, buf, len, &packet)) {
        Log("socks udp send failed s=%llu build packet target=%s len=%d", static_cast<unsigned long long>(s), AddrToString(reinterpret_cast<const sockaddr*>(&remote), remoteLen).c_str(), len);
        return SOCKET_ERROR;
    }

    const int rc = connected
        ? RealSend(s, packet.data(), static_cast<int>(packet.size()), flags)
        : RealSendTo(s, packet.data(), static_cast<int>(packet.size()), flags, reinterpret_cast<const sockaddr*>(&relay), relayLen);
    if (rc == SOCKET_ERROR) {
        Log("socks udp send failed s=%llu target=%s relay=%s len=%d err=%d", static_cast<unsigned long long>(s), AddrToString(reinterpret_cast<const sockaddr*>(&remote), remoteLen).c_str(), AddrToString(reinterpret_cast<const sockaddr*>(&relay), relayLen).c_str(), len, WSAGetLastError());
    } else if (len == 8 || len == 74) {
        Log("socks udp sent s=%llu target=%s relay=%s payload-len=%d packet-len=%d", static_cast<unsigned long long>(s), AddrToString(reinterpret_cast<const sockaddr*>(&remote), remoteLen).c_str(), AddrToString(reinterpret_cast<const sockaddr*>(&relay), relayLen).c_str(), len, rc);
    }
    return rc;
}

static int UnwrapSocksUdp(SOCKET s, char* buf, int len, sockaddr* from, int* fromLen) {
    sockaddr_storage relay{};
    sockaddr_storage remote{};
    int relayLen = 0;
    int remoteLen = 0;
    if (!GetSocksRelay(s, &relay, &relayLen, &remote, &remoteLen)) return len;

    sockaddr_storage parsed{};
    int parsedLen = 0;
    const int payloadLen = ParseSocksUdpPacket(buf, len, &parsed, &parsedLen);
    if (payloadLen <= 0) return len;

    if (payloadLen == 52 || payloadLen == 74 || payloadLen > 100) {
        Log("socks udp recv s=%llu from=%s payload-len=%d packet-len=%d", static_cast<unsigned long long>(s), AddrToString(reinterpret_cast<const sockaddr*>(&parsed), parsedLen).c_str(), payloadLen, len);
    }

    if (from && fromLen && *fromLen >= parsedLen) {
        memcpy(from, &parsed, parsedLen);
        *fromLen = parsedLen;
    }
    return payloadLen;
}

static SOCKET WSAAPI MineSocket(int af, int type, int protocol) {
    SOCKET s = RealSocket(af, type, protocol);
    TrackSocket(s, type, protocol);
    return s;
}

static SOCKET WSAAPI MineWSASocketW(int af, int type, int protocol, LPWSAPROTOCOL_INFOW info, GROUP group, DWORD flags) {
    SOCKET s = RealWSASocketW(af, type, protocol, info, group, flags);
    TrackSocket(s, type, protocol);
    return s;
}

static SOCKET WSAAPI MineWSASocketA(int af, int type, int protocol, LPWSAPROTOCOL_INFOA info, GROUP group, DWORD flags) {
    SOCKET s = RealWSASocketA(af, type, protocol, info, group, flags);
    TrackSocket(s, type, protocol);
    return s;
}

static int WSAAPI MineConnect(SOCKET s, const sockaddr* name, int namelen) {
    const bool udp = SaveRemote(s, name, namelen);
    if (udp) Log("udp connect s=%llu target=%s", static_cast<unsigned long long>(s), AddrToString(name, namelen).c_str());
    if (udp && EnsureSocksUdpRelay(s, name, namelen)) {
        sockaddr_storage relay{};
        sockaddr_storage remote{};
        int relayLen = 0;
        int remoteLen = 0;
        if (GetSocksRelay(s, &relay, &relayLen, &remote, &remoteLen)) {
            return RealConnect(s, reinterpret_cast<const sockaddr*>(&relay), relayLen);
        }
    }
    return RealConnect(s, name, namelen);
}

static int WSAAPI MineWSAConnect(SOCKET s, const sockaddr* name, int namelen, LPWSABUF callerData, LPWSABUF calleeData, LPQOS sqos, LPQOS gqos) {
    const bool udp = SaveRemote(s, name, namelen);
    if (udp) Log("udp WSAConnect s=%llu target=%s", static_cast<unsigned long long>(s), AddrToString(name, namelen).c_str());
    if (udp && EnsureSocksUdpRelay(s, name, namelen)) {
        sockaddr_storage relay{};
        sockaddr_storage remote{};
        int relayLen = 0;
        int remoteLen = 0;
        if (GetSocksRelay(s, &relay, &relayLen, &remote, &remoteLen)) {
            return RealWSAConnect(s, reinterpret_cast<const sockaddr*>(&relay), relayLen, callerData, calleeData, sqos, gqos);
        }
    }
    return RealWSAConnect(s, name, namelen, callerData, calleeData, sqos, gqos);
}

static int WSAAPI MineSend(SOCKET s, const char* buf, int len, int flags) {
    sockaddr_storage remote{};
    int remoteLen = 0;
    const bool discordDiscovery = IsDiscordIpDiscovery(buf, len);
    if (discordDiscovery && GetRemote(s, &remote, &remoteLen)) {
        SendDiscordDiscoveryBypass(s, reinterpret_cast<const sockaddr*>(&remote), remoteLen, len);
    }
    if (!discordDiscovery && ShouldBypass(s)) {
        const bool hasRemote = GetRemote(s, &remote, &remoteLen);
        Log("udp send first s=%llu len=%d hasRemote=%d", static_cast<unsigned long long>(s), len, hasRemote ? 1 : 0);
        SendUdpBypass(s, hasRemote ? reinterpret_cast<const sockaddr*>(&remote) : nullptr, remoteLen, len);
    }
    if (IsSocksUdpMode() && IsTrackedUdpSocket(s)) {
        const int rc = SendViaSocksUdp(s, buf, len, flags, nullptr, 0, true);
        if (rc != SOCKET_ERROR) return len;
    }
    return RealSend(s, buf, len, flags);
}

static int WSAAPI MineWSASend(SOCKET s, LPWSABUF buffers, DWORD count, LPDWORD sent, DWORD flags, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    sockaddr_storage remote{};
    int remoteLen = 0;
    const bool discordDiscovery = buffers && count > 0 && IsDiscordIpDiscovery(buffers[0].buf, static_cast<int>(buffers[0].len));
    if (discordDiscovery && GetRemote(s, &remote, &remoteLen)) {
        SendDiscordDiscoveryBypass(s, reinterpret_cast<const sockaddr*>(&remote), remoteLen, static_cast<int>(buffers[0].len));
    }
    if (!discordDiscovery && buffers && count > 0 && ShouldBypass(s)) {
        const bool hasRemote = GetRemote(s, &remote, &remoteLen);
        Log("udp WSASend first s=%llu len=%lu hasRemote=%d", static_cast<unsigned long long>(s), buffers[0].len, hasRemote ? 1 : 0);
        SendUdpBypass(s, hasRemote ? reinterpret_cast<const sockaddr*>(&remote) : nullptr, remoteLen, static_cast<int>(buffers[0].len));
    }
    if (IsSocksUdpMode() && IsTrackedUdpSocket(s) && buffers && count > 0) {
        std::vector<char> payload;
        DWORD total = 0;
        for (DWORD i = 0; i < count; ++i) {
            if (buffers[i].buf && buffers[i].len > 0) {
                payload.insert(payload.end(), buffers[i].buf, buffers[i].buf + buffers[i].len);
                total += buffers[i].len;
            }
        }
        const int rc = SendViaSocksUdp(s, payload.data(), static_cast<int>(payload.size()), flags, nullptr, 0, true);
        if (rc != SOCKET_ERROR) {
            if (sent) *sent = total;
            return 0;
        }
    }
    return RealWSASend(s, buffers, count, sent, flags, ov, cb);
}

static int WSAAPI MineSendTo(SOCKET s, const char* buf, int len, int flags, const sockaddr* to, int tolen) {
    const bool discordDiscovery = to && IsDiscordIpDiscovery(buf, len);
    if (discordDiscovery) {
        SendDiscordDiscoveryBypass(s, to, tolen, len);
    }
    if (!discordDiscovery && to && ShouldBypass(s)) {
        Log("udp sendto first s=%llu len=%d target=%s", static_cast<unsigned long long>(s), len, AddrToString(to, tolen).c_str());
        SendUdpBypass(s, to, tolen, len);
    }
    if (IsSocksUdpMode() && IsTrackedUdpSocket(s) && to) {
        const int rc = SendViaSocksUdp(s, buf, len, flags, to, tolen, false);
        if (rc != SOCKET_ERROR) return len;
    }
    return RealSendTo(s, buf, len, flags, to, tolen);
}

static int WSAAPI MineWSASendTo(SOCKET s, LPWSABUF buffers, DWORD count, LPDWORD sent, DWORD flags, const sockaddr* to, int tolen, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    const bool discordDiscovery = to && buffers && count > 0 && IsDiscordIpDiscovery(buffers[0].buf, static_cast<int>(buffers[0].len));
    if (discordDiscovery) {
        SendDiscordDiscoveryBypass(s, to, tolen, static_cast<int>(buffers[0].len));
    }
    if (!discordDiscovery && to && buffers && count > 0 && ShouldBypass(s)) {
        Log("udp WSASendTo first s=%llu len=%lu target=%s", static_cast<unsigned long long>(s), buffers[0].len, AddrToString(to, tolen).c_str());
        SendUdpBypass(s, to, tolen, static_cast<int>(buffers[0].len));
    }
    if (IsSocksUdpMode() && IsTrackedUdpSocket(s) && to && buffers && count > 0) {
        std::vector<char> payload;
        DWORD total = 0;
        for (DWORD i = 0; i < count; ++i) {
            if (buffers[i].buf && buffers[i].len > 0) {
                payload.insert(payload.end(), buffers[i].buf, buffers[i].buf + buffers[i].len);
                total += buffers[i].len;
            }
        }
        const int rc = SendViaSocksUdp(s, payload.data(), static_cast<int>(payload.size()), flags, to, tolen, false);
        if (rc != SOCKET_ERROR) {
            if (sent) *sent = total;
            return 0;
        }
    }
    return RealWSASendTo(s, buffers, count, sent, flags, to, tolen, ov, cb);
}

static int WSAAPI MineRecv(SOCKET s, char* buf, int len, int flags) {
    const int rc = RealRecv(s, buf, len, flags);
    if (rc > 0 && IsSocksUdpMode() && IsTrackedUdpSocket(s)) {
        return UnwrapSocksUdp(s, buf, rc, nullptr, nullptr);
    }
    return rc;
}

static int WSAAPI MineRecvFrom(SOCKET s, char* buf, int len, int flags, sockaddr* from, int* fromlen) {
    const int rc = RealRecvFrom(s, buf, len, flags, from, fromlen);
    if (rc > 0 && IsSocksUdpMode() && IsTrackedUdpSocket(s)) {
        return UnwrapSocksUdp(s, buf, rc, from, fromlen);
    }
    return rc;
}

static int WSAAPI MineWSARecv(SOCKET s, LPWSABUF buffers, DWORD count, LPDWORD received, LPDWORD flags, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    const int rc = RealWSARecv(s, buffers, count, received, flags, ov, cb);
    if (rc == 0 && IsSocksUdpMode() && IsTrackedUdpSocket(s) && !ov && buffers && count > 0 && received && *received > 0) {
        const int unwrapped = UnwrapSocksUdp(s, buffers[0].buf, static_cast<int>(*received), nullptr, nullptr);
        *received = static_cast<DWORD>(unwrapped);
    }
    return rc;
}

static int WSAAPI MineWSARecvFrom(SOCKET s, LPWSABUF buffers, DWORD count, LPDWORD received, LPDWORD flags, sockaddr* from, LPINT fromlen, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    const int rc = RealWSARecvFrom(s, buffers, count, received, flags, from, fromlen, ov, cb);
    if (rc == 0 && IsSocksUdpMode() && IsTrackedUdpSocket(s) && !ov && buffers && count > 0 && received && *received > 0) {
        const int unwrapped = UnwrapSocksUdp(s, buffers[0].buf, static_cast<int>(*received), from, fromlen);
        *received = static_cast<DWORD>(unwrapped);
    }
    return rc;
}

static int WSAAPI MineCloseSocket(SOCKET s) {
    ForgetSocket(s);
    return RealCloseSocket(s);
}

static void Hook() {
    if (MH_Initialize() != MH_OK) return;
    MH_CreateHook(&GetCommandLineW, &MineGetCommandLineW, reinterpret_cast<void**>(&RealGetCommandLineW));
    MH_CreateHook(&GetEnvironmentVariableW, &MineGetEnvironmentVariableW, reinterpret_cast<void**>(&RealGetEnvironmentVariableW));
    MH_CreateHook(&socket, &MineSocket, reinterpret_cast<void**>(&RealSocket));
    MH_CreateHook(&WSASocketW, &MineWSASocketW, reinterpret_cast<void**>(&RealWSASocketW));
    MH_CreateHook(&WSASocketA, &MineWSASocketA, reinterpret_cast<void**>(&RealWSASocketA));
    MH_CreateHook(&connect, &MineConnect, reinterpret_cast<void**>(&RealConnect));
    MH_CreateHook(&WSAConnect, &MineWSAConnect, reinterpret_cast<void**>(&RealWSAConnect));
    MH_CreateHook(&send, &MineSend, reinterpret_cast<void**>(&RealSend));
    MH_CreateHook(&WSASend, &MineWSASend, reinterpret_cast<void**>(&RealWSASend));
    MH_CreateHook(&sendto, &MineSendTo, reinterpret_cast<void**>(&RealSendTo));
    MH_CreateHook(&WSASendTo, &MineWSASendTo, reinterpret_cast<void**>(&RealWSASendTo));
    MH_CreateHook(&recv, &MineRecv, reinterpret_cast<void**>(&RealRecv));
    MH_CreateHook(&WSARecv, &MineWSARecv, reinterpret_cast<void**>(&RealWSARecv));
    MH_CreateHook(&recvfrom, &MineRecvFrom, reinterpret_cast<void**>(&RealRecvFrom));
    MH_CreateHook(&WSARecvFrom, &MineWSARecvFrom, reinterpret_cast<void**>(&RealWSARecvFrom));
    MH_CreateHook(&closesocket, &MineCloseSocket, reinterpret_cast<void**>(&RealCloseSocket));
    MH_EnableHook(MH_ALL_HOOKS);
    Log("hooks installed");
}

static FARPROC Original(const char* name) {
    return g_originalVersion ? GetProcAddress(g_originalVersion, name) : nullptr;
}

#define CALL_OR_ZERO(name, type, args) \
    auto fn = reinterpret_cast<type>(Original(name)); \
    return fn ? fn args : 0

extern "C" __declspec(dllexport) BOOL WINAPI GetFileVersionInfoA(LPCSTR a, DWORD b, DWORD c, LPVOID d) { CALL_OR_ZERO("GetFileVersionInfoA", BOOL(WINAPI*)(LPCSTR,DWORD,DWORD,LPVOID), (a,b,c,d)); }
extern "C" __declspec(dllexport) BOOL WINAPI GetFileVersionInfoW(LPCWSTR a, DWORD b, DWORD c, LPVOID d) { CALL_OR_ZERO("GetFileVersionInfoW", BOOL(WINAPI*)(LPCWSTR,DWORD,DWORD,LPVOID), (a,b,c,d)); }
extern "C" __declspec(dllexport) DWORD WINAPI GetFileVersionInfoSizeA(LPCSTR a, LPDWORD b) { CALL_OR_ZERO("GetFileVersionInfoSizeA", DWORD(WINAPI*)(LPCSTR,LPDWORD), (a,b)); }
extern "C" __declspec(dllexport) DWORD WINAPI GetFileVersionInfoSizeW(LPCWSTR a, LPDWORD b) { CALL_OR_ZERO("GetFileVersionInfoSizeW", DWORD(WINAPI*)(LPCWSTR,LPDWORD), (a,b)); }
extern "C" __declspec(dllexport) BOOL WINAPI GetFileVersionInfoExA(DWORD a, LPCSTR b, DWORD c, DWORD d, LPVOID e) { CALL_OR_ZERO("GetFileVersionInfoExA", BOOL(WINAPI*)(DWORD,LPCSTR,DWORD,DWORD,LPVOID), (a,b,c,d,e)); }
extern "C" __declspec(dllexport) BOOL WINAPI GetFileVersionInfoExW(DWORD a, LPCWSTR b, DWORD c, DWORD d, LPVOID e) { CALL_OR_ZERO("GetFileVersionInfoExW", BOOL(WINAPI*)(DWORD,LPCWSTR,DWORD,DWORD,LPVOID), (a,b,c,d,e)); }
extern "C" __declspec(dllexport) DWORD WINAPI GetFileVersionInfoSizeExA(DWORD a, LPCSTR b, LPDWORD c) { CALL_OR_ZERO("GetFileVersionInfoSizeExA", DWORD(WINAPI*)(DWORD,LPCSTR,LPDWORD), (a,b,c)); }
extern "C" __declspec(dllexport) DWORD WINAPI GetFileVersionInfoSizeExW(DWORD a, LPCWSTR b, LPDWORD c) { CALL_OR_ZERO("GetFileVersionInfoSizeExW", DWORD(WINAPI*)(DWORD,LPCWSTR,LPDWORD), (a,b,c)); }
extern "C" __declspec(dllexport) BOOL WINAPI VerQueryValueA(LPCVOID a, LPCSTR b, LPVOID* c, PUINT d) { CALL_OR_ZERO("VerQueryValueA", BOOL(WINAPI*)(LPCVOID,LPCSTR,LPVOID*,PUINT), (a,b,c,d)); }
extern "C" __declspec(dllexport) BOOL WINAPI VerQueryValueW(LPCVOID a, LPCWSTR b, LPVOID* c, PUINT d) { CALL_OR_ZERO("VerQueryValueW", BOOL(WINAPI*)(LPCVOID,LPCWSTR,LPVOID*,PUINT), (a,b,c,d)); }
extern "C" __declspec(dllexport) DWORD WINAPI VerLanguageNameA(DWORD a, LPSTR b, DWORD c) { CALL_OR_ZERO("VerLanguageNameA", DWORD(WINAPI*)(DWORD,LPSTR,DWORD), (a,b,c)); }
extern "C" __declspec(dllexport) DWORD WINAPI VerLanguageNameW(DWORD a, LPWSTR b, DWORD c) { CALL_OR_ZERO("VerLanguageNameW", DWORD(WINAPI*)(DWORD,LPWSTR,DWORD), (a,b,c)); }
extern "C" __declspec(dllexport) DWORD WINAPI VerFindFileA(DWORD a, LPCSTR b, LPCSTR c, LPCSTR d, LPSTR e, PUINT f, LPSTR g, PUINT h) { CALL_OR_ZERO("VerFindFileA", DWORD(WINAPI*)(DWORD,LPCSTR,LPCSTR,LPCSTR,LPSTR,PUINT,LPSTR,PUINT), (a,b,c,d,e,f,g,h)); }
extern "C" __declspec(dllexport) DWORD WINAPI VerFindFileW(DWORD a, LPCWSTR b, LPCWSTR c, LPCWSTR d, LPWSTR e, PUINT f, LPWSTR g, PUINT h) { CALL_OR_ZERO("VerFindFileW", DWORD(WINAPI*)(DWORD,LPCWSTR,LPCWSTR,LPCWSTR,LPWSTR,PUINT,LPWSTR,PUINT), (a,b,c,d,e,f,g,h)); }
extern "C" __declspec(dllexport) DWORD WINAPI VerInstallFileA(DWORD a, LPCSTR b, LPCSTR c, LPCSTR d, LPCSTR e, LPCSTR f, LPSTR g, PUINT h) { CALL_OR_ZERO("VerInstallFileA", DWORD(WINAPI*)(DWORD,LPCSTR,LPCSTR,LPCSTR,LPCSTR,LPCSTR,LPSTR,PUINT), (a,b,c,d,e,f,g,h)); }
extern "C" __declspec(dllexport) DWORD WINAPI VerInstallFileW(DWORD a, LPCWSTR b, LPCWSTR c, LPCWSTR d, LPCWSTR e, LPCWSTR f, LPWSTR g, PUINT h) { CALL_OR_ZERO("VerInstallFileW", DWORD(WINAPI*)(DWORD,LPCWSTR,LPCWSTR,LPCWSTR,LPCWSTR,LPCWSTR,LPWSTR,PUINT), (a,b,c,d,e,f,g,h)); }
extern "C" __declspec(dllexport) BOOL WINAPI GetFileVersionInfoByHandle(DWORD, DWORD, DWORD, DWORD, LPVOID) { return FALSE; }

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        wchar_t systemDir[MAX_PATH]{};
        GetSystemDirectoryW(systemDir, MAX_PATH);
        std::wstring original = std::wstring(systemDir) + L"\\version.dll";
        g_originalVersion = LoadLibraryW(original.c_str());
        LoadConfig(module);
        Hook();
    } else if (reason == DLL_PROCESS_DETACH) {
        MH_Uninitialize();
        if (g_originalVersion) FreeLibrary(g_originalVersion);
    }
    return TRUE;
}
