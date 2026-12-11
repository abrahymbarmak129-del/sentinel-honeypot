#include "net.hpp"

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define HP_CLOSE_SOCKET closesocket
using hp_socklen_t = int;
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#define HP_CLOSE_SOCKET ::close
using hp_socklen_t = socklen_t;
#endif

namespace hp {

namespace {

#ifdef _WIN32
void net_init() {
    static bool done = false;
    if (!done) {
        WSADATA d;
        WSAStartup(MAKEWORD(2, 2), &d);
        done = true;
    }
}
#else
void net_init() {}
#endif

struct ParsedUrl {
    std::string scheme;
    std::string host;
    std::string path;
    int port = 80;
};

bool split_url(const std::string& url, ParsedUrl& out, std::string& err) {
    std::size_t sep = url.find("://");
    if (sep == std::string::npos) {
        err = "url missing scheme";
        return false;
    }
    out.scheme = url.substr(0, sep);
    std::string rest = url.substr(sep + 3);
    std::size_t slash = rest.find('/');
    std::string authority = (slash == std::string::npos) ? rest : rest.substr(0, slash);
    out.path = (slash == std::string::npos) ? "/" : rest.substr(slash);
    out.port = (out.scheme == "https") ? 443 : 80;
    std::size_t colon = authority.rfind(':');
    if (colon != std::string::npos && authority.find(']') == std::string::npos) {
        out.host = authority.substr(0, colon);
        out.port = std::atoi(authority.c_str() + colon + 1);
    } else {
        out.host = authority;
    }
    if (out.host.empty()) {
        err = "url missing host";
        return false;
    }
    return true;
}

int connect_tcp(const std::string& host, int port, int timeout_ms, std::string& err) {
    net_init();
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    std::string port_str = std::to_string(port);
    int rc = getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (rc != 0 || res == nullptr) {
        err = "dns failed for " + host;
        return -1;
    }
    int fd = -1;
    for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
        fd = static_cast<int>(::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol));
        if (fd < 0) continue;
        // Non-blocking connect with a deadline, so a dead host cannot hang a worker.
#ifdef _WIN32
        u_long nb = 1;
        ioctlsocket(fd, FIONBIO, &nb);
#else
        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#endif
        bool ok = (::connect(fd, ai->ai_addr, static_cast<hp_socklen_t>(ai->ai_addrlen)) == 0);
        if (!ok) {
            fd_set wf;
            FD_ZERO(&wf);
            FD_SET(fd, &wf);
            timeval tv;
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
            int sel = select(fd + 1, nullptr, &wf, nullptr, &tv);
            if (sel > 0) {
                int so_err = 0;
                hp_socklen_t len = sizeof(so_err);
                getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &len);
                ok = (so_err == 0);
            }
        }
        if (!ok) {
            HP_CLOSE_SOCKET(fd);
            fd = -1;
            continue;
        }
#ifdef _WIN32
        u_long blk = 0;
        ioctlsocket(fd, FIONBIO, &blk);
#else
        int flags2 = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags2 & ~O_NONBLOCK);
#endif
        set_socket_timeout(fd, timeout_ms);
        break;
    }
    freeaddrinfo(res);
    if (fd < 0) err = "connect failed to " + host;
    return fd;
}

std::string dechunk(const std::string& body) {
    std::string out;
    std::size_t pos = 0;
    while (pos < body.size()) {
        std::size_t eol = body.find("\r\n", pos);
        if (eol == std::string::npos) break;
        std::string size_line = body.substr(pos, eol - pos);
        std::size_t semi = size_line.find(';');
        if (semi != std::string::npos) size_line = size_line.substr(0, semi);
        unsigned long n = std::strtoul(size_line.c_str(), nullptr, 16);
        pos = eol + 2;
        if (n == 0) break;
        if (pos + n > body.size()) n = body.size() - pos;
        out.append(body, pos, n);
        pos += n + 2;
    }
    return out;
}

std::string lower_copy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

#ifndef _WIN32
// Runs a program with an argv array, no shell involved, so nothing in the
// arguments can be interpreted as a command.
bool run_process(const std::vector<std::string>& args, const std::string& stdin_data, std::string& out,
                 int timeout_ms) {
    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    if (pipe(in_pipe) != 0) return false;
    if (pipe(out_pipe) != 0) {
        close(in_pipe[0]);
        close(in_pipe[1]);
        return false;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(out_pipe[1]);
        return false;
    }
    if (pid == 0) {
        dup2(in_pipe[0], 0);
        dup2(out_pipe[1], 1);
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(out_pipe[1]);
        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        execvp(argv[0], argv.data());
        _exit(127);
    }
    close(in_pipe[0]);
    close(out_pipe[1]);

    std::size_t off = 0;
    while (off < stdin_data.size()) {
        ssize_t n = write(in_pipe[1], stdin_data.data() + off, stdin_data.size() - off);
        if (n <= 0) break;
        off += static_cast<std::size_t>(n);
    }
    close(in_pipe[1]);

    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    char buf[4096];
    for (;;) {
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                             deadline - std::chrono::steady_clock::now())
                             .count();
        if (remaining <= 0) break;
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(out_pipe[0], &rf);
        timeval tv;
        tv.tv_sec = static_cast<long>(remaining / 1000);
        tv.tv_usec = static_cast<long>((remaining % 1000) * 1000);
        int sel = select(out_pipe[0] + 1, &rf, nullptr, nullptr, &tv);
        if (sel <= 0) break;
        ssize_t n = read(out_pipe[0], buf, sizeof(buf));
        if (n <= 0) break;
        out.append(buf, static_cast<std::size_t>(n));
        if (out.size() > 16u * 1024u * 1024u) break;
    }
    close(out_pipe[0]);

    int status = 0;
    // Reap without blocking forever if the child ignored the deadline.
    auto reap_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
    for (;;) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) break;
        if (std::chrono::steady_clock::now() > reap_deadline) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return true;
}
#endif

}  // namespace

void set_socket_timeout(int fd, int timeout_ms) {
#ifdef _WIN32
    DWORD tv = static_cast<DWORD>(timeout_ms);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

int tcp_listen(const std::string& host, int port, std::string& err) {
    net_init();
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    addrinfo* res = nullptr;
    std::string port_str = std::to_string(port);
    const char* node = host.empty() || host == "0.0.0.0" ? nullptr : host.c_str();
    int rc = getaddrinfo(node, port_str.c_str(), &hints, &res);
    if (rc != 0 || res == nullptr) {
        err = "getaddrinfo: " + std::string(gai_strerror(rc));
        return -1;
    }
    int fd = -1;
    for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
        fd = static_cast<int>(::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol));
        if (fd < 0) continue;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
        if (::bind(fd, ai->ai_addr, static_cast<hp_socklen_t>(ai->ai_addrlen)) == 0) {
            if (::listen(fd, 128) == 0) break;
        }
        HP_CLOSE_SOCKET(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) err = "could not bind port " + port_str + " (" + host + ")";
    return fd;
}

int tcp_accept(int listen_fd, std::string& peer_ip) {
    sockaddr_storage ss{};
    hp_socklen_t len = sizeof(ss);
    int fd = static_cast<int>(::accept(listen_fd, reinterpret_cast<sockaddr*>(&ss), &len));
    if (fd < 0) return -1;
    char buf[64] = {0};
    if (ss.ss_family == AF_INET) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf));
    } else if (ss.ss_family == AF_INET6) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf));
        // Render IPv4-mapped addresses as plain IPv4.
        std::string v6(buf);
        std::string prefix = "::ffff:";
        if (v6.rfind(prefix, 0) == 0) {
            std::snprintf(buf, sizeof(buf), "%s", v6.substr(prefix.size()).c_str());
        }
    }
    peer_ip = buf;
    return fd;
}

void tcp_close(int fd) {
    if (fd >= 0) HP_CLOSE_SOCKET(fd);
}

bool tcp_send(int fd, const std::string& data) {
    std::size_t sent = 0;
    while (sent < data.size()) {
        int n = static_cast<int>(::send(fd, data.data() + sent, data.size() - sent, 0));
        if (n <= 0) return false;
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

int tcp_recv(int fd, char* buf, int len) {
    return static_cast<int>(::recv(fd, buf, len, 0));
}

bool read_line(int fd, std::string& line, std::size_t max_len) {
    line.clear();
    char c;
    while (line.size() < max_len) {
        int n = tcp_recv(fd, &c, 1);
        if (n <= 0) return !line.empty();
        if (c == '\n') return true;
        line.push_back(c);
    }
    return true;
}

namespace {

bool http_exchange(const std::string& method, const std::string& url,
                   const std::vector<std::pair<std::string, std::string>>& headers, const std::string& body,
                   int timeout_ms, int& status, std::string& resp_body, std::string& err) {
    ParsedUrl u;
    if (!split_url(url, u, err)) return false;

    if (u.scheme == "https") {
        // This build talks TLS through curl, which every supported platform
        // already has. Nothing user supplied reaches a shell: curl is executed
        // with an argv array and the body arrives on stdin.
        std::vector<std::string> args = {"curl", "-sS", "--max-time", std::to_string(timeout_ms / 1000 + 1),
                                         "--connect-timeout", std::to_string(timeout_ms / 1000 + 1),
                                         "-X", method, "-w", "\n%{http_code}"};
        for (const auto& h : headers) {
            args.push_back("-H");
            args.push_back(h.first + ": " + h.second);
        }
        if (!body.empty()) {
            args.push_back("--data-binary");
            args.push_back("@-");
        }
        args.push_back(url);
        std::string out;
        if (!run_process(args, body, out, timeout_ms + 3000)) {
            err = "curl fallback failed to start";
            return false;
        }
        std::size_t nl = out.rfind('\n');
        if (nl == std::string::npos) {
            err = "curl produced no status";
            return false;
        }
        status = std::atoi(out.c_str() + nl + 1);
        resp_body = out.substr(0, nl);
        if (status == 0) {
            err = "curl failed";
            return false;
        }
        return true;
    }

    int fd = connect_tcp(u.host, u.port, timeout_ms, err);
    if (fd < 0) return false;

    std::ostringstream req;
    req << method << " " << u.path << " HTTP/1.1\r\n";
    req << "Host: " << u.host << "\r\n";
    req << "User-Agent: honeypot-cpp/1.0\r\n";
    req << "Accept: */*\r\n";
    req << "Connection: close\r\n";
    for (const auto& h : headers) req << h.first << ": " << h.second << "\r\n";
    if (!body.empty()) req << "Content-Length: " << body.size() << "\r\n";
    req << "\r\n" << body;

    bool sent = tcp_send(fd, req.str());
    std::string raw;
    if (sent) {
        char buf[8192];
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        while (std::chrono::steady_clock::now() < deadline && raw.size() < 16u * 1024u * 1024u) {
            int n = tcp_recv(fd, buf, sizeof(buf));
            if (n <= 0) break;
            raw.append(buf, static_cast<std::size_t>(n));
        }
    }
    tcp_close(fd);
    if (!sent) {
        err = "send failed";
        return false;
    }
    std::size_t head_end = raw.find("\r\n\r\n");
    if (head_end == std::string::npos) {
        err = "malformed response";
        return false;
    }
    std::string head = raw.substr(0, head_end);
    std::string payload = raw.substr(head_end + 4);
    {
        std::istringstream hs(head);
        std::string line;
        std::getline(hs, line);
        std::istringstream ls(line);
        std::string version;
        ls >> version >> status;
    }
    bool chunked = lower_copy(head).find("transfer-encoding: chunked") != std::string::npos;
    resp_body = chunked ? dechunk(payload) : payload;
    if (status <= 0) {
        err = "no status line";
        return false;
    }
    return true;
}

}  // namespace

bool http_get(const std::string& url, int timeout_ms, std::string& body, std::string& err) {
    int status = 0;
    if (!http_exchange("GET", url, {}, "", timeout_ms, status, body, err)) return false;
    if (status < 200 || status >= 300) {
        err = "http status " + std::to_string(status);
        return false;
    }
    return true;
}

bool http_post_json(const std::string& url, const std::string& json, const std::string& bearer_token,
                    int timeout_ms, int& status, std::string& err) {
    std::vector<std::pair<std::string, std::string>> headers;
    headers.emplace_back("Content-Type", "application/json");
    if (!bearer_token.empty()) headers.emplace_back("Authorization", "Bearer " + bearer_token);
    std::string body;
    return http_exchange("POST", url, headers, json, timeout_ms, status, body, err);
}

}  // namespace hp
