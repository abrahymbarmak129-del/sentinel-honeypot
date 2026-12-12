#include "control.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "common.hpp"
#include "exporter.hpp"
#include "net.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define HP_CLOSE closesocket
using hp_sock_t = SOCKET;
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#define HP_CLOSE ::close
using hp_sock_t = int;
#endif

namespace hp {
namespace {

const char* kVersion = "1.1";

// ------------------------------------------------------------------- helpers

std::string trim(const std::string& s) {
    std::size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return std::string();
    std::size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string escape(const std::string& s) { return json_escape(s); }

// The log lines are written by event_to_json, so every value is a flat string,
// number or bool. This reads that shape without a general parser.
std::map<std::string, std::string> flat_json(const std::string& line) {
    std::map<std::string, std::string> out;
    std::size_t i = 0;
    const std::size_t n = line.size();
    while (i < n) {
        std::size_t key_start = line.find('"', i);
        if (key_start == std::string::npos) break;
        std::size_t key_end = key_start + 1;
        while (key_end < n && line[key_end] != '"') {
            if (line[key_end] == '\\') ++key_end;
            ++key_end;
        }
        if (key_end >= n) break;
        std::string key = line.substr(key_start + 1, key_end - key_start - 1);
        std::size_t colon = line.find(':', key_end);
        if (colon == std::string::npos) break;
        std::size_t v = colon + 1;
        while (v < n && (line[v] == ' ' || line[v] == '\t')) ++v;
        if (v >= n) break;
        std::string value;
        if (line[v] == '"') {
            ++v;
            while (v < n && line[v] != '"') {
                if (line[v] == '\\' && v + 1 < n) {
                    char e = line[v + 1];
                    switch (e) {
                        case 'n': value.push_back('\n'); break;
                        case 't': value.push_back('\t'); break;
                        case 'r': value.push_back('\r'); break;
                        case '"': value.push_back('"'); break;
                        case '\\': value.push_back('\\'); break;
                        case '/': value.push_back('/'); break;
                        case 'u': {
                            if (v + 5 < n) {
                                unsigned code = static_cast<unsigned>(
                                    std::strtoul(line.substr(v + 2, 4).c_str(), nullptr, 16));
                                if (code < 0x80) value.push_back(static_cast<char>(code));
                                else value.push_back('?');
                                v += 4;
                            }
                            break;
                        }
                        default: value.push_back(e);
                    }
                    v += 2;
                    continue;
                }
                value.push_back(line[v]);
                ++v;
            }
            i = v + 1;
        } else {
            std::size_t end = v;
            while (end < n && line[end] != ',' && line[end] != '}') ++end;
            value = trim(line.substr(v, end - v));
            i = end;
        }
        out[key] = value;
    }
    return out;
}

std::string field(const std::map<std::string, std::string>& m, const std::string& key,
                  const std::string& fallback = "") {
    auto it = m.find(key);
    return it == m.end() ? fallback : it->second;
}

// --------------------------------------------------------------- log reading

struct EventRow {
    std::string day;
    int line = 0;
    std::string ts, ip, service, category, path, user_agent, country, asn, text, username, password,
        command, label;
    int port = 0;
    int bytes = 0;
    bool rate_limited = false;
};

struct LogIndex {
    std::mutex mu;
    std::vector<EventRow> rows;
    std::string last_signature_;
    std::string dir;

    static bool day_from_name(const std::string& name, std::string& day) {
        if (name.rfind("events-", 0) != 0) return false;
        if (name.size() < 8 || name.substr(name.size() - 6) != ".jsonl") return false;
        day = name.substr(7, name.size() - 7 - 6);
        return true;
    }

    // Cheap signature of the log directory so a refresh can skip unchanged logs.
    std::string signature(const std::string& log_dir) {
        std::error_code ec;
        std::ostringstream sig;
        for (const auto& entry : std::filesystem::directory_iterator(log_dir, ec)) {
            if (!entry.is_regular_file()) continue;
            std::string day;
            if (!day_from_name(entry.path().filename().string(), day)) continue;
            sig << day << ":" << std::filesystem::file_size(entry.path(), ec) << ";";
        }
        return sig.str();
    }

    // Reloads only when a log file appeared or grew.
    void refresh(const std::string& log_dir) {
        {
            std::lock_guard<std::mutex> lock(mu);
            if (signature(log_dir) == last_signature_) return;
        }
        load(log_dir);
    }

    void load(const std::string& log_dir) {
        std::lock_guard<std::mutex> lock(mu);
        dir = log_dir;
        last_signature_ = signature(log_dir);
        std::error_code ec;
        std::vector<std::string> files;
        for (const auto& entry : std::filesystem::directory_iterator(log_dir, ec)) {
            if (!entry.is_regular_file()) continue;
            std::string day;
            std::string name = entry.path().filename().string();
            if (!day_from_name(name, day)) continue;
            files.push_back(entry.path().string());
        }
        std::sort(files.begin(), files.end());
        rows.clear();
        for (const auto& path : files) {
            std::ifstream in(path, std::ios::binary);
            if (!in) continue;
            std::string day;
            day_from_name(std::filesystem::path(path).filename().string(), day);
            std::string line;
            int number = 0;
            while (std::getline(in, line)) {
                ++number;
                if (trim(line).empty()) continue;
                auto m = flat_json(line);
                EventRow row;
                row.day = day;
                row.line = number;
                row.ts = field(m, "ts");
                row.ip = field(m, "ip");
                row.service = field(m, "service");
                row.category = field(m, "category");
                row.path = field(m, "path");
                row.user_agent = field(m, "user_agent");
                row.country = field(m, "country");
                row.asn = field(m, "asn");
                row.text = field(m, "text");
                row.username = field(m, "username");
                row.password = field(m, "password");
                row.command = field(m, "command");
                row.label = field(m, "label");
                row.port = std::atoi(field(m, "port", "0").c_str());
                row.bytes = std::atoi(field(m, "bytes", "0").c_str());
                row.rate_limited = field(m, "rate_limited", "false") == "true";
                rows.push_back(std::move(row));
            }
        }
    }

    std::vector<EventRow> snapshot() {
        std::lock_guard<std::mutex> lock(mu);
        return rows;
    }
};

LogIndex g_index;

std::string row_json(const EventRow& r) {
    std::ostringstream out;
    out << "{\"id\":\"" << r.day << ":" << r.line << "\""
        << ",\"ts\":\"" << escape(r.ts) << "\",\"ip\":\"" << escape(r.ip) << "\",\"port\":" << r.port
        << ",\"service\":\"" << escape(r.service) << "\",\"bytes\":" << r.bytes
        << ",\"category\":\"" << escape(r.category) << "\",\"path\":\"" << escape(r.path) << "\""
        << ",\"user_agent\":\"" << escape(r.user_agent) << "\",\"country\":\"" << escape(r.country) << "\""
        << ",\"asn\":\"" << escape(r.asn) << "\",\"username\":\"" << escape(r.username) << "\""
        << ",\"password\":\"" << escape(r.password) << "\",\"command\":\"" << escape(r.command) << "\""
        << ",\"label\":\"" << escape(r.label) << "\",\"text\":\"" << escape(r.text) << "\""
        << ",\"rate_limited\":" << (r.rate_limited ? "true" : "false") << "}";
    return out.str();
}

// ---------------------------------------------------------------- http layer

struct Request {
    std::string method, path, query, body;
    std::map<std::string, std::string> headers;

    std::string param(const std::string& key, const std::string& fallback = "") const {
        std::string q = "&" + query + "&";
        std::string needle = "&" + key + "=";
        std::size_t at = q.find(needle);
        if (at == std::string::npos) return fallback;
        std::size_t start = at + needle.size();
        std::size_t end = q.find('&', start);
        std::string raw = q.substr(start, end - start);
        std::string out;
        for (std::size_t i = 0; i < raw.size(); ++i) {
            if (raw[i] == '%' && i + 2 < raw.size()) {
                out.push_back(static_cast<char>(std::strtol(raw.substr(i + 1, 2).c_str(), nullptr, 16)));
                i += 2;
            } else if (raw[i] == '+') {
                out.push_back(' ');
            } else {
                out.push_back(raw[i]);
            }
        }
        return out;
    }
    std::string header(const std::string& key, const std::string& fallback = "") const {
        auto it = headers.find(lower(key));
        return it == headers.end() ? fallback : it->second;
    }
};

struct Response {
    int status = 200;
    std::string content_type = "application/json; charset=utf-8";
    std::string body;
    std::vector<std::pair<std::string, std::string>> headers;
};

const char* reason_text(int code) {
    switch (code) {
        case 200: return "OK";
        case 204: return "No Content";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 500: return "Internal Server Error";
        default: return "OK";
    }
}

Response json_ok(const std::string& body) {
    Response r;
    r.body = body;
    return r;
}

Response json_error(int code, const std::string& message) {
    Response r;
    r.status = code;
    r.body = "{\"error\":\"" + escape(message) + "\"}";
    return r;
}

Response text_body(int code, const std::string& type, const std::string& body) {
    Response r;
    r.status = code;
    r.content_type = type;
    r.body = body;
    return r;
}

bool file_exists(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return static_cast<bool>(f);
}

std::string exe_dir() {
#ifdef _WIN32
    char buf[MAX_PATH];
    DWORD n = GetModuleFileNameA(nullptr, buf, MAX_PATH);
    if (n == 0) return "";
    std::string path(buf, n);
#else
    char buf[4096];
    ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return "";
    std::string path(buf, static_cast<std::size_t>(n));
#endif
    std::size_t slash = path.find_last_of("/\\");
    return slash == std::string::npos ? std::string() : path.substr(0, slash);
}

std::string find_web_dir(const std::string& override_dir) {
    if (!override_dir.empty()) return override_dir;
    std::vector<std::string> candidates;
    std::string dir = exe_dir();
    if (!dir.empty()) candidates.push_back(dir + "/web");
    candidates.push_back("web");
    candidates.push_back("../web");
    for (const auto& c : candidates) {
        if (file_exists(c + "/index.html")) return c;
    }
    return "web";
}

std::string content_type_for(const std::string& path) {
    auto ends = [&](const char* suffix) {
        std::size_t n = std::strlen(suffix);
        return path.size() >= n && path.compare(path.size() - n, n, suffix) == 0;
    };
    if (ends(".html")) return "text/html; charset=utf-8";
    if (ends(".js")) return "application/javascript; charset=utf-8";
    if (ends(".css")) return "text/css; charset=utf-8";
    if (ends(".svg")) return "image/svg+xml";
    if (ends(".ico")) return "image/x-icon";
    if (ends(".png")) return "image/png";
    if (ends(".json")) return "application/json; charset=utf-8";
    return "text/plain; charset=utf-8";
}

bool read_text_file(const std::string& path, std::string& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    out = ss.str();
    return true;
}

Response serve_static(const std::string& web_dir, const std::string& path) {
    std::string rel = path == "/" ? "/index.html" : path;
    if (rel.find("..") != std::string::npos) return json_error(403, "path not allowed");
    std::string body;
    if (!read_text_file(web_dir + rel, body)) {
        if (rel != "/index.html") return json_error(404, "not found");
        return text_body(500, "text/plain; charset=utf-8",
                         "dashboard assets not found. Run the sensor from the repository root, or pass "
                         "--web-dir PATH.\n");
    }
    return text_body(200, content_type_for(rel), body);
}

void set_socket_timeout(hp_sock_t fd, int ms) {
#ifdef _WIN32
    DWORD tv = static_cast<DWORD>(ms);
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

bool recv_some(hp_sock_t fd, char* buf, int len, int& got) {
#ifdef _WIN32
    got = ::recv(fd, buf, len, 0);
#else
    got = static_cast<int>(::recv(fd, buf, len, 0));
#endif
    return got > 0;
}

bool send_all(hp_sock_t fd, const std::string& data) {
    std::size_t sent = 0;
    while (sent < data.size()) {
#ifdef _WIN32
        int n = ::send(fd, data.data() + sent, static_cast<int>(data.size() - sent), 0);
#else
        ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
#endif
        if (n <= 0) return false;
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

bool read_request(hp_sock_t fd, Request& req) {
    std::string raw;
    char buf[4096];
    std::size_t header_end = std::string::npos;
    while ((header_end = raw.find("\r\n\r\n")) == std::string::npos) {
        if (raw.size() > 64 * 1024) return false;
        int got = 0;
        if (!recv_some(fd, buf, sizeof(buf), got)) return false;
        raw.append(buf, static_cast<std::size_t>(got));
    }

    std::istringstream head(raw.substr(0, header_end));
    std::string line;
    if (!std::getline(head, line)) return false;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::istringstream first(line);
    std::string version;
    first >> req.method >> req.path >> version;
    if (req.method.empty() || req.path.empty()) return false;

    std::size_t qmark = req.path.find('?');
    if (qmark != std::string::npos) {
        req.query = req.path.substr(qmark + 1);
        req.path = req.path.substr(0, qmark);
    }

    while (std::getline(head, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        std::size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        req.headers[lower(trim(line.substr(0, colon)))] = trim(line.substr(colon + 1));
    }

    std::size_t want = 0;
    std::string length_header = req.header("content-length", "0");
    if (!length_header.empty()) want = static_cast<std::size_t>(std::strtoul(length_header.c_str(), nullptr, 10));
    if (want > 1024 * 1024) return false;
    std::string body = raw.substr(header_end + 4);
    while (body.size() < want) {
        int got = 0;
        if (!recv_some(fd, buf, sizeof(buf), got)) break;
        body.append(buf, static_cast<std::size_t>(got));
    }
    req.body = body.substr(0, want);
    return true;
}

void write_response(hp_sock_t fd, const Response& res) {
    std::ostringstream out;
    out << "HTTP/1.1 " << res.status << " " << reason_text(res.status) << "\r\n"
        << "Content-Type: " << res.content_type << "\r\n"
        << "Content-Length: " << res.body.size() << "\r\n"
        << "Cache-Control: no-store\r\n"
        << "X-Content-Type-Options: nosniff\r\n"
        << "Access-Control-Allow-Origin: *\r\n"
        << "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        << "Access-Control-Allow-Headers: Content-Type, X-Control-Token\r\n"
        << "Access-Control-Allow-Private-Network: true\r\n"
        << "Connection: close\r\n";
    for (const auto& h : res.headers) out << h.first << ": " << h.second << "\r\n";
    out << "\r\n" << res.body;
    send_all(fd, out.str());
}

// -------------------------------------------------------------------- stats

struct Counter {
    std::map<std::string, long> counts;
    void add(const std::string& key) {
        if (key.empty()) return;
        ++counts[key];
    }
    std::vector<std::pair<std::string, long>> top(std::size_t n) const {
        std::vector<std::pair<std::string, long>> out(counts.begin(), counts.end());
        std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
            if (a.second != b.second) return a.second > b.second;
            return a.first < b.first;
        });
        if (out.size() > n) out.resize(n);
        return out;
    }
};

std::string pairs_json(const std::vector<std::pair<std::string, long>>& pairs) {
    std::ostringstream out;
    out << "[";
    for (std::size_t i = 0; i < pairs.size(); ++i) {
        if (i) out << ",";
        out << "{\"key\":\"" << escape(pairs[i].first) << "\",\"count\":" << pairs[i].second << "}";
    }
    out << "]";
    return out.str();
}

std::string stats_json(const std::vector<EventRow>& rows) {
    Counter services, categories, ips, paths, countries, agents;
    std::set<std::string> unique_ips;
    long rate_limited = 0;
    long last_hour = 0;
    long with_credentials = 0;
    std::map<std::string, long> timeline;

    std::string now = now_iso8601();
    std::string now_hour = now.substr(0, 13);
    std::string first_ts, last_ts;

    for (const auto& r : rows) {
        services.add(r.service);
        categories.add(r.category);
        ips.add(r.ip);
        if (!r.path.empty()) paths.add(r.path);
        countries.add(r.country);
        if (!r.user_agent.empty()) agents.add(r.user_agent);
        unique_ips.insert(r.ip);
        if (r.rate_limited) ++rate_limited;
        if (!r.username.empty() || !r.password.empty()) ++with_credentials;
        if (r.ts.size() >= 13) {
            timeline[r.ts.substr(0, 13)] += 1;
            if (r.ts.substr(0, 13) == now_hour) ++last_hour;
        }
        if (first_ts.empty() || r.ts < first_ts) first_ts = r.ts;
        if (r.ts > last_ts) last_ts = r.ts;
    }

    // Last 24 hourly buckets, oldest first, so the chart has a stable axis.
    std::ostringstream series;
    series << "[";
    std::time_t t = std::time(nullptr);
    for (int i = 23; i >= 0; --i) {
        std::time_t bucket = t - static_cast<std::time_t>(i) * 3600;
        std::tm tm{};
#ifdef _WIN32
        gmtime_s(&tm, &bucket);
#else
        gmtime_r(&bucket, &tm);
#endif
        char buf[24];
        std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H", &tm);
        auto it = timeline.find(buf);
        if (i != 23) series << ",";
        series << "{\"hour\":\"" << buf << "\",\"count\":" << (it == timeline.end() ? 0 : it->second) << "}";
    }
    series << "]";

    std::ostringstream out;
    out << "{\"total\":" << rows.size() << ",\"unique_ips\":" << unique_ips.size()
        << ",\"rate_limited\":" << rate_limited << ",\"last_hour\":" << last_hour
        << ",\"with_credentials\":" << with_credentials << ",\"first_ts\":\"" << escape(first_ts) << "\""
        << ",\"last_ts\":\"" << escape(last_ts) << "\""
        << ",\"by_service\":" << pairs_json(services.top(12))
        << ",\"by_category\":" << pairs_json(categories.top(16))
        << ",\"top_ips\":" << pairs_json(ips.top(10))
        << ",\"top_paths\":" << pairs_json(paths.top(10))
        << ",\"top_countries\":" << pairs_json(countries.top(8))
        << ",\"top_agents\":" << pairs_json(agents.top(8))
        << ",\"timeline\":" << series.str() << "}";
    return out.str();
}

// ---------------------------------------------------------------------- api

bool matches_query(const EventRow& r, const Request& req) {
    std::string service = lower(req.param("service"));
    std::string category = lower(req.param("category"));
    std::string day = req.param("day");
    std::string text = lower(req.param("q"));
    if (!service.empty() && service != "all" && lower(r.service) != service) return false;
    if (!category.empty() && category != "all" && lower(r.category) != category) return false;
    if (!day.empty() && r.day != day) return false;
    if (!text.empty()) {
        std::string hay = lower(r.ip + " " + r.path + " " + r.text + " " + r.user_agent + " " + r.command +
                               " " + r.username + " " + r.category + " " + r.country);
        if (hay.find(text) == std::string::npos) return false;
    }
    return true;
}

std::string events_json(const std::vector<EventRow>& rows, const Request& req) {
    std::vector<const EventRow*> matched;
    for (const auto& r : rows) {
        if (matches_query(r, req)) matched.push_back(&r);
    }
    std::size_t limit = 50;
    std::string limit_text = req.param("limit");
    if (!limit_text.empty()) limit = static_cast<std::size_t>(std::strtoul(limit_text.c_str(), nullptr, 10));
    if (limit == 0 || limit > 500) limit = 500;
    std::size_t offset = 0;
    std::string offset_text = req.param("offset");
    if (!offset_text.empty()) offset = static_cast<std::size_t>(std::strtoul(offset_text.c_str(), nullptr, 10));

    std::ostringstream out;
    out << "{\"matched\":" << matched.size() << ",\"offset\":" << offset << ",\"limit\":" << limit
        << ",\"events\":[";
    // Newest first.
    std::size_t written = 0;
    for (std::size_t i = matched.size(); i > 0 && written < limit; --i) {
        const EventRow& r = *matched[i - 1];
        if (offset > 0) {
            --offset;
            continue;
        }
        if (written) out << ",";
        out << row_json(r);
        ++written;
    }
    out << "]}";
    return out.str();
}

// The threat feed records only the last date it posted; read it for the panel.
std::string feed_last_date(const std::string& data_dir) {
    std::string body;
    if (!read_text_file(data_dir + "/kev-state.json", body)) return std::string();
    std::size_t at = body.find("\"last_date\"");
    if (at == std::string::npos) return std::string();
    std::size_t colon = body.find(':', at);
    if (colon == std::string::npos) return std::string();
    std::size_t open = body.find('"', colon);
    if (open == std::string::npos) return std::string();
    std::size_t close = body.find('"', open + 1);
    if (close == std::string::npos) return std::string();
    return body.substr(open + 1, close - open - 1);
}

std::string config_json(const ControlOptions& opts) {
    const Config& cfg = opts.cfg;
    std::ostringstream out;
    out << "{\"general\":{"
        << "\"data_dir\":\"" << escape(opts.data_dir) << "\""
        << ",\"listen_host\":\"" << escape(cfg.get("general", "listen_host", "0.0.0.0")) << "\""
        << ",\"slow_mode\":" << (cfg.get_bool("general", "slow_mode", false) ? "true" : "false")
        << ",\"slow_min_ms\":" << cfg.get_int("general", "slow_min_ms", 200)
        << ",\"slow_max_ms\":" << cfg.get_int("general", "slow_max_ms", 1200)
        << ",\"export_daily\":" << (cfg.get_bool("general", "export_daily", true) ? "true" : "false")
        << "},\"limits\":{"
        << "\"max_bytes_per_conn\":" << cfg.get_int("limits", "max_bytes_per_conn", 65536)
        << ",\"idle_timeout_sec\":" << cfg.get_int("limits", "idle_timeout_sec", 30)
        << ",\"max_conn_per_ip_per_min\":" << cfg.get_int("limits", "max_conn_per_ip_per_min", 30)
        << ",\"max_concurrent_per_ip\":" << cfg.get_int("limits", "max_concurrent_per_ip", 4)
        << ",\"max_handlers\":" << cfg.get_int("limits", "max_handlers", 64)
        << "},\"enrichment\":{\"enabled\":"
        << (cfg.get_bool("enrichment", "enabled", true) ? "true" : "false") << "}"
        << ",\"uploader\":{\"enabled\":" << (cfg.get_bool("uploader", "enabled", true) ? "true" : "false")
        << ",\"url\":\"" << escape(cfg.get("uploader", "url", "")) << "\""
        << ",\"interval_sec\":" << cfg.get_int("uploader", "interval_sec", 30) << "}"
        << ",\"feed\":{\"enabled\":" << (cfg.get_bool("feed", "enabled", true) ? "true" : "false")
        << ",\"url\":\"" << escape(cfg.get("feed", "url", "")) << "\""
        << ",\"last_date\":\"" << escape(feed_last_date(opts.data_dir)) << "\"}"
        << ",\"listeners\":[";
    for (std::size_t i = 0; i < opts.listeners.size(); ++i) {
        if (i) out << ",";
        out << "{\"service\":\"" << escape(opts.listeners[i].first) << "\",\"port\":" << opts.listeners[i].second
            << "}";
    }
    out << "]}";
    return out.str();
}

// ------------------------------------------------------------------- stream

// Server-sent events: every line appended to today's capture log is pushed to
// the browser within about a second. History is fetched through /api/events.
void stream_events(hp_sock_t fd, const ControlOptions& opts, std::atomic<bool>& running) {
    std::ostringstream head;
    head << "HTTP/1.1 200 OK\r\n"
         << "Content-Type: text/event-stream; charset=utf-8\r\n"
         << "Cache-Control: no-cache\r\n"
         << "X-Accel-Buffering: no\r\n"
         << "Access-Control-Allow-Origin: *\r\n"
         << "Connection: keep-alive\r\n\r\n";
    if (!send_all(fd, head.str())) return;
    send_all(fd, ": connected\n\n");

    std::string current_day;
    std::uintmax_t offset = 0;
    auto started = std::chrono::steady_clock::now();
    int idle_ticks = 0;

    while (running.load()) {
        std::string day = now_day();
        std::string path = opts.log_dir + "/events-" + day + ".jsonl";
        std::error_code ec;
        if (day != current_day) {
            current_day = day;
            offset = std::filesystem::exists(path, ec) ? std::filesystem::file_size(path, ec) : 0;
            if (ec) offset = 0;
        }

        std::uintmax_t size = std::filesystem::exists(path, ec) ? std::filesystem::file_size(path, ec) : 0;
        if (!ec && size > offset) {
            std::ifstream in(path, std::ios::binary);
            if (in) {
                in.seekg(static_cast<std::streamoff>(offset));
                std::string line;
                std::ostringstream payload;
                bool any = false;
                while (std::getline(in, line)) {
                    if (trim(line).empty()) continue;
                    auto m = flat_json(line);
                    EventRow row;
                    row.day = day;
                    row.ts = field(m, "ts");
                    row.ip = field(m, "ip");
                    row.service = field(m, "service");
                    row.category = field(m, "category");
                    row.path = field(m, "path");
                    row.user_agent = field(m, "user_agent");
                    row.country = field(m, "country");
                    row.asn = field(m, "asn");
                    row.text = field(m, "text");
                    row.username = field(m, "username");
                    row.password = field(m, "password");
                    row.command = field(m, "command");
                    row.port = std::atoi(field(m, "port", "0").c_str());
                    row.bytes = std::atoi(field(m, "bytes", "0").c_str());
                    row.rate_limited = field(m, "rate_limited", "false") == "true";
                    payload << "data: " << row_json(row) << "\n\n";
                    any = true;
                }
                offset = size;
                if (any && !send_all(fd, payload.str())) return;
                idle_ticks = 0;
            }
        } else {
            ++idle_ticks;
            if (idle_ticks % 15 == 0 && !send_all(fd, ": ping\n\n")) return;
        }

        auto age = std::chrono::duration_cast<std::chrono::minutes>(std::chrono::steady_clock::now() - started);
        if (age.count() > 120) return;  // let the browser reconnect

        std::this_thread::sleep_for(std::chrono::milliseconds(700));
    }
}

// -------------------------------------------------------------------- routes

bool token_ok(const Request& req, const ControlOptions& opts) {
    if (opts.token.empty()) return true;
    if (req.header("x-control-token") == opts.token) return true;
    if (req.param("token") == opts.token) return true;
    return false;
}

Response route(const Request& req, const ControlOptions& opts, std::atomic<bool>& running) {
    (void)running;
    if (req.method == "OPTIONS") {
        Response r;
        r.status = 204;
        return r;
    }

    if (req.path.rfind("/api/", 0) != 0) {
        if (req.method != "GET") return json_error(405, "method not allowed");
        return serve_static(find_web_dir(opts.web_dir), req.path);
    }

    if (!token_ok(req, opts)) return json_error(401, "control token required");

    if (req.path == "/api/health") {
        auto rows = g_index.snapshot();
        std::ostringstream out;
        out << "{\"ok\":true,\"name\":\"honeypot-cpp\",\"version\":\"" << kVersion << "\""
            << ",\"events_total\":" << rows.size() << ",\"log_dir\":\"" << escape(opts.log_dir) << "\""
            << ",\"token_required\":" << (opts.token.empty() ? "false" : "true") << ",\"listeners\":[";
        for (std::size_t i = 0; i < opts.listeners.size(); ++i) {
            if (i) out << ",";
            out << "{\"service\":\"" << escape(opts.listeners[i].first) << "\",\"port\":"
                << opts.listeners[i].second << "}";
        }
        out << "]}";
        return json_ok(out.str());
    }

    if (req.path == "/api/stats") return json_ok(stats_json(g_index.snapshot()));
    if (req.path == "/api/events") return json_ok(events_json(g_index.snapshot(), req));
    if (req.path == "/api/config") return json_ok(config_json(opts));

    if (req.path == "/api/stream") {
        // Handled by the caller: it needs the raw socket.
        return json_error(400, "stream must be opened directly");
    }

    if (req.path == "/api/export" && req.method == "POST") {
        std::string day = req.param("day");
        if (day.empty()) day = now_day();
        int rows = 0;
        std::string err;
        bool ok = Exporter::export_day(opts.log_dir, opts.export_dir, day, rows, err);
        if (!ok) return json_error(500, err);
        std::ostringstream out;
        out << "{\"day\":\"" << escape(day) << "\",\"rows\":" << rows << ",\"file\":\""
            << escape(opts.export_dir + "/captured-" + day + ".csv") << "\"}";
        return json_ok(out.str());
    }

    return json_error(404, "no such endpoint");
}

void handle_connection(hp_sock_t fd, const ControlOptions& opts, std::atomic<bool>& running) {
    set_socket_timeout(fd, 15000);
    Request req;
    if (read_request(fd, req)) {
        if (req.path == "/api/stream" && token_ok(req, opts)) {
            stream_events(fd, opts, running);
        } else {
            Response res;
            try {
                res = route(req, opts, running);
            } catch (const std::exception& e) {
                res = json_error(500, std::string("dashboard error: ") + e.what());
            }
            write_response(fd, res);
        }
    }
    HP_CLOSE(fd);
}

}  // namespace

bool start_control(ControlOptions opts, std::atomic<bool>& running, std::string& err) {
    g_index.load(opts.log_dir);

#ifdef _WIN32
    static bool wsa_ready = false;
    if (!wsa_ready) {
        WSADATA data;
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
            err = "could not start winsock";
            return false;
        }
        wsa_ready = true;
    }
#endif

    int fd = tcp_listen(opts.host, opts.port, err);
    if (fd < 0) return false;

    std::string web_dir = find_web_dir(opts.web_dir);
    std::cout << "dashboard: http://" << (opts.host.empty() ? "127.0.0.1" : opts.host) << ":" << opts.port
              << "  (assets: " << web_dir << ")\n";
    if (!opts.token.empty()) std::cout << "dashboard: control token required\n";
    std::cout.flush();

    std::thread([log_dir = opts.log_dir, &running]() {
        while (running.load()) {
            std::this_thread::sleep_for(std::chrono::seconds(2));
            g_index.refresh(log_dir);
        }
    }).detach();

    std::thread([fd, opts, web_dir, &running]() {
        while (running.load()) {
            fd_set rf;
            FD_ZERO(&rf);
            FD_SET(static_cast<hp_sock_t>(fd), &rf);
            timeval tv;
            tv.tv_sec = 1;
            tv.tv_usec = 0;
            int sel = select(fd + 1, &rf, nullptr, nullptr, &tv);
            if (sel <= 0) continue;
            sockaddr_in peer{};
            socklen_t len = sizeof(peer);
            hp_sock_t client = ::accept(static_cast<hp_sock_t>(fd), reinterpret_cast<sockaddr*>(&peer), &len);
            if (client < 0) continue;
            std::thread(handle_connection, client, opts, std::ref(running)).detach();
        }
        tcp_close(fd);
    }).detach();

    return true;
}

}  // namespace hp
