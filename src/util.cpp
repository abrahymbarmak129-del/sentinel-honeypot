#include "common.hpp"

#include <chrono>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <sstream>

namespace hp {

namespace {

std::string lower_copy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool contains(const std::string& haystack, const char* needle) {
    return haystack.find(needle) != std::string::npos;
}

}  // namespace

std::string now_iso8601() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return std::string(buf);
}

std::string now_day() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[16];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d", &tm);
    return std::string(buf);
}

std::string to_hex(const std::string& data) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (unsigned char c : data) {
        out.push_back(digits[c >> 4]);
        out.push_back(digits[c & 0x0F]);
    }
    return out;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20 || c == 0x7F) {
                    static const char* digits = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(digits[c >> 4]);
                    out.push_back(digits[c & 0x0F]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::string to_printable(const std::string& data, std::size_t max_len) {
    std::string out;
    out.reserve(data.size());
    for (char c : data) {
        unsigned char u = static_cast<unsigned char>(c);
        if (out.size() >= max_len) {
            out += "...";
            break;
        }
        if (u == '\n') out += "\\n";
        else if (u == '\r') out += "\\r";
        else if (u == '\t') out += "\\t";
        else if (u >= 0x20 && u < 0x7F) out.push_back(c);
        else out.push_back('.');
    }
    return out;
}

std::string classify_event(const Event& e) {
    const std::string payload = lower_copy(e.text + " " + e.path + " " + e.command);

    if (e.rate_limited) return "rate_limited";

    if (e.service == "ssh") {
        if (!e.username.empty() || !e.password.empty()) return "credential_attempt";
        return "ssh_probe";
    }
    if (e.service == "mysql" || e.service == "redis") {
        if (contains(payload, "select") || contains(payload, "union")) return "sql_command";
        if (contains(payload, "config") || contains(payload, "set ")) return "config_write_attempt";
        if (contains(payload, "ping") || contains(payload, "info")) return "service_probe";
        return "protocol_command";
    }

    // HTTP
    const std::string path = lower_copy(e.path);
    if (path.find(".env") != std::string::npos) return "sensitive_file";
    if (path.find(".git") != std::string::npos) return "source_disclosure";
    if (path.find("wp-login") != std::string::npos || path.find("wp-admin") != std::string::npos) return "cms_probe";
    if (path.find("phpmyadmin") != std::string::npos || path.find("pma") != std::string::npos) return "admin_panel_probe";
    if (path.find("admin") != std::string::npos) return "admin_panel_probe";
    if (path.find("etc/passwd") != std::string::npos || path.find("../") != std::string::npos ||
        path.find("..%2f") != std::string::npos) {
        return "path_traversal";
    }
    if (path.find(".php") != std::string::npos || path.find(".asp") != std::string::npos ||
        path.find(".jsp") != std::string::npos) {
        return "cms_probe";
    }
    if (contains(payload, "union select") || contains(payload, "' or '1'='1") || contains(payload, "sleep(")) {
        return "sql_injection";
    }
    if (contains(payload, "<script") || contains(payload, "onerror=") || contains(payload, "onload=")) {
        return "xss_attempt";
    }
    if (contains(payload, "shell") || contains(payload, "/bin/sh") || contains(payload, "cmd.exe")) {
        return "command_injection";
    }
    if (e.service == "http" && !e.user_agent.empty()) {
        const std::string ua = lower_copy(e.user_agent);
        if (contains(ua, "nmap") || contains(ua, "masscan") || contains(ua, "zgrab") ||
            contains(ua, "nikto") || contains(ua, "sqlmap") || contains(ua, "nuclei")) {
            return "scanner";
        }
    }
    return "unknown";
}

std::string event_to_json(const Event& e) {
    std::ostringstream out;
    out << "{"
        << "\"ts\":\"" << json_escape(e.ts) << "\""
        << ",\"ip\":\"" << json_escape(e.ip) << "\""
        << ",\"port\":" << e.port
        << ",\"service\":\"" << json_escape(e.service) << "\""
        << ",\"bytes\":" << e.bytes
        << ",\"hex\":\"" << json_escape(e.hex) << "\""
        << ",\"text\":\"" << json_escape(e.text) << "\""
        << ",\"username\":\"" << json_escape(e.username) << "\""
        << ",\"password\":\"" << json_escape(e.password) << "\""
        << ",\"command\":\"" << json_escape(e.command) << "\""
        << ",\"path\":\"" << json_escape(e.path) << "\""
        << ",\"user_agent\":\"" << json_escape(e.user_agent) << "\""
        << ",\"country\":\"" << json_escape(e.country) << "\""
        << ",\"asn\":\"" << json_escape(e.asn) << "\""
        << ",\"category\":\"" << json_escape(e.category) << "\""
        << ",\"label\":\"" << json_escape(e.label) << "\""
        << ",\"rate_limited\":" << (e.rate_limited ? "true" : "false") << "}";
    return out.str();
}

std::string csv_header() {
    return "timestamp,ip,port,service,payload,category,label";
}

namespace {

std::string csv_field(const std::string& s) {
    bool needs_quotes = false;
    for (char c : s) {
        if (c == ',' || c == '"' || c == '\n' || c == '\r') {
            needs_quotes = true;
            break;
        }
    }
    if (!needs_quotes) return s;
    std::string out = "\"";
    for (char c : s) {
        if (c == '"') out += "\"\"";
        else out.push_back(c);
    }
    out += "\"";
    return out;
}

}  // namespace

std::string event_to_csv(const Event& e) {
    std::ostringstream out;
    out << csv_field(e.ts) << "," << csv_field(e.ip) << "," << e.port << "," << csv_field(e.service) << ","
        << csv_field(e.text) << "," << csv_field(e.category) << "," << csv_field(e.label);
    return out.str();
}

}  // namespace hp
