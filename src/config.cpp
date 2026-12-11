#include "config.hpp"

#include <cstdlib>
#include <fstream>
#include <sstream>

namespace hp {

namespace {

std::string trim(const std::string& s) {
    std::size_t a = 0;
    std::size_t b = s.size();
    auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (a < b && space(s[a])) ++a;
    while (b > a && space(s[b - 1])) --b;
    return s.substr(a, b - a);
}

std::string lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

}  // namespace

bool Config::load(const std::string& path, std::string& err) {
    std::ifstream in(path);
    if (!in) {
        err = "could not open config file: " + path;
        return false;
    }
    std::string line;
    std::string section = "general";
    int line_no = 0;
    while (std::getline(in, line)) {
        ++line_no;
        std::string t = trim(line);
        if (t.empty() || t[0] == '#' || t[0] == ';') continue;
        if (t[0] == '[') {
            std::size_t close = t.find(']');
            if (close == std::string::npos) {
                err = "config line " + std::to_string(line_no) + ": unterminated section header";
                return false;
            }
            section = lower(trim(t.substr(1, close - 1)));
            continue;
        }
        std::size_t eq = t.find('=');
        if (eq == std::string::npos) {
            err = "config line " + std::to_string(line_no) + ": expected key = value";
            return false;
        }
        std::string key = lower(trim(t.substr(0, eq)));
        std::string value = trim(t.substr(eq + 1));
        sections_[section][key] = value;
    }
    return true;
}

std::string Config::get(const std::string& section, const std::string& key, const std::string& fallback) const {
    auto s = sections_.find(section);
    if (s == sections_.end()) return fallback;
    auto k = s->second.find(key);
    if (k == s->second.end()) return fallback;
    return k->second;
}

int Config::get_int(const std::string& section, const std::string& key, int fallback) const {
    std::string v = get(section, key, "");
    if (v.empty()) return fallback;
    return std::atoi(v.c_str());
}

bool Config::get_bool(const std::string& section, const std::string& key, bool fallback) const {
    std::string v = lower(get(section, key, ""));
    if (v.empty()) return fallback;
    if (v == "1" || v == "true" || v == "yes" || v == "on") return true;
    if (v == "0" || v == "false" || v == "no" || v == "off") return false;
    return fallback;
}

std::vector<std::string> Config::get_list(const std::string& section, const std::string& key,
                                          const std::string& fallback) const {
    std::string v = get(section, key, fallback);
    std::vector<std::string> out;
    std::string cur;
    std::istringstream stream(v);
    while (std::getline(stream, cur, ',')) {
        std::string t = trim(cur);
        if (!t.empty()) out.push_back(t);
    }
    return out;
}

}  // namespace hp
