#include "exporter.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>

#include "common.hpp"

namespace hp {

namespace {

std::string field(const std::string& line, const std::string& key) {
    std::string needle = "\"" + key + "\":\"";
    std::size_t pos = line.find(needle);
    if (pos == std::string::npos) return std::string();
    pos += needle.size();
    std::string out;
    for (std::size_t i = pos; i < line.size(); ++i) {
        char c = line[i];
        if (c == '\\' && i + 1 < line.size()) {
            char n = line[++i];
            if (n == 'n') out.push_back('\n');
            else if (n == 't') out.push_back('\t');
            else if (n == 'r') out.push_back('\r');
            else out.push_back(n);
            continue;
        }
        if (c == '"') break;
        out.push_back(c);
    }
    return out;
}

std::string number_field(const std::string& line, const std::string& key) {
    std::string needle = "\"" + key + "\":";
    std::size_t pos = line.find(needle);
    if (pos == std::string::npos) return std::string();
    pos += needle.size();
    std::size_t end = pos;
    while (end < line.size() && (std::isdigit(static_cast<unsigned char>(line[end])) || line[end] == '-')) ++end;
    return line.substr(pos, end - pos);
}

}  // namespace

bool Exporter::export_day(const std::string& log_dir, const std::string& out_dir, const std::string& day,
                          int& rows, std::string& err) {
    std::string in_path = log_dir + "/events-" + day + ".jsonl";
    std::ifstream in(in_path);
    if (!in) {
        err = "no log file for " + day + " (" + in_path + ")";
        return false;
    }
    std::error_code ec;
    std::filesystem::create_directories(out_dir, ec);

    std::string out_path = out_dir + "/captured-" + day + ".csv";
    std::ofstream out(out_path, std::ios::trunc);
    if (!out) {
        err = "could not write " + out_path;
        return false;
    }
    out << csv_header() << "\n";
    rows = 0;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        Event e;
        e.ts = field(line, "ts");
        e.ip = field(line, "ip");
        e.service = field(line, "service");
        e.text = field(line, "text");
        e.category = field(line, "category");
        e.label = field(line, "label");
        e.port = std::atoi(number_field(line, "port").c_str());
        out << event_to_csv(e) << "\n";
        ++rows;
    }
    return true;
}

bool Exporter::export_all(const std::string& log_dir, const std::string& out_dir, int& files, int& rows,
                          std::string& err) {
    std::error_code ec;
    std::vector<std::string> days;
    for (const auto& entry : std::filesystem::directory_iterator(log_dir, ec)) {
        if (ec) break;
        std::string name = entry.path().filename().string();
        if (name.rfind("events-", 0) == 0 && name.size() > 6 && name.substr(name.size() - 6) == ".jsonl") {
            days.push_back(name.substr(7, name.size() - 7 - 6));
        }
    }
    if (days.empty()) {
        err = "no log files in " + log_dir;
        return false;
    }
    files = 0;
    rows = 0;
    for (const auto& day : days) {
        int day_rows = 0;
        std::string day_err;
        if (export_day(log_dir, out_dir, day, day_rows, day_err)) {
            ++files;
            rows += day_rows;
        } else {
            std::cerr << "export: " << day_err << "\n";
        }
    }
    return files > 0;
}

}  // namespace hp
