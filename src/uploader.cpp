#include "uploader.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <thread>
#include <vector>

#include "net.hpp"

namespace hp {

namespace {

std::string state_field(const std::string& body, const std::string& key) {
    std::string needle = "\"" + key + "\":";
    std::size_t pos = body.find(needle);
    if (pos == std::string::npos) return std::string();
    pos += needle.size();
    while (pos < body.size() && (body[pos] == ' ' || body[pos] == '"')) ++pos;
    std::size_t end = pos;
    while (end < body.size() && body[end] != '"' && body[end] != ',' && body[end] != '}') ++end;
    return body.substr(pos, end - pos);
}

}  // namespace

Uploader::Uploader(Config cfg, std::string log_dir, std::string data_dir)
    : cfg_(std::move(cfg)), log_dir_(std::move(log_dir)) {
    state_path_ = data_dir + "/uploader-state.json";
    load_state();
}

void Uploader::load_state() {
    std::ifstream in(state_path_);
    if (!in) return;
    std::stringstream ss;
    ss << in.rdbuf();
    std::string body = ss.str();
    file_ = state_field(body, "file");
    std::string off = state_field(body, "offset");
    if (!off.empty()) offset_ = std::atoll(off.c_str());
}

void Uploader::save_state() {
    std::ofstream out(state_path_, std::ios::trunc);
    if (!out) return;
    out << "{\"file\":\"" << file_ << "\",\"offset\":" << offset_ << "}\n";
}

std::string Uploader::latest_log_file() const {
    std::error_code ec;
    std::string best;
    for (const auto& entry : std::filesystem::directory_iterator(log_dir_, ec)) {
        if (ec) break;
        std::string name = entry.path().filename().string();
        if (name.rfind("events-", 0) == 0 && name.size() > 6 &&
            name.substr(name.size() - 6) == ".jsonl") {
            if (name > best) best = name;
        }
    }
    return best;
}

int Uploader::flush_once() {
    if (!cfg_.get_bool("uploader", "enabled", true)) return 0;
    std::string url = cfg_.get("uploader", "url", "");
    if (url.empty()) return 0;

    std::string latest = latest_log_file();
    if (latest.empty()) return 0;
    if (latest != file_) {
        file_ = latest;
        offset_ = 0;
    }

    std::ifstream in(log_dir_ + "/" + file_, std::ios::binary);
    if (!in) return 0;
    in.seekg(offset_);
    std::stringstream ss;
    ss << in.rdbuf();
    std::string chunk = ss.str();
    if (chunk.empty()) return 0;

    // Only complete lines are posted; a half written line waits for the next run.
    std::size_t last_newline = chunk.rfind('\n');
    if (last_newline == std::string::npos) return 0;
    std::string complete = chunk.substr(0, last_newline + 1);

    std::vector<std::string> lines;
    std::vector<std::size_t> lengths;
    {
        std::istringstream stream(complete);
        std::string line;
        while (std::getline(stream, line)) {
            if (line.empty()) continue;
            lines.push_back(line);
            lengths.push_back(line.size() + 1);
        }
    }
    if (lines.empty()) return 0;

    int batch_size = cfg_.get_int("uploader", "batch_size", 100);
    if (batch_size < 1) batch_size = 100;
    int timeout_ms = cfg_.get_int("uploader", "timeout_ms", 5000);
    std::string token_env = cfg_.get("uploader", "token_env", "HONEYPOT_TOKEN");
    const char* token = std::getenv(token_env.c_str());
    std::string bearer = token != nullptr ? token : "";

    int posted = 0;
    std::size_t index = 0;
    long long advanced = 0;
    while (index < lines.size()) {
        std::size_t end = index + static_cast<std::size_t>(batch_size);
        if (end > lines.size()) end = lines.size();
        std::ostringstream body;
        body << "{\"source\":\"honeypot-cpp\",\"type\":\"honeypot_event\",\"events\":[";
        for (std::size_t i = index; i < end; ++i) {
            if (i > index) body << ",";
            body << lines[i];
        }
        body << "]}";

        int status = 0;
        std::string err;
        if (!http_post_json(url, body.str(), bearer, timeout_ms, status, err)) {
            std::cerr << "honeypot uploader: post failed: " << err << "\n";
            break;
        }
        if (status < 200 || status >= 300) {
            std::cerr << "honeypot uploader: ingest returned " << status << "\n";
            break;
        }
        for (std::size_t i = index; i < end; ++i) advanced += static_cast<long long>(lengths[i]);
        posted += static_cast<int>(end - index);
        index = end;
    }
    // Only the batches the endpoint accepted advance the durable offset.
    offset_ += advanced;
    save_state();
    return posted;
}

void Uploader::run(std::atomic<bool>& running) {
    int interval = cfg_.get_int("uploader", "interval_sec", 30);
    if (interval < 5) interval = 5;
    while (running.load()) {
        flush_once();
        for (int i = 0; i < interval && running.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    }
}

}  // namespace hp
