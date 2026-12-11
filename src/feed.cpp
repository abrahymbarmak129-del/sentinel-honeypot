#include "feed.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <thread>

#include "net.hpp"

namespace hp {

namespace {

std::string json_string_field(const std::string& obj, const std::string& key) {
    // Tolerates whitespace between the key, the colon and the value, which the
    // pretty printed form of the catalogue uses.
    std::string needle = "\"" + key + "\"";
    std::size_t pos = obj.find(needle);
    if (pos == std::string::npos) return std::string();
    pos += needle.size();
    while (pos < obj.size() && (obj[pos] == ' ' || obj[pos] == '\t' || obj[pos] == '\n' || obj[pos] == '\r')) ++pos;
    if (pos >= obj.size() || obj[pos] != ':') return std::string();
    ++pos;
    while (pos < obj.size() && (obj[pos] == ' ' || obj[pos] == '\t' || obj[pos] == '\n' || obj[pos] == '\r')) ++pos;
    if (pos >= obj.size() || obj[pos] != '"') return std::string();
    ++pos;
    std::string out;
    for (std::size_t i = pos; i < obj.size(); ++i) {
        char c = obj[i];
        if (c == '\\' && i + 1 < obj.size()) {
            char n = obj[++i];
            if (n == 'n') out.push_back('\n');
            else if (n == 't') out.push_back('\t');
            else out.push_back(n);
            continue;
        }
        if (c == '"') break;
        out.push_back(c);
    }
    return out;
}

// Splits the vulnerabilities array into one object string per entry. The KEV
// file is a flat array of flat objects, so brace counting with string
// awareness is enough and avoids pulling in a JSON library.
std::vector<std::string> split_objects(const std::string& body) {
    std::vector<std::string> out;
    std::size_t array_start = body.find("\"vulnerabilities\"");
    if (array_start == std::string::npos) array_start = 0;
    std::size_t pos = body.find('[', array_start);
    if (pos == std::string::npos) return out;
    ++pos;

    int depth = 0;
    bool in_string = false;
    bool escape = false;
    std::size_t obj_start = std::string::npos;

    for (; pos < body.size(); ++pos) {
        char c = body[pos];
        if (in_string) {
            if (escape) escape = false;
            else if (c == '\\') escape = true;
            else if (c == '"') in_string = false;
            continue;
        }
        if (c == '"') {
            in_string = true;
        } else if (c == '{') {
            if (depth == 0) obj_start = pos;
            ++depth;
        } else if (c == '}') {
            --depth;
            if (depth == 0 && obj_start != std::string::npos) {
                out.push_back(body.substr(obj_start, pos - obj_start + 1));
                obj_start = std::string::npos;
            }
        } else if (c == ']' && depth == 0) {
            break;
        }
    }
    return out;
}

std::string escape_for_json(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) out.push_back(' ');
                else out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

}  // namespace

ThreatFeed::ThreatFeed(Config cfg, std::string data_dir) : cfg_(std::move(cfg)), data_dir_(std::move(data_dir)) {
    state_path_ = data_dir_ + "/kev-state.json";
}

std::string ThreatFeed::load_last_date() {
    std::ifstream in(state_path_);
    if (!in) return std::string();
    std::stringstream ss;
    ss << in.rdbuf();
    return json_string_field(ss.str(), "last_date");
}

void ThreatFeed::save_last_date(const std::string& date) {
    std::ofstream out(state_path_, std::ios::trunc);
    if (!out) return;
    out << "{\"last_date\":\"" << date << "\"}\n";
}

int ThreatFeed::post_events(const std::vector<std::string>& events, std::string& err) {
    if (events.empty()) return 0;
    std::string url = cfg_.get("feed", "ingest_url", cfg_.get("uploader", "url", ""));
    if (url.empty()) {
        err = "no ingest url configured";
        return 0;
    }
    std::string token_env = cfg_.get("uploader", "token_env", "HONEYPOT_TOKEN");
    const char* token = std::getenv(token_env.c_str());
    std::string bearer = token != nullptr ? token : "";

    std::ostringstream body;
    body << "{\"source\":\"honeypot-cpp\",\"type\":\"threat_feed\",\"feed\":\"cisa-kev\",\"events\":[";
    for (std::size_t i = 0; i < events.size(); ++i) {
        if (i) body << ",";
        body << events[i];
    }
    body << "]}";

    int status = 0;
    int timeout_ms = cfg_.get_int("feed", "timeout_ms", 10000);
    if (!http_post_json(url, body.str(), bearer, timeout_ms, status, err)) return 0;
    if (status < 200 || status >= 300) {
        err = "ingest returned " + std::to_string(status);
        return 0;
    }
    return static_cast<int>(events.size());
}

bool ThreatFeed::run_once(std::string& err) {
    std::string url = cfg_.get("feed", "url",
                               "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
    int timeout_ms = cfg_.get_int("feed", "timeout_ms", 30000);

    std::string body;
    if (!http_get(url, timeout_ms, body, err)) return false;

    std::vector<std::string> objects = split_objects(body);
    if (objects.empty()) {
        err = "no vulnerabilities found in the catalogue";
        return false;
    }

    std::string last_date = load_last_date();
    int max_events = cfg_.get_int("feed", "max_events", 200);
    std::string newest = last_date;

    std::vector<std::string> events;
    for (const auto& obj : objects) {
        std::string added = json_string_field(obj, "dateAdded");
        if (added.empty()) continue;
        if (added > newest) newest = added;
        if (!last_date.empty() && added <= last_date) continue;
        if (static_cast<int>(events.size()) >= max_events) break;

        std::ostringstream ev;
        ev << "{\"type\":\"kev_entry\""
           << ",\"cve_id\":\"" << escape_for_json(json_string_field(obj, "cveID")) << "\""
           << ",\"vendor\":\"" << escape_for_json(json_string_field(obj, "vendorProject")) << "\""
           << ",\"product\":\"" << escape_for_json(json_string_field(obj, "product")) << "\""
           << ",\"name\":\"" << escape_for_json(json_string_field(obj, "vulnerabilityName")) << "\""
           << ",\"date_added\":\"" << escape_for_json(added) << "\""
           << ",\"due_date\":\"" << escape_for_json(json_string_field(obj, "dueDate")) << "\""
           << ",\"ransomware\":\"" << escape_for_json(json_string_field(obj, "knownRansomwareCampaignUse")) << "\""
           << ",\"description\":\"" << escape_for_json(json_string_field(obj, "shortDescription")) << "\"}";
        events.push_back(ev.str());
    }

    int posted = post_events(events, err);
    if (posted == 0 && !events.empty()) return false;

    if (!newest.empty() && newest != last_date) save_last_date(newest);
    std::cout << "threat feed: " << objects.size() << " catalogue entries, " << events.size()
              << " new since " << (last_date.empty() ? "first run" : last_date) << ", " << posted
              << " posted\n";
    return true;
}

void ThreatFeed::run(std::atomic<bool>& running) {
    if (!cfg_.get_bool("feed", "enabled", true)) return;
    int interval = cfg_.get_int("feed", "interval_sec", 86400);
    if (interval < 300) interval = 300;

    while (running.load()) {
        std::string err;
        if (!run_once(err)) std::cerr << "threat feed: " << err << "\n";
        for (int i = 0; i < interval && running.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    }
}

}  // namespace hp
