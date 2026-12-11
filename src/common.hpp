#pragma once

#include <cstddef>
#include <string>

namespace hp {

// One captured interaction. Everything the sensor saw about a single
// connection or request ends up in one of these.
struct Event {
    std::string ts;           // ISO8601 UTC
    std::string ip;           // source address
    int port = 0;             // port that was hit
    std::string service;      // ssh, http, mysql, redis
    int bytes = 0;            // bytes received on the connection
    std::string hex;          // raw bytes, hex
    std::string text;         // printable rendering, capped
    std::string username;     // parsed where the protocol allows it
    std::string password;
    std::string command;
    std::string path;         // http request target
    std::string user_agent;
    std::string country;      // enrichment, optional
    std::string asn;
    std::string category;     // auto classified
    std::string label;        // left empty for the analyst
    bool rate_limited = false;
};

std::string now_iso8601();
std::string now_day();
std::string to_hex(const std::string& data);
std::string json_escape(const std::string& s);
std::string to_printable(const std::string& data, std::size_t max_len = 512);
std::string classify_event(const Event& e);
std::string event_to_json(const Event& e);
std::string csv_header();
std::string event_to_csv(const Event& e);

}  // namespace hp
