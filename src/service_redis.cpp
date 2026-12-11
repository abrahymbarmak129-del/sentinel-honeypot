#include "services.hpp"

#include <cctype>
#include <cstdlib>
#include <sstream>
#include <vector>

namespace hp {

namespace {

// Splits a RESP array (what redis-cli sends) into its string arguments.
// Returns false when the buffer is not a complete command yet.
bool parse_resp(const std::string& buf, std::vector<std::string>& args, std::size_t& consumed) {
    args.clear();
    consumed = 0;
    if (buf.empty() || buf[0] != '*') return false;
    std::size_t pos = buf.find("\r\n");
    if (pos == std::string::npos) return false;
    int count = std::atoi(buf.c_str() + 1);
    pos += 2;
    for (int i = 0; i < count; ++i) {
        if (pos >= buf.size()) return false;
        if (buf[pos] != '$') return false;
        std::size_t eol = buf.find("\r\n", pos);
        if (eol == std::string::npos) return false;
        int len = std::atoi(buf.c_str() + pos + 1);
        pos = eol + 2;
        if (pos + static_cast<std::size_t>(len) + 2 > buf.size()) return false;
        args.push_back(buf.substr(pos, static_cast<std::size_t>(len)));
        pos += static_cast<std::size_t>(len) + 2;
    }
    consumed = pos;
    return true;
}

std::vector<std::string> split_inline(const std::string& line) {
    std::vector<std::string> out;
    std::istringstream stream(line);
    std::string token;
    while (stream >> token) out.push_back(token);
    return out;
}

std::string upper(std::string s) {
    for (char& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

}  // namespace

void handle_redis(Session& s, Context& ctx) {
    std::string command_line;
    std::string auth_password;

    for (int round = 0; round < 8 && ctx.running->load(); ++round) {
        if (!s.read_some(4096)) break;

        std::size_t consumed = 0;
        std::vector<std::string> args;
        std::string line;

        if (s.raw.find("\r\n") == std::string::npos) continue;

        // Work on the part of the buffer we have not answered yet.
        std::string pending = s.raw.substr(s.answered);
        if (!pending.empty() && pending[0] == '*') {
            if (!parse_resp(pending, args, consumed)) continue;
        } else {
            std::size_t eol = pending.find("\r\n");
            if (eol == std::string::npos) continue;
            line = pending.substr(0, eol);
            consumed = eol + 2;
            args = split_inline(line);
        }
        if (args.empty()) continue;
        s.answered += consumed;

        const std::string cmd = upper(args[0]);
        if (!command_line.empty()) command_line += " | ";
        command_line += args[0];
        for (std::size_t i = 1; i < args.size(); ++i) command_line += " " + args[i];

        ctx.maybe_slow();
        if (cmd == "PING") {
            s.send("+PONG\r\n");
        } else if (cmd == "AUTH") {
            if (args.size() >= 3) auth_password = args[2];
            else if (args.size() >= 2) auth_password = args[1];
            s.send("+OK\r\n");
        } else if (cmd == "INFO") {
            s.send("$120\r\n# Server\r\nredis_version:3.2.100\r\nredis_mode:standalone\r\n"
                   "os:Linux 4.15.0-20-generic x86_64\r\n# Clients\r\nconnected_clients:1\r\n"
                   "blocked_clients:0\r\n# Memory\r\nused_memory:1048576\r\n");
        } else if (cmd == "QUIT") {
            s.send("+OK\r\n");
            break;
        } else if (cmd == "SELECT" || cmd == "CLIENT" || cmd == "CONFIG") {
            if (cmd == "CONFIG" && args.size() >= 2 && upper(args[1]) == "GET") {
                s.send("*0\r\n");
            } else {
                s.send("+OK\r\n");
            }
        } else {
            s.send("-ERR unknown command '" + args[0] + "'\r\n");
        }
    }

    Event e;
    e.ts = now_iso8601();
    e.ip = s.ip;
    e.port = s.port;
    e.service = "redis";
    e.bytes = static_cast<int>(s.raw.size());
    e.text = to_printable(s.raw, 1024);
    e.hex = to_hex(s.raw);
    e.command = command_line;
    e.password = auth_password;
    ctx.emit(e);

    tcp_close(s.fd);
    s.fd = -1;
}

}  // namespace hp
