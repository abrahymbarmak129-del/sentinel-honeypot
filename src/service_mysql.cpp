#include "services.hpp"

#include <cstring>

namespace hp {

namespace {

std::string le16(unsigned int v) {
    std::string out;
    out.push_back(static_cast<char>(v & 0xFF));
    out.push_back(static_cast<char>((v >> 8) & 0xFF));
    return out;
}

std::string le32(unsigned long v) {
    std::string out;
    out.push_back(static_cast<char>(v & 0xFF));
    out.push_back(static_cast<char>((v >> 8) & 0xFF));
    out.push_back(static_cast<char>((v >> 16) & 0xFF));
    out.push_back(static_cast<char>((v >> 24) & 0xFF));
    return out;
}

// MySQL packet: 3 byte little endian length, 1 byte sequence, payload.
std::string packet(const std::string& payload, int seq) {
    std::string out;
    std::size_t len = payload.size();
    out.push_back(static_cast<char>(len & 0xFF));
    out.push_back(static_cast<char>((len >> 8) & 0xFF));
    out.push_back(static_cast<char>((len >> 16) & 0xFF));
    out.push_back(static_cast<char>(seq & 0xFF));
    out += payload;
    return out;
}

std::string server_greeting() {
    std::string p;
    p.push_back(static_cast<char>(10));  // protocol version
    p += "5.5.5-10.1.44-MariaDB";
    p.push_back('\0');
    p += le32(1);                              // connection id
    p += std::string("a1b2c3d4", 8);           // salt part 1
    p.push_back('\0');
    p += le16(0xF7FF);                         // capability flags, lower
    p.push_back(static_cast<char>(33));        // charset utf8_general_ci
    p += le16(0x0002);                         // status: autocommit
    p += le16(0x81FF);                         // capability flags, upper
    p.push_back(static_cast<char>(21));        // auth plugin data length
    p += std::string(10, '\0');                // reserved
    p += std::string("e5f6a7b8c9d0", 12);      // salt part 2
    p.push_back('\0');
    p += "mysql_native_password";
    p.push_back('\0');
    return packet(p, 0);
}

std::string ok_packet(int seq) {
    std::string p;
    p.push_back('\0');          // OK header
    p.push_back('\0');          // affected rows
    p.push_back('\0');          // last insert id
    p += le16(0x0002);          // status flags
    p += le16(0);               // warnings
    return packet(p, seq);
}

std::string err_packet(int seq, const std::string& message) {
    std::string p;
    p.push_back(static_cast<char>(0xFF));
    p += le16(1146);            // ER_NO_SUCH_TABLE
    p.push_back('#');
    p += "42S02";
    p += message;
    return packet(p, seq);
}

// Reads one full packet, returning false on close, timeout or cap.
bool read_packet(int fd, std::string& payload, std::string& raw) {
    unsigned char header[4];
    int got = 0;
    while (got < 4) {
        int n = tcp_recv(fd, reinterpret_cast<char*>(header) + got, 4 - got);
        if (n <= 0) return false;
        got += n;
    }
    std::size_t len = static_cast<std::size_t>(header[0]) | (static_cast<std::size_t>(header[1]) << 8) |
                      (static_cast<std::size_t>(header[2]) << 16);
    if (len > 65536) return false;
    raw.append(reinterpret_cast<char*>(header), 4);
    payload.clear();
    while (payload.size() < len) {
        char buf[4096];
        std::size_t want = len - payload.size();
        if (want > sizeof(buf)) want = sizeof(buf);
        int n = tcp_recv(fd, buf, static_cast<int>(want));
        if (n <= 0) return false;
        payload.append(buf, static_cast<std::size_t>(n));
    }
    raw += payload;
    return true;
}

}  // namespace

void handle_mysql(Session& s, Context& ctx) {
    s.send(server_greeting());
    ctx.maybe_slow();

    std::string payload;
    std::string raw = s.raw;
    if (!read_packet(s.fd, payload, raw)) {
        s.raw = raw;
        Event e;
        e.ts = now_iso8601();
        e.ip = s.ip;
        e.port = s.port;
        e.service = "mysql";
        e.bytes = static_cast<int>(s.raw.size());
        e.text = to_printable(s.raw, 1024);
        e.hex = to_hex(s.raw);
        ctx.emit(e);
        tcp_close(s.fd);
        s.fd = -1;
        return;
    }

    // Handshake response: capability flags, max packet, charset, 23 reserved
    // bytes, then the null terminated username.
    std::string username;
    if (payload.size() > 32) {
        std::size_t pos = 32;
        std::size_t end = payload.find('\0', pos);
        if (end == std::string::npos) end = payload.size();
        if (end > pos) username = payload.substr(pos, end - pos);
    }

    // Accept the login: anything a scanner offers gets an OK packet, which is
    // what makes it continue to the query phase.
    s.send(ok_packet(2));
    ctx.maybe_slow();

    std::string command;
    for (int i = 0; i < 6 && ctx.running->load(); ++i) {
        std::string p;
        if (!read_packet(s.fd, p, raw)) break;
        if (p.empty()) break;
        unsigned char cmd = static_cast<unsigned char>(p[0]);
        if (cmd == 0x03) {  // COM_QUERY
            command = p.substr(1);
            s.send(err_packet(i + 3, "Table 'app_prod.users' doesn't exist"));
        } else if (cmd == 0x0E) {  // COM_PING
            s.send(ok_packet(i + 3));
        } else if (cmd == 0x01) {  // COM_QUIT
            break;
        } else {
            s.send(ok_packet(i + 3));
        }
    }
    s.raw = raw;

    Event e;
    e.ts = now_iso8601();
    e.ip = s.ip;
    e.port = s.port;
    e.service = "mysql";
    e.bytes = static_cast<int>(s.raw.size());
    e.text = to_printable(s.raw, 1024);
    e.hex = to_hex(s.raw);
    e.username = username;
    e.command = command;
    ctx.emit(e);

    tcp_close(s.fd);
    s.fd = -1;
}

}  // namespace hp
