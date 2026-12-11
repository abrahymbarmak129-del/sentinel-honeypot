#include "services.hpp"

#include <cstdio>

namespace hp {

namespace {

// Builds one SSH binary packet around a payload, adding padding so the total
// length is a multiple of the cipher block size.
std::string ssh_packet(const std::string& payload) {
    std::size_t block = 8;
    std::size_t min_pad = 4;
    std::size_t pad = block - ((payload.size() + 5) % block);
    if (pad < min_pad) pad += block;
    std::size_t packet_len = payload.size() + pad + 1;

    std::string out;
    out.push_back(static_cast<char>((packet_len >> 24) & 0xFF));
    out.push_back(static_cast<char>((packet_len >> 16) & 0xFF));
    out.push_back(static_cast<char>((packet_len >> 8) & 0xFF));
    out.push_back(static_cast<char>(packet_len & 0xFF));
    out.push_back(static_cast<char>(pad));
    out += payload;
    for (std::size_t i = 0; i < pad; ++i) out.push_back(static_cast<char>(i + 1));
    return out;
}

std::string name_list(const std::string& names) {
    std::string out;
    out.push_back(static_cast<char>((names.size() >> 24) & 0xFF));
    out.push_back(static_cast<char>((names.size() >> 16) & 0xFF));
    out.push_back(static_cast<char>((names.size() >> 8) & 0xFF));
    out.push_back(static_cast<char>(names.size() & 0xFF));
    out += names;
    return out;
}

// A KEXINIT proposal that an OpenSSH 5.x era server would plausibly offer.
std::string ssh_kexinit() {
    std::string payload;
    payload.push_back(20);  // SSH_MSG_KEXINIT
    for (int i = 0; i < 16; ++i) payload.push_back(static_cast<char>((i * 37 + 11) & 0xFF));
    payload += name_list("diffie-hellman-group14-sha1,diffie-hellman-group1-sha1");
    payload += name_list("ssh-rsa,ssh-dss");
    payload += name_list("aes128-ctr,aes128-cbc,3des-cbc,blowfish-cbc");
    payload += name_list("aes128-ctr,aes128-cbc,3des-cbc,blowfish-cbc");
    payload += name_list("hmac-sha1,hmac-md5");
    payload += name_list("hmac-sha1,hmac-md5");
    payload += name_list("none,zlib@openssh.com");
    payload += name_list("none,zlib@openssh.com");
    payload += name_list("");
    payload += name_list("");
    payload.push_back(0);  // first_kex_packet_follows
    payload.push_back(0);
    payload.push_back(0);
    payload.push_back(0);  // reserved
    return ssh_packet(payload);
}

std::string extract_after(const std::string& haystack, const std::string& marker) {
    std::size_t pos = haystack.find(marker);
    if (pos == std::string::npos) return std::string();
    pos += marker.size();
    std::size_t end = pos;
    while (end < haystack.size() && haystack[end] != '\n' && haystack[end] != '\r' && haystack[end] != ' ' &&
           end - pos < 64) {
        ++end;
    }
    return haystack.substr(pos, end - pos);
}

}  // namespace

void handle_ssh(Session& s, Context& ctx) {
    s.send("SSH-2.0-OpenSSH_5.3p1 Debian-3ubuntu7\r\n");
    ctx.maybe_slow();

    std::string line;
    if (read_line(s.fd, line, 256)) {
        while (!line.empty() && line.back() == '\r') line.pop_back();
        s.raw += line;
        s.raw += "\n";
    }

    // Offer a plausible key exchange so scanners stay for another round.
    s.send(ssh_kexinit());
    ctx.maybe_slow();

    for (int i = 0; i < 8 && ctx.running->load(); ++i) {
        if (!s.read_some(2048)) break;
    }

    Event e;
    e.ts = now_iso8601();
    e.ip = s.ip;
    e.port = s.port;
    e.service = "ssh";
    e.bytes = static_cast<int>(s.raw.size());
    e.text = s.raw.empty() ? std::string("(connected, sent nothing)") : to_printable(s.raw, 1024);
    e.hex = to_hex(s.raw);
    e.command = line;
    if (!line.empty() && line.rfind("SSH-", 0) != 0) {
        // Not a real SSH client: some bots and scripts just send text.
        e.username = extract_after(s.raw, "user=");
        if (e.username.empty()) e.username = extract_after(s.raw, "login as:");
        e.password = extract_after(s.raw, "password=");
    }
    ctx.emit(e);

    tcp_close(s.fd);
    s.fd = -1;
}

}  // namespace hp
