#pragma once

#include <cstddef>
#include <string>

namespace hp {

int tcp_listen(const std::string& host, int port, std::string& err);
int tcp_accept(int listen_fd, std::string& peer_ip);
void tcp_close(int fd);
bool tcp_send(int fd, const std::string& data);
int tcp_recv(int fd, char* buf, int len);  // >0 bytes, 0 closed, -1 error/timeout
void set_socket_timeout(int fd, int timeout_ms);

// Reads at most max_len bytes, stopping at a newline. Returns false on close,
// timeout or cap.
bool read_line(int fd, std::string& line, std::size_t max_len);

// Plain http GET over sockets, or curl for https when built without TLS.
bool http_get(const std::string& url, int timeout_ms, std::string& body, std::string& err);
bool http_post_json(const std::string& url, const std::string& json, const std::string& bearer_token,
                    int timeout_ms, int& status, std::string& err);

}  // namespace hp
