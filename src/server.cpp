#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <arpa/inet.h>
#endif
#include <cstdlib>
#include <iostream>
#include <string>
#include <map>
#include <cstring>
#include <cstdint>
#include <utility>
#include <optional>

#pragma pack(push, 1)
struct DNSHeader {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
};

struct Question {
    uint16_t qtype;
    uint16_t qclass;
};

struct R_DATA {
    uint16_t type;
    uint16_t _class;
    uint32_t ttl;
    uint16_t data_len;
};
#pragma pack(pop)

struct DNSRecord {
    std::string ipv4;
    std::string ipv6;
};

std::map<std::string, DNSRecord> dnsRecords = {
    {"example.com", {"1.2.3.4", "2001:db8::1"}},
    {"test.com", {"5.6.7.8", "2001:db8::2"}},
    {"localhost", {"127.0.0.1", "::1"}}
};

// Decodes a DNS domain name from buffer with strict bounds and cyclic pointer checks.
// Returns pair<domain_name, bytes_consumed_from_initial_offset>.
// Returns std::nullopt if the packet is malformed or out-of-bounds.
std::optional<std::pair<std::string, int>> decodeDomainName(const unsigned char* buffer, size_t buffer_len, size_t offset) {
    std::string name;
    size_t initial_offset = offset;
    bool jumped = false;
    int len_consumed = 0;
    int jumps = 0;
    const int MAX_JUMPS = 5;

    while (true) {
        if (offset >= buffer_len) {
            return std::nullopt; // Out of bounds
        }

        uint8_t len = buffer[offset];
        if (len == 0) {
            offset++;
            break;
        }

        // Compression pointer (top two bits set: 0xC0)
        if ((len & 0xC0) == 0xC0) {
            if (offset + 1 >= buffer_len) {
                return std::nullopt; // Pointer truncated
            }

            if (jumps >= MAX_JUMPS) {
                return std::nullopt; // Infinite compression loop detected
            }

            if (!jumped) {
                len_consumed = static_cast<int>(offset - initial_offset) + 2;
                jumped = true;
            }

            offset = ((len & 0x3F) << 8) | buffer[offset + 1];
            jumps++;
        } else {
            // Label length (bits 00)
            offset++;
            if (offset + len > buffer_len) {
                return std::nullopt; // Label overflows buffer
            }

            if (!name.empty()) {
                name.append(".");
            }
            name.append(reinterpret_cast<const char*>(&buffer[offset]), len);
            offset += len;
        }
    }

    if (!jumped) {
        len_consumed = static_cast<int>(offset - initial_offset);
    }
    return std::make_pair(name, len_consumed);
}

int main() {
    std::cout << std::unitbuf;
    std::cerr << std::unitbuf;

    setbuf(stdout, NULL);

#ifdef _WIN32
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2,2), &wsaData) != 0) {
        std::cerr << "WSAStartup failed" << std::endl;
        return 1;
    }
#endif

    int udpSocket;
    struct sockaddr_in clientAddress;

#ifdef _WIN32
    udpSocket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
#else
    udpSocket = socket(AF_INET, SOCK_DGRAM, 0);
#endif

    if (udpSocket == -1
#ifdef _WIN32
        || udpSocket == INVALID_SOCKET
#endif
    ) {
        std::cerr << "Socket creation failed" << std::endl;
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    int reuse = 1;
#ifdef _WIN32
    setsockopt(udpSocket, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse));
#else
    setsockopt(udpSocket, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse));
#endif

    sockaddr_in serv_addr{};
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(53);
    serv_addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (
#ifdef _WIN32
        bind(udpSocket, (SOCKADDR*)&serv_addr, sizeof(serv_addr)) == SOCKET_ERROR
#else
        bind(udpSocket, reinterpret_cast<struct sockaddr*>(&serv_addr), sizeof(serv_addr)) != 0
#endif
    ) {
        std::cerr << "Bind failed (port 53 may require root/admin privileges)" << std::endl;
#ifdef _WIN32
        closesocket(udpSocket);
        WSACleanup();
#else
        close(udpSocket);
#endif
        return 1;
    }

    std::cout << "DNS Server started on port 53" << std::endl;

    while (true) {
        unsigned char buffer[512];
        socklen_t clientAddrLen = sizeof(clientAddress);

#ifdef _WIN32
        int bytesRead = recvfrom(udpSocket, (char*)buffer, sizeof(buffer), 0,
                               (SOCKADDR*)&clientAddress, &clientAddrLen);
#else
        int bytesRead = recvfrom(udpSocket, buffer, sizeof(buffer), 0,
                               reinterpret_cast<struct sockaddr*>(&clientAddress), &clientAddrLen);
#endif

        if (bytesRead <= 0) {
            perror("Error receiving data");
            continue;
        }

        if (static_cast<size_t>(bytesRead) < sizeof(DNSHeader)) {
            std::cerr << "Received packet smaller than DNS header" << std::endl;
            continue;
        }

        DNSHeader dnsHeader;
        memcpy(&dnsHeader, buffer, sizeof(DNSHeader));

        // QR bit check (1 = response, 0 = query)
        if ((ntohs(dnsHeader.flags) & 0x8000) >> 15) {
            std::cerr << "Received DNS response instead of query" << std::endl;
            continue;
        }

        if (ntohs(dnsHeader.qdcount) != 1) {
            std::cerr << "Received query with " << ntohs(dnsHeader.qdcount) << " questions (only 1 supported)" << std::endl;
            continue;
        }

        auto decoded = decodeDomainName(buffer, static_cast<size_t>(bytesRead), sizeof(DNSHeader));
        if (!decoded) {
            std::cerr << "Failed to decode domain name (malformed packet)" << std::endl;
            continue;
        }

        auto [domain, qnameLen] = *decoded;
        size_t qinfo_offset = sizeof(DNSHeader) + qnameLen;

        if (qinfo_offset + sizeof(Question) > static_cast<size_t>(bytesRead)) {
            std::cerr << "Malformed packet: question section incomplete" << std::endl;
            continue;
        }

        Question qinfo;
        memcpy(&qinfo, &buffer[qinfo_offset], sizeof(Question));
        uint16_t qtype = ntohs(qinfo.qtype);

        std::cout << "Query for: " << domain << " (Type: " << qtype << ")" << std::endl;

        unsigned char response[512] = {0};
        DNSHeader responseHeader;
        responseHeader.id = dnsHeader.id;

        uint16_t flags = 0;
        flags |= (1 << 15); // QR = 1 (Response)
        flags |= (1 << 10); // AA = 1 (Authoritative Answer)

        size_t question_len = qnameLen + sizeof(Question);
        size_t responseLen = sizeof(DNSHeader) + question_len;

        if (responseLen > sizeof(response)) {
            std::cerr << "Response header + question exceeds buffer size" << std::endl;
            continue;
        }

        // Copy Question section into response
        memcpy(response + sizeof(DNSHeader), buffer + sizeof(DNSHeader), question_len);

        auto it = dnsRecords.find(domain);

        if (qtype != 1 && qtype != 28) { // Only Type A (1) and AAAA (28) supported
            std::cerr << "Unsupported record type: " << qtype << std::endl;
            flags |= 4; // RCODE 4 = Not Implemented (NOTIMP)
            responseHeader.ancount = htons(0);
        } else if (it == dnsRecords.end()) {
            std::cerr << "No record found for: " << domain << std::endl;
            flags |= 3; // RCODE 3 = Name Error (NXDOMAIN)
            responseHeader.ancount = htons(0);
        } else {
            const DNSRecord& rec = it->second;
            bool has_ip = (qtype == 1 && !rec.ipv4.empty()) || (qtype == 28 && !rec.ipv6.empty());

            if (!has_ip) {
                // Domain exists, but requested record type is not configured (NODATA)
                responseHeader.ancount = htons(0);
            } else {
                responseHeader.ancount = htons(1);

                unsigned char* answer_ptr = response + responseLen;

                // Domain name pointer in answer section (0xC00C -> points to qname at offset 12)
                uint16_t qname_offset = sizeof(DNSHeader);
                uint16_t pointer = htons(0xC000 | qname_offset);
                memcpy(answer_ptr, &pointer, 2);

                R_DATA resource;
                resource.type = htons(qtype);
                resource._class = htons(1); // IN
                resource.ttl = htonl(60);   // TTL 60 seconds

                if (qtype == 1) { // Type A (IPv4)
                    resource.data_len = htons(4);
                    if (responseLen + 2 + sizeof(R_DATA) + 4 <= sizeof(response)) {
                        memcpy(answer_ptr + 2, &resource, sizeof(R_DATA));
                        struct in_addr addr;
                        inet_pton(AF_INET, rec.ipv4.c_str(), &addr);
                        memcpy(answer_ptr + 2 + sizeof(R_DATA), &addr.s_addr, 4);
                        responseLen += 2 + sizeof(R_DATA) + 4;
                    }
                } else if (qtype == 28) { // Type AAAA (IPv6)
                    resource.data_len = htons(16);
                    if (responseLen + 2 + sizeof(R_DATA) + 16 <= sizeof(response)) {
                        memcpy(answer_ptr + 2, &resource, sizeof(R_DATA));
                        struct in6_addr addr6;
                        inet_pton(AF_INET6, rec.ipv6.c_str(), &addr6);
                        memcpy(answer_ptr + 2 + sizeof(R_DATA), &addr6, 16);
                        responseLen += 2 + sizeof(R_DATA) + 16;
                    }
                }
            }
        }

        responseHeader.flags = htons(flags);
        responseHeader.qdcount = htons(1);
        responseHeader.nscount = htons(0);
        responseHeader.arcount = htons(0);

        // Copy finalized header into response buffer
        memcpy(response, &responseHeader, sizeof(DNSHeader));

#ifdef _WIN32
        if (sendto(udpSocket, (const char*)response, static_cast<int>(responseLen), 0,
                  (SOCKADDR*)&clientAddress, clientAddrLen) == SOCKET_ERROR) {
#else
        if (sendto(udpSocket, response, responseLen, 0,
                  reinterpret_cast<struct sockaddr*>(&clientAddress), clientAddrLen) == -1) {
#endif
            perror("Failed to send response");
        } else {
            if (it != dnsRecords.end()) {
                std::cout << "Responded to " << domain << " (Type " << qtype << ")" << std::endl;
            }
        }
    }

#ifdef _WIN32
    closesocket(udpSocket);
    WSACleanup();
#else
    close(udpSocket);
#endif

    return 0;
}