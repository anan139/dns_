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

std::map<std::string, std::string> dnsRecords = {
    {"example.com", "1.2.3.4"},
    {"test.com", "5.6.7.8"},
    {"localhost", "127.0.0.1"}
};

std::pair<std::string, int> decodeDomainName(const unsigned char* buffer, int offset) {
    std::string name;
    int initial_offset = offset;
    bool jumped = false;
    int len_consumed = 0;

    while (buffer[offset] != 0) {
        if ((buffer[offset] & 0xC0) == 0xC0) {
            if (!jumped) {
                len_consumed = (offset - initial_offset) + 2;
                jumped = true;
            }
            offset = ((buffer[offset] & 0x3F) << 8) | buffer[offset + 1];
        } else {
            uint8_t len = buffer[offset];
            offset++;
            if (!name.empty()) {
                name.append(".");
            }
            name.append(reinterpret_cast<const char*>(&buffer[offset]), len);
            offset += len;
        }
    }

    if (!jumped) {
        len_consumed = offset - initial_offset + 1;
    }
    return {name, len_consumed};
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

    sockaddr_in serv_addr = { 0 };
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
        std::cerr << "Bind failed" << std::endl;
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
        char buffer[512];
        socklen_t clientAddrLen = sizeof(clientAddress);

#ifdef _WIN32
        int bytesRead = recvfrom(udpSocket, buffer, sizeof(buffer), 0,
                               (SOCKADDR*)&clientAddress, &clientAddrLen);
#else
        int bytesRead = recvfrom(udpSocket, buffer, sizeof(buffer), 0,
                               reinterpret_cast<struct sockaddr*>(&clientAddress), &clientAddrLen);
#endif

        if (bytesRead <= 0) {
            perror("Error receiving data");
            continue;
        }

        DNSHeader dnsHeader;
        memcpy(&dnsHeader, buffer, sizeof(DNSHeader));

        if ((ntohs(dnsHeader.flags) & 0x8000) >> 15) {
            std::cerr << "Received DNS response instead of query" << std::endl;
            continue;
        }

        if (ntohs(dnsHeader.qdcount) != 1) {
            std::cerr << "Received query with " << ntohs(dnsHeader.qdcount) << " questions" << std::endl;
            continue;
        }

        auto [domain, qnameLen] = decodeDomainName((unsigned char*)buffer, sizeof(DNSHeader));

        Question qinfo;
        int qinfo_offset = sizeof(DNSHeader) + qnameLen;
        memcpy(&qinfo, &buffer[qinfo_offset], sizeof(Question));

        uint16_t qtype = ntohs(qinfo.qtype);

        if (qtype != 1 && qtype != 28) { // A and AAAA
            std::cerr << "Received query for unsupported record type: " << qtype << std::endl;

            unsigned char response[512] = {0};
            DNSHeader responseHeader;
            responseHeader.id = dnsHeader.id;

            uint16_t flags = 0;
            flags |= (1 << 15); // QR
            flags |= (1 << 10); // AA

            responseHeader.flags = htons(flags);
            responseHeader.qdcount = htons(1);
            responseHeader.ancount = htons(0);
            responseHeader.nscount = htons(0);
            responseHeader.arcount = htons(0);

            int question_len = qnameLen + sizeof(Question);
            memcpy(response, &responseHeader, sizeof(DNSHeader));
            memcpy(response + sizeof(DNSHeader), buffer + sizeof(DNSHeader), question_len);

            int responseLen = sizeof(DNSHeader) + question_len;
#ifdef _WIN32
            sendto(udpSocket, (const char*)response, responseLen, 0, (SOCKADDR*)&clientAddress, clientAddrLen);
#else
            sendto(udpSocket, response, responseLen, 0, reinterpret_cast<struct sockaddr*>(&clientAddress), clientAddrLen);
#endif
            continue;
        }

        std::cout << "Query for: " << domain << std::endl;

        unsigned char response[512] = {0};
        DNSHeader responseHeader;
        responseHeader.id = dnsHeader.id;

        uint16_t flags = 0;
        flags |= (1 << 15); // QR
        flags |= (1 << 10); // AA

        auto it = dnsRecords.find(domain);
        if (it == dnsRecords.end()) {
            std::cerr << "No record found for: " << domain << std::endl;
            flags |= 3; // Name Error
            responseHeader.ancount = htons(0);
        } else {
            responseHeader.ancount = htons(1);
        }

        responseHeader.flags = htons(flags);
        responseHeader.qdcount = htons(1);
        responseHeader.nscount = htons(0);
        responseHeader.arcount = htons(0);

        int question_len = qnameLen + sizeof(Question);
        memcpy(response, &responseHeader, sizeof(DNSHeader));
        memcpy(response + sizeof(DNSHeader), buffer + sizeof(DNSHeader), question_len);

        int responseLen = sizeof(DNSHeader) + question_len;

        if (ntohs(responseHeader.ancount) > 0) {
            unsigned char* answer_ptr = response + responseLen;

            uint16_t qname_offset = sizeof(DNSHeader);
            uint16_t pointer = htons(0xC000 | qname_offset);
            memcpy(answer_ptr, &pointer, 2);

            R_DATA resource;
            resource.type = htons(1);
            resource._class = htons(1);
            resource.ttl = htonl(60);
            resource.data_len = htons(4);
            memcpy(answer_ptr + 2, &resource, sizeof(R_DATA));

            std::string ip = it->second;
            struct in_addr addr;
            inet_pton(AF_INET, ip.c_str(), &addr);
            memcpy(answer_ptr + 2 + sizeof(R_DATA), &addr.s_addr, 4);

            responseLen += 2 + sizeof(R_DATA) + 4;
        }
#ifdef _WIN32
        if (sendto(udpSocket, (const char*)response, responseLen, 0,
                  (SOCKADDR*)&clientAddress, clientAddrLen) == SOCKET_ERROR) {
#else
        if (sendto(udpSocket, response, responseLen, 0,
                  reinterpret_cast<struct sockaddr*>(&clientAddress), clientAddrLen) == -1) {
#endif
            perror("Failed to send response");
        } else {
            if (it != dnsRecords.end()) {
                std::cout << "Responded to " << domain << " with " << it->second << std::endl;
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