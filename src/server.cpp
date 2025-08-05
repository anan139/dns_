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
#define _CRT_SECURE_NO_WARNINGS

struct DNS_HEADER {
    unsigned short id;
    unsigned char rd :1;
    unsigned char tc :1;
    unsigned char aa :1;
    unsigned char opcode :4;
    unsigned char qr :1;
    unsigned char rcode :4;
    unsigned char z :3;
    unsigned char ra :1;
    unsigned short qdcount;
    unsigned short ancount;
    unsigned short nscount;
    unsigned short arcount;
};

struct QUESTION {
    unsigned short qtype;
    unsigned short qclass;
};

#pragma pack(push, 1)
struct R_DATA {
    unsigned short type;
    unsigned short _class;
    unsigned int ttl;
    unsigned short data_len;
};
#pragma pack(pop)

struct RES_RECORD {
    unsigned char* name;
    struct R_DATA* resource;
    unsigned char* rdata;
};

struct QUERY {
    unsigned char* name;
    struct QUESTION* ques;
};

std::map<std::string, std::string> dnsRecords = {
    {"example.com.", "1.2.3.4"},  
    {"test.com.", "5.6.7.8"},
    {"localhost.", "127.0.0.1"}
};

std::string DNSNameToString(unsigned char* reader, unsigned char* buffer, int* count) {
    std::string name;
    unsigned int p = 0, jumped = 0, offset;
    *count = 1;

    while (*reader != 0) {
        if (*reader >= 192) { 
            offset = (*reader) * 256 + *(reader + 1) - 49152; 
            reader = buffer + offset - 1;
            jumped = 1;
        } else {
            name.push_back(*reader);
        }
        reader++;

        if (!jumped) (*count)++;
    }

    if (jumped) (*count)++;

    for (unsigned int i = 0; i < name.length(); i++) {
        unsigned int len = name[i];
        for (unsigned int j = 0; j < len; j++) {
            name[i] = name[i + 1];
            i++;
        }
        name[i] = '.';
    }
    name.pop_back(); 

    return name;
}

void StringToDNSName(const std::string& domain, unsigned char* dnsName) {
    std::string tmp = domain;
    if (tmp.back() != '.') tmp += '.';

    size_t pos = 0;
    size_t dotPos;
    int i = 0;

    while ((dotPos = tmp.find('.', pos)) != std::string::npos) {
        size_t len = dotPos - pos;
        dnsName[i++] = (unsigned char)len;
        memcpy(dnsName + i, tmp.c_str() + pos, len);
        i += len;
        pos = dotPos + 1;
    }
    dnsName[i] = 0; 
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

        DNS_HEADER* dnsHeader = (DNS_HEADER*)buffer;

        if (dnsHeader->qr) {
            std::cerr << "Received DNS response instead of query" << std::endl;
            continue;
        }

        if (ntohs(dnsHeader->qdcount) != 1) {
            std::cerr << "Received query with " << ntohs(dnsHeader->qdcount) << " questions" << std::endl;
            continue;
        }

        unsigned char* qname = (unsigned char*)&buffer[sizeof(DNS_HEADER)];
        int qnameLen;

        std::string domain = DNSNameToString(qname, (unsigned char*)buffer, &qnameLen);

        QUESTION* qinfo = (QUESTION*)&buffer[sizeof(DNS_HEADER) + qnameLen];

        if (ntohs(qinfo->qtype) != 1 && ntohs(qinfo->qtype) != 28) { 
            std::cerr << "Received query for unsupported record type: " << ntohs(qinfo->qtype) << std::endl;
            unsigned char response[512] = {0};
            DNS_HEADER* dnsHeaderResponse = (DNS_HEADER*)response;
            memcpy(response, buffer, sizeof(DNS_HEADER) + qnameLen + sizeof(QUESTION));
            dnsHeaderResponse->id = dnsHeader->id;
            dnsHeaderResponse->qr = 1;
            dnsHeaderResponse->opcode = 0;
            dnsHeaderResponse->aa = 1;
            dnsHeaderResponse->tc = 0;
            dnsHeaderResponse->rd = 0;
            dnsHeaderResponse->ra = 0;
            dnsHeaderResponse->z = 0;
            dnsHeaderResponse->rcode = 4;
            dnsHeaderResponse->qdcount = htons(1);
            dnsHeaderResponse->ancount = htons(0);
            dnsHeaderResponse->nscount = 0;
            dnsHeaderResponse->arcount = 0;
            int responseLen = sizeof(DNS_HEADER) + qnameLen + sizeof(QUESTION);
            #ifdef _WIN32
                sendto(udpSocket, (const char*)response, responseLen, 0, (SOCKADDR*)&clientAddress, clientAddrLen);
            #else
                sendto(udpSocket, response, responseLen, 0, reinterpret_cast<struct sockaddr*>(&clientAddress), clientAddrLen);
            #endif
            continue;
        }

        std::cout << "Query for: " << domain << " (A record)" << std::endl;

        unsigned char response[512] = {0};
        DNS_HEADER* dnsHeaderResponse = (DNS_HEADER*)response;

        dnsHeaderResponse->id = dnsHeader->id;

        dnsHeaderResponse->qr = 1;     
        dnsHeaderResponse->opcode = 0; 
        dnsHeaderResponse->aa = 1;     
        dnsHeaderResponse->tc = 0;     
        dnsHeaderResponse->rd = 0;     
        dnsHeaderResponse->ra = 0;     
        dnsHeaderResponse->z = 0;
        dnsHeaderResponse->rcode = 0;  

        dnsHeaderResponse->qdcount = htons(1); 
        dnsHeaderResponse->ancount = htons(1); 

        memcpy(response + sizeof(DNS_HEADER), buffer + sizeof(DNS_HEADER), qnameLen + sizeof(QUESTION));

        unsigned char* answer = response + sizeof(DNS_HEADER) + qnameLen + sizeof(QUESTION);

        auto it = dnsRecords.find(domain);
        if (it == dnsRecords.end()) {
            std::cerr << "No record found for: " << domain << std::endl;
            dnsHeaderResponse->rcode = 3; 
            dnsHeaderResponse->ancount = htons(0); 

            #ifdef _WIN32
                sendto(udpSocket, (const char*)response, sizeof(DNS_HEADER) + qnameLen + sizeof(QUESTION), 0, 
                      (SOCKADDR*)&clientAddress, clientAddrLen);
            #else
                sendto(udpSocket, response, sizeof(DNS_HEADER) + qnameLen + sizeof(QUESTION), 0, 
                      reinterpret_cast<struct sockaddr*>(&clientAddress), clientAddrLen);
            #endif
            continue;
        }

        *answer = 0xC0;
        *(answer + 1) = 0x0C; 

        R_DATA* resource = (R_DATA*)(answer + 2);
        resource->type = htons(1);     
        resource->_class = htons(1);   
        resource->ttl = htonl(60);    
        resource->data_len = htons(4); 

        unsigned char* rdata = answer + 2 + sizeof(R_DATA);
        std::string ip = it->second;
        struct in_addr addr;
        inet_pton(AF_INET, ip.c_str(), &addr);
        memcpy(rdata, &addr.s_addr, 4);

        int responseLen = sizeof(DNS_HEADER) + qnameLen + sizeof(QUESTION) + 2 + sizeof(R_DATA) + 4;

        #ifdef _WIN32
            if (sendto(udpSocket, (const char*)response, responseLen, 0, 
                      (SOCKADDR*)&clientAddress, clientAddrLen) == SOCKET_ERROR) {
        #else
            if (sendto(udpSocket, response, responseLen, 0, 
                      reinterpret_cast<struct sockaddr*>(&clientAddress), clientAddrLen) == -1) {
        #endif
            perror("Failed to send response");
        } else {
            std::cout << "Responded to " << domain << " with " << ip << std::endl;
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