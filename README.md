# Lightweight C++ UDP DNS Server

A fast, cross-platform, lightweight DNS (Domain Name System) server written in standard C++17. It listens on UDP Port 53, decodes binary DNS queries following RFC 1035 wire specifications, and returns IPv4 (`A`) and IPv6 (`AAAA`) responses.

---

## Features

- **Cross-Platform**: Supports Linux/POSIX Sockets and Windows Winsock2 (`ws2_32`).
- **IPv4 (A) & IPv6 (AAAA) Support**: Native resolution for standard Type `A` (4-byte IPv4) and Type `AAAA` (16-byte IPv6) DNS queries.
- **Robust Binary Packet Parsing**: Complete bounds checking on raw incoming network buffers to safeguard against out-of-bounds reads and malformed packet crashes.
- **Anti-DoS Protection**: Max jump recursion limit (`MAX_JUMPS = 5`) for DNS compression pointers to prevent infinite loop attacks caused by circular compression pointers.
- **RFC Standard Response Codes**:
  - `NOERROR` (0): Successful resolution or NODATA empty response.
  - `NXDOMAIN` (3): Domain not found in database.
  - `NOTIMP` (4): Unsupported record types (e.g. MX, TXT).

---

## Pre-configured DNS Records

The server comes pre-populated with sample in-memory records:

| Domain | IPv4 Address (`A`) | IPv6 Address (`AAAA`) |
| :--- | :--- | :--- |
| `example.com` | `1.2.3.4` | `2001:db8::1` |
| `test.com` | `5.6.7.8` | `2001:db8::2` |
| `localhost` | `127.0.0.1` | `::1` |

---

## Build & Installation

### Requirements
- C++17 compatible compiler (`g++`, `clang++`, or MSVC)

### Compiling on Linux / macOS
```bash
g++ -std=c++17 -O2 -Wall -Wextra src/server.cpp -o server
```

### Compiling on Windows (MinGW / GCC)
```cmd
g++ -std=c++17 -O2 src/server.cpp -o server.exe -lws2_32
```

---

## Running the Server

> **Note**: Binding to port 53 (privileged port < 1024) on Linux requires elevated root privileges or the `CAP_NET_BIND_SERVICE` capability.

### Start the Server
```bash
sudo ./server
```

**Expected Output:**
```text
DNS Server started on port 53
```

---

## Testing with `dig` or `nslookup`

Open another terminal and send test queries using standard network diagnostic tools:

### 1. IPv4 Query (`Type A`)
```bash
dig @127.0.0.1 example.com A
```
**Output highlights:**
```text
;; ANSWER SECTION:
example.com.		60	IN	A	1.2.3.4
```

### 2. IPv6 Query (`Type AAAA`)
```bash
dig @127.0.0.1 example.com AAAA
```
**Output highlights:**
```text
;; ANSWER SECTION:
example.com.		60	IN	AAAA	2001:db8::1
```

### 3. Non-Existent Domain (`NXDOMAIN`)
```bash
dig @127.0.0.1 nonexistent.com A
```
**Output highlights:**
```text
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: ...
```

---

