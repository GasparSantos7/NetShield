# NetShield

**ESP32-based DNS Filtering and Network Protection**

NetShield is an ESP32-based DNS filtering project designed to provide an additional layer of protection for home networks.

The device acts as a DNS intermediary between network clients and an upstream DNS resolver. It inspects DNS queries, applies filtering rules, caches valid responses and forwards permitted requests to Cloudflare DNS.

The project is being developed as a cybersecurity learning project, with a focus on DNS protocols, network traffic handling, filtering mechanisms and defensive security.

## Features

### Implemented

- **DNS Request Processing** — Receives and parses DNS queries from network clients.
- **DNS Forwarding** — Forwards permitted queries to Cloudflare DNS (`1.1.1.1`).
- **Domain Filtering** — Supports blacklist and whitelist rules.
- **Whitelist Priority** — Whitelisted domains take precedence over blacklist rules.
- **DNS Caching** — Stores valid DNS responses and reuses them until their TTL expires.
- **Response Validation** — Checks DNS response structure, transaction IDs, questions, resource records and RDATA boundaries.
- **Automatic Wi-Fi Reconnection** — Uses the ESP32 Wi-Fi reconnection mechanism to recover from connection loss.
- **Serial Monitoring** — Displays DNS activity, filtering decisions, cache statistics and request results.

### Planned

- Categorized domain blocklists.
- Advertising and tracker blocking.
- Malware and phishing domain protection.
- Adult and inappropriate content filtering.
- Blocklist updates and management.

## Architecture


          Network Client
                 |
                 v
          NetShield (ESP32)
                 |
        +--------+--------+
        |                 |
        v                 v
   DNS Filtering      DNS Cache
        |                 |
        +--------+--------+
                 |
          DNS Forwarding
                 |
                 v
          Cloudflare DNS
             1.1.1.1
                 |
                 v
          DNS Response
                 |
                 v
       Validation and Cache
                 |
                 v
          Network Client


Blocked domains receive a locally generated NXDOMAIN response.

## Hardware

- ESP32 development board
- USB cable for programming and power
- Wi-Fi network

## Software and Technologies

- C++
- Arduino Framework
- ESP32
- DNS protocol
- UDP networking
- Cloudflare DNS

## Configuration

1. Install the Arduino IDE.
2. Install the ESP32 board support package.
3. Create a `secrets.h` file containing your Wi-Fi credentials:

```cpp
#ifndef SECRETS_H
#define SECRETS_H

#define WIFI_SSID "YOUR_WIFI_NAME"
#define WIFI_PASSWORD "YOUR_WIFI_PASSWORD"

#endif
```

4. Keep `secrets.h` private. It should not be committed to the repository.
5. Open the main NetShield sketch in Arduino IDE.
6. Select the appropriate ESP32 board and COM port.
7. Compile and upload the firmware.

## Current Limitations

NetShield is currently a development prototype.

The existing blacklist and whitelist contain test domains and are intended to validate the filtering engine. Real categorized blocklists have not yet been integrated.

The device has not yet been deployed as the default DNS resolver for an entire home network.

## Roadmap

| Version | Planned development |
|---|---|
| v1.0 | Core DNS engine, filtering, caching and response validation |
| v1.1 | Real categorized blocklists |
| v1.2 | Blocklist management and updates |
| v1.3 | Improved monitoring and statistics |
| v2.0 | Expanded network protection capabilities |

## Project Goals

The main goals of NetShield are to:

- Explore DNS protocol implementation and validation.
- Understand DNS forwarding and caching.
- Develop practical network-level filtering mechanisms.
- Experiment with defensive cybersecurity techniques.
- Build a lightweight network security appliance using an ESP32.

## Disclaimer

NetShield is an educational cybersecurity project and is not intended to replace a dedicated DNS security solution or enterprise-grade network protection system.

## Author

**Gaspar Santos**

Cybersecurity student interested in network security, defensive security and embedded systems.

---

*NetShield — Building a safer network, one DNS query at a time.*