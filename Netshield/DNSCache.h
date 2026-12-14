
#ifndef DNS_CACHE_H
#define DNS_CACHE_H

#include <Arduino.h>

#define DNS_CACHE_SIZE 20
#define DNS_MAX_PACKET_SIZE 1500

struct DNSCacheEntry {
  bool valid;
  char domain[254];
  uint16_t queryType;

  byte response[DNS_MAX_PACKET_SIZE];
  uint16_t responseLength;

  unsigned long expiresAt;

  uint32_t originalTTL;
  uint16_t ttlOffset;
};

void initDNSCache();

bool getCachedResponse(
  const char* domain,
  uint16_t queryType,
  byte* response,
  uint16_t* responseLength
);

void addCachedResponse(
  const char* domain,
  uint16_t queryType,
  byte* response,
  uint16_t responseLength
);

#endif
