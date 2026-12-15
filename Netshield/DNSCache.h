
#ifndef DNS_CACHE_H
#define DNS_CACHE_H

#include <Arduino.h>

#define DNS_CACHE_SIZE 20
#define DNS_MAX_PACKET_SIZE 1500
#define DNS_MAX_TTL_RECORDS 32

struct DNSCacheEntry {
  bool valid;

  char domain[254];
  uint16_t queryType;

  byte response[DNS_MAX_PACKET_SIZE];
  uint16_t responseLength;

  unsigned long expiresAt;
  unsigned long insertedAt;
  uint32_t minimumTTL;

  // Gestão individual dos TTL
  uint8_t ttlCount;
  uint16_t ttlOffsets[DNS_MAX_TTL_RECORDS];
  uint32_t originalTTLs[DNS_MAX_TTL_RECORDS];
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
