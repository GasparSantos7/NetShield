
#include "DNSCache.h"
#include <string.h>

static DNSCacheEntry cache[DNS_CACHE_SIZE];

static bool equalsIgnoreCase(
  const char* a,
  const char* b
) {
  while (*a && *b) {
    char ca = *a;
    char cb = *b;

    if (ca >= 'A' && ca <= 'Z') ca += 32;
    if (cb >= 'A' && cb <= 'Z') cb += 32;

    if (ca != cb) return false;

    a++;
    b++;
  }

  return *a == '\0' && *b == '\0';
}

void initDNSCache() {
  for (int i = 0; i < DNS_CACHE_SIZE; i++) {
    cache[i].valid = false;
  }
}

bool getCachedResponse(
  const char* domain,
  uint16_t queryType,
  byte* response,
  uint16_t* responseLength
) {
  unsigned long now = millis();

  for (int i = 0; i < DNS_CACHE_SIZE; i++) {

    if (!cache[i].valid) continue;

    if ((long)(cache[i].expiresAt - now) <= 0) {
      cache[i].valid = false;
      continue;
    }

    if (
      cache[i].queryType == queryType &&
      equalsIgnoreCase(cache[i].domain, domain)
    ) {
      memcpy(
        response,
        cache[i].response,
        cache[i].responseLength
      );

      *responseLength = cache[i].responseLength;

      return true;
    }
  }

  return false;
}

void addCachedResponse(
  const char* domain,
  uint16_t queryType,
  byte* response,
  uint16_t responseLength
) {
  if (
    responseLength < 12 ||
    responseLength > DNS_MAX_PACKET_SIZE ||
    strlen(domain) >= sizeof(cache[0].domain)
  ) {
    return;
  }

  // Não guardar respostas truncadas ou sem resposta
  if (
    (response[2] & 0x02) ||
    ((response[6] << 8) | response[7]) == 0
  ) {
    return;
  }

  // Só guardar respostas NOERROR
  uint8_t rcode = response[3] & 0x0F;

  if (rcode != 0) return;

  // Procurar TTL mínimo dos registos da secção Answer
  uint16_t answerCount =
    (response[6] << 8) | response[7];

  int pos = 12;

  // Saltar a pergunta DNS
  uint16_t questionCount =
    (response[4] << 8) | response[5];

  for (int q = 0; q < questionCount; q++) {
    while (pos < responseLength) {
      byte label = response[pos++];

      if (label == 0) break;

      if ((label & 0xC0) == 0xC0) {
        pos++;
        break;
      }

      if (label > 63 || pos + label > responseLength) return;

      pos += label;
    }

    if (pos + 4 > responseLength) return;

    pos += 4;
  }

  uint32_t minTTL = 0xFFFFFFFF;

  for (int i = 0; i < answerCount; i++) {

    // Saltar NAME
    if (pos >= responseLength) return;

    if ((response[pos] & 0xC0) == 0xC0) {
      pos += 2;
    } else {
      while (pos < responseLength) {
        byte label = response[pos++];

        if (label == 0) break;

        if (label > 63 || pos + label > responseLength) return;

        pos += label;
      }
    }

    if (pos + 10 > responseLength) return;

    pos += 4; // TYPE + CLASS

    uint32_t ttl =
      ((uint32_t)response[pos] << 24) |
      ((uint32_t)response[pos + 1] << 16) |
      ((uint32_t)response[pos + 2] << 8) |
      response[pos + 3];

    pos += 4;

    uint16_t dataLength =
      (response[pos] << 8) | response[pos + 1];

    pos += 2;

    if (pos + dataLength > responseLength) return;

    if (ttl < minTTL) minTTL = ttl;

    pos += dataLength;
  }

  if (minTTL == 0 || minTTL == 0xFFFFFFFF) return;

  unsigned long ttlMilliseconds =
    (unsigned long)minTTL * 1000UL;

  // Limite máximo de 24 horas
  if (ttlMilliseconds > 86400000UL) {
    ttlMilliseconds = 86400000UL;
  }

  int selected = -1;

  for (int i = 0; i < DNS_CACHE_SIZE; i++) {
    if (!cache[i].valid) {
      selected = i;
      break;
    }
  }

  // Se estiver cheia, substituir a entrada mais antiga
  if (selected == -1) {
    selected = 0;

    for (int i = 1; i < DNS_CACHE_SIZE; i++) {
      if ((long)(cache[i].expiresAt - cache[selected].expiresAt) < 0) {
        selected = i;
      }
    }
  }

  cache[selected].valid = false;

  strncpy(
    cache[selected].domain,
    domain,
    sizeof(cache[selected].domain) - 1
  );

  cache[selected].domain[
    sizeof(cache[selected].domain) - 1
  ] = '\0';

  cache[selected].queryType = queryType;

  memcpy(
    cache[selected].response,
    response,
    responseLength
  );

  cache[selected].responseLength = responseLength;
  cache[selected].expiresAt = millis() + ttlMilliseconds;

  cache[selected].valid = true;
}
