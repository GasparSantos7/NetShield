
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

static uint32_t readUint32(
  const byte* data,
  uint16_t offset
) {
  return
    ((uint32_t)data[offset] << 24) |
    ((uint32_t)data[offset + 1] << 16) |
    ((uint32_t)data[offset + 2] << 8) |
    data[offset + 3];
}

static void writeUint32(
  byte* data,
  uint16_t offset,
  uint32_t value
) {
  data[offset]     = (value >> 24) & 0xFF;
  data[offset + 1] = (value >> 16) & 0xFF;
  data[offset + 2] = (value >> 8) & 0xFF;
  data[offset + 3] = value & 0xFF;
}

void initDNSCache() {
  for (int i = 0; i < DNS_CACHE_SIZE; i++) {
    cache[i].valid = false;
  }

  Serial.println("[DNS CACHE] Inicializado");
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
      unsigned long remainingMilliseconds =
        cache[i].expiresAt - now;

      uint32_t remainingTTL =
        (remainingMilliseconds + 999UL) / 1000UL;

      if (remainingTTL > cache[i].originalTTL) {
        remainingTTL = cache[i].originalTTL;
      }

      memcpy(
        response,
        cache[i].response,
        cache[i].responseLength
      );

      // Atualizar TTL no pacote DNS devolvido
      writeUint32(
        response,
        cache[i].ttlOffset,
        remainingTTL
      );

      *responseLength = cache[i].responseLength;

      Serial.print("[DNS CACHE] HIT: ");
      Serial.print(domain);
      Serial.print(" | TTL restante: ");
      Serial.print(remainingTTL);
      Serial.println(" segundos");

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
    domain == nullptr ||
    response == nullptr ||
    responseLength < 12 ||
    responseLength > DNS_MAX_PACKET_SIZE ||
    strlen(domain) >= sizeof(cache[0].domain)
  ) {
    return;
  }

  // Apenas respostas DNS NOERROR, sem truncagem
  if (
    (response[2] & 0x80) == 0 ||
    (response[2] & 0x02) != 0 ||
    (response[3] & 0x0F) != 0
  ) {
    return;
  }

  uint16_t questionCount =
    ((uint16_t)response[4] << 8) | response[5];

  uint16_t answerCount =
    ((uint16_t)response[6] << 8) | response[7];

  if (questionCount != 1 || answerCount == 0) {
    return;
  }

  int pos = 12;

  // Saltar pergunta
  while (pos < responseLength) {
    byte label = response[pos++];

    if (label == 0) break;

    if ((label & 0xC0) == 0xC0) {
      if (pos >= responseLength) return;
      pos++;
      break;
    }

    if (label > 63 || pos + label > responseLength) {
      return;
    }

    pos += label;
  }

  if (pos + 4 > responseLength) return;

  uint16_t responseQueryType =
    ((uint16_t)response[pos] << 8) | response[pos + 1];

  pos += 4;

  if (responseQueryType != queryType) return;

  uint32_t minTTL = 0xFFFFFFFF;
  uint16_t selectedTTLPosition = 0;

  // Analisar todos os registos Answer
  for (int i = 0; i < answerCount; i++) {

    // NAME
    if (pos >= responseLength) return;

    if ((response[pos] & 0xC0) == 0xC0) {
      if (pos + 2 > responseLength) return;
      pos += 2;
    } else {

      bool finished = false;

      while (pos < responseLength) {
        byte label = response[pos++];

        if (label == 0) {
          finished = true;
          break;
        }

        if (label > 63 || pos + label > responseLength) {
          return;
        }

        pos += label;
      }

      if (!finished) return;
    }

    if (pos + 10 > responseLength) return;

    uint16_t recordType =
      ((uint16_t)response[pos] << 8) | response[pos + 1];

    uint16_t recordClass =
      ((uint16_t)response[pos + 2] << 8) | response[pos + 3];

    uint32_t ttlPosition = pos + 4;

    uint32_t ttl = readUint32(response, ttlPosition);

    uint16_t dataLength =
      ((uint16_t)response[pos + 8] << 8) |
      response[pos + 9];

    pos += 10;

    if (pos + dataLength > responseLength) return;

    if (recordClass == 1) {

      if (ttl < minTTL) {
        minTTL = ttl;
        selectedTTLPosition = ttlPosition;
      }
    }

    // Evitar guardar respostas com tipos diferentes
    // do pedido, exceto CNAME.
    if (recordType != queryType && recordType != 5) {
      return;
    }

    pos += dataLength;
  }

  if (
    minTTL == 0 ||
    minTTL == 0xFFFFFFFF ||
    selectedTTLPosition > responseLength - 4
  ) {
    return;
  }

  unsigned long ttlMilliseconds =
    (unsigned long)minTTL * 1000UL;

  if (ttlMilliseconds > 86400000UL) {
    ttlMilliseconds = 86400000UL;
  }

  int selected = -1;

  for (int i = 0; i < DNS_CACHE_SIZE; i++) {
    if (
      !cache[i].valid ||
      (long)(cache[i].expiresAt - millis()) <= 0
    ) {
      selected = i;
      break;
    }
  }

  if (selected == -1) {
    selected = 0;

    for (int i = 1; i < DNS_CACHE_SIZE; i++) {
      if (
        (long)(cache[i].expiresAt -
        cache[selected].expiresAt) < 0
      ) {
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
  cache[selected].originalTTL = minTTL;
  cache[selected].ttlOffset = selectedTTLPosition;
  cache[selected].expiresAt = millis() + ttlMilliseconds;

  cache[selected].valid = true;

  Serial.print("[DNS CACHE] ARMAZENADO: ");
  Serial.print(domain);
  Serial.print(" | TTL original: ");
  Serial.print(minTTL);
  Serial.println(" segundos");
}
