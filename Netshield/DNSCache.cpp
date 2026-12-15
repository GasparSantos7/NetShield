
#include "DNSCache.h"
#include <string.h>

static DNSCacheEntry cache[DNS_CACHE_SIZE];

// ==========================================
// UTILITARIOS
// ==========================================

static bool equalsIgnoreCase(const char* a, const char* b) {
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

static uint16_t readUint16(const byte* data, uint16_t pos) {
  return ((uint16_t)data[pos] << 8) | data[pos + 1];
}

static uint32_t readUint32(const byte* data, uint16_t pos) {
  return
    ((uint32_t)data[pos] << 24) |
    ((uint32_t)data[pos + 1] << 16) |
    ((uint32_t)data[pos + 2] << 8) |
    data[pos + 3];
}

static void writeUint32(byte* data, uint16_t pos, uint32_t value) {
  data[pos]     = (value >> 24) & 0xFF;
  data[pos + 1] = (value >> 16) & 0xFF;
  data[pos + 2] = (value >> 8) & 0xFF;
  data[pos + 3] = value & 0xFF;
}

// Salta um nome DNS, incluindo nomes comprimidos.
static bool skipDNSName(
  const byte* packet,
  uint16_t packetLength,
  uint16_t* position
) {
  while (*position < packetLength) {
    byte label = packet[(*position)++];

    if (label == 0) return true;

    if ((label & 0xC0) == 0xC0) {
      if (*position >= packetLength) return false;

      uint16_t pointer =
        ((uint16_t)(label & 0x3F) << 8) |
        packet[*position];

      (*position)++;

      return pointer < packetLength;
    }

    if ((label & 0xC0) != 0 || label > 63) {
      return false;
    }

    if (*position + label > packetLength) {
      return false;
    }

    *position += label;
  }

  return false;
}

// ==========================================
// INICIALIZACAO
// ==========================================

void initDNSCache() {
  for (int i = 0; i < DNS_CACHE_SIZE; i++) {
    cache[i].valid = false;
    cache[i].ttlCount = 0;
  }

  Serial.println("[DNS CACHE] Inicializado");
}

// ==========================================
// CONSULTAR CACHE
// ==========================================

bool getCachedResponse(
  const char* domain,
  uint16_t queryType,
  byte* response,
  uint16_t* responseLength
) {
  if (
    domain == nullptr ||
    response == nullptr ||
    responseLength == nullptr
  ) {
    return false;
  }

  unsigned long now = millis();

  for (int i = 0; i < DNS_CACHE_SIZE; i++) {
    if (!cache[i].valid) continue;

    unsigned long elapsed =
      now - (cache[i].expiresAt - cache[i].originalTTLs[0] * 1000UL);

    // A expiracao global e verificada separadamente.
    if ((long)(cache[i].expiresAt - now) <= 0) {
      cache[i].valid = false;
      continue;
    }

    if (
      cache[i].queryType != queryType ||
      !equalsIgnoreCase(cache[i].domain, domain)
    ) {
      continue;
    }

    // Copiar resposta original
    memcpy(
      response,
      cache[i].response,
      cache[i].responseLength
    );

    uint32_t elapsedSeconds = elapsed / 1000UL;

    // Atualizar TTL de cada registo
    for (int j = 0; j < cache[i].ttlCount; j++) {
      uint32_t originalTTL = cache[i].originalTTLs[j];

      uint32_t remainingTTL =
        originalTTL > elapsedSeconds
          ? originalTTL - elapsedSeconds
          : 0;

      if (remainingTTL == 0) {
        cache[i].valid = false;
        return false;
      }

      writeUint32(
        response,
        cache[i].ttlOffsets[j],
        remainingTTL
      );
    }

    *responseLength = cache[i].responseLength;

    Serial.print("[DNS CACHE] HIT: ");
    Serial.print(domain);
    Serial.print(" | Registos: ");
    Serial.print(cache[i].ttlCount);
    Serial.print(" | TTL restante minimo: ");
    Serial.print(
      (cache[i].expiresAt - now) / 1000UL
    );
    Serial.println(" segundos");

    return true;
  }

  return false;
}

// ==========================================
// ADICIONAR AO CACHE
// ==========================================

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

  // QR = 1: resposta DNS
  if ((response[2] & 0x80) == 0) return;

  // TC = 1: resposta truncada
  if ((response[2] & 0x02) != 0) return;

  // Apenas NOERROR
  if ((response[3] & 0x0F) != 0) return;

  uint16_t questionCount = readUint16(response, 4);
  uint16_t answerCount = readUint16(response, 6);
  uint16_t authorityCount = readUint16(response, 8);
  uint16_t additionalCount = readUint16(response, 10);

  if (questionCount != 1 || answerCount == 0) return;

  uint16_t pos = 12;

  // ========================================
  // ANALISAR QUESTION
  // ========================================

  if (!skipDNSName(response, responseLength, &pos)) return;

  if (pos + 4 > responseLength) return;

  uint16_t responseQueryType = readUint16(response, pos);
  uint16_t responseQueryClass = readUint16(response, pos + 2);

  if (
    responseQueryType != queryType ||
    responseQueryClass != 1
  ) {
    return;
  }

  pos += 4;

  // ========================================
  // ANALISAR TODOS OS REGISTOS
  // ========================================

  uint16_t totalRecords =
    answerCount + authorityCount + additionalCount;

  uint16_t ttlOffsets[DNS_MAX_TTL_RECORDS];
  uint32_t originalTTLs[DNS_MAX_TTL_RECORDS];

  uint8_t ttlCount = 0;
  uint32_t minTTL = 0xFFFFFFFF;

  for (uint16_t i = 0; i < totalRecords; i++) {

    // NAME
    if (!skipDNSName(response, responseLength, &pos)) {
      return;
    }

    if (pos + 10 > responseLength) return;

    uint16_t recordType = readUint16(response, pos);
    uint16_t recordClass = readUint16(response, pos + 2);

    uint16_t ttlPosition = pos + 4;
    uint32_t ttl = readUint32(response, ttlPosition);

    uint16_t dataLength = readUint16(response, pos + 8);

    pos += 10;

    if (pos + dataLength > responseLength) return;

    // OPT (EDNS) nao tem um TTL convencional.
    if (recordType != 41 && recordClass == 1) {

      if (ttlCount >= DNS_MAX_TTL_RECORDS) {
        Serial.println("[DNS CACHE] REJEITADO: LIMITE DE TTL");
        return;
      }

      if (ttl == 0) {
        Serial.println("[DNS CACHE] REJEITADO: TTL ZERO");
        return;
      }

      ttlOffsets[ttlCount] = ttlPosition;
      originalTTLs[ttlCount] = ttl;

      ttlCount++;

      if (ttl < minTTL) {
        minTTL = ttl;
      }
    }

    pos += dataLength;
  }

  if (ttlCount == 0 || minTTL == 0xFFFFFFFF) return;

  // Limite maximo de 24 horas
  if (minTTL > 86400UL) minTTL = 86400UL;

  unsigned long ttlMilliseconds =
    (unsigned long)minTTL * 1000UL;

  // ========================================
  // ESCOLHER ENTRADA
  // ========================================

  int selected = -1;
  unsigned long now = millis();

  for (int i = 0; i < DNS_CACHE_SIZE; i++) {
    if (
      !cache[i].valid ||
      (long)(cache[i].expiresAt - now) <= 0
    ) {
      selected = i;
      break;
    }
  }

  // Substituir entrada com expiracao mais proxima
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

  // ========================================
  // GUARDAR ENTRADA
  // ========================================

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

  cache[selected].ttlCount = ttlCount;

  for (int i = 0; i < ttlCount; i++) {
    cache[selected].ttlOffsets[i] = ttlOffsets[i];
    cache[selected].originalTTLs[i] = originalTTLs[i];
  }

  cache[selected].expiresAt = now + ttlMilliseconds;

  cache[selected].valid = true;

  Serial.print("[DNS CACHE] ARMAZENADO: ");
  Serial.print(domain);
  Serial.print(" | Registos TTL: ");
  Serial.print(ttlCount);
  Serial.print(" | TTL minimo: ");
  Serial.print(minTTL);
  Serial.println(" segundos");
}
