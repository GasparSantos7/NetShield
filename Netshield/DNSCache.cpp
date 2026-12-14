
#include "DNSCache.h"
#include <string.h>

// Cache DNS
static DNSCacheEntry cache[DNS_CACHE_SIZE];

// ==========================================
// DIAGNOSTICO
// ==========================================

static void cacheLog(const char* domain, const char* reason) {
  Serial.print("[DNS CACHE] ");
  Serial.print(domain);
  Serial.print(" -> ");
  Serial.println(reason);
}

// ==========================================
// COMPARACAO DE DOMINIOS
// ==========================================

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

// ==========================================
// INICIALIZAR CACHE
// ==========================================

void initDNSCache() {
  for (int i = 0; i < DNS_CACHE_SIZE; i++) {
    cache[i].valid = false;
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

// ==========================================
// ADICIONAR RESPOSTA AO CACHE
// ==========================================

void addCachedResponse(
  const char* domain,
  uint16_t queryType,
  byte* response,
  uint16_t responseLength
) {

  // Validar argumentos
  if (domain == nullptr || response == nullptr) {
    cacheLog("DESCONHECIDO", "REJEITADO: ARGUMENTO INVALIDO");
    return;
  }

  if (responseLength < 12) {
    cacheLog(domain, "REJEITADO: PACOTE DEMASIADO PEQUENO");
    return;
  }

  if (responseLength > DNS_MAX_PACKET_SIZE) {
    cacheLog(domain, "REJEITADO: PACOTE DEMASIADO GRANDE");
    return;
  }

  if (strlen(domain) >= sizeof(cache[0].domain)) {
    cacheLog(domain, "REJEITADO: DOMINIO DEMASIADO GRANDE");
    return;
  }

  // Verificar se e uma resposta DNS
  if ((response[2] & 0x80) == 0) {
    cacheLog(domain, "REJEITADO: NAO E UMA RESPOSTA DNS");
    return;
  }

  // Verificar truncagem
  if (response[2] & 0x02) {
    cacheLog(domain, "REJEITADO: RESPOSTA TRUNCADA");
    return;
  }

  // Verificar codigo de resposta
  uint8_t rcode = response[3] & 0x0F;

  if (rcode != 0) {
    cacheLog(domain, "REJEITADO: RCODE DIFERENTE DE NOERROR");
    return;
  }

  // Numero de perguntas
  uint16_t questionCount =
    ((uint16_t)response[4] << 8) | response[5];

  if (questionCount == 0) {
    cacheLog(domain, "REJEITADO: SEM PERGUNTAS DNS");
    return;
  }

  // Numero de respostas
  uint16_t answerCount =
    ((uint16_t)response[6] << 8) | response[7];

  if (answerCount == 0) {
    cacheLog(domain, "REJEITADO: SEM REGISTOS ANSWER");
    return;
  }

  int pos = 12;

  // ========================================
  // SALTAR PERGUNTAS DNS
  // ========================================

  for (int q = 0; q < questionCount; q++) {

    bool nameFinished = false;

    while (pos < responseLength) {

      byte label = response[pos++];

      if (label == 0) {
        nameFinished = true;
        break;
      }

      if ((label & 0xC0) == 0xC0) {

        if (pos >= responseLength) {
          cacheLog(domain, "REJEITADO: POINTER DNS INVALIDO");
          return;
        }

        pos++;
        nameFinished = true;
        break;
      }

      if (label > 63 || pos + label > responseLength) {
        cacheLog(domain, "REJEITADO: QUESTION MALFORMADA");
        return;
      }

      pos += label;
    }

    if (!nameFinished || pos + 4 > responseLength) {
      cacheLog(domain, "REJEITADO: QUESTION INCOMPLETA");
      return;
    }

    pos += 4; // QTYPE + QCLASS
  }

  // ========================================
  // ANALISAR REGISTOS ANSWER
  // ========================================

  uint32_t minTTL = 0xFFFFFFFF;

  for (int i = 0; i < answerCount; i++) {

    // Saltar NAME
    if (pos >= responseLength) {
      cacheLog(domain, "REJEITADO: ANSWER INCOMPLETA");
      return;
    }

    if ((response[pos] & 0xC0) == 0xC0) {

      if (pos + 2 > responseLength) {
        cacheLog(domain, "REJEITADO: POINTER ANSWER INVALIDO");
        return;
      }

      pos += 2;

    } else {

      bool nameFinished = false;

      while (pos < responseLength) {

        byte label = response[pos++];

        if (label == 0) {
          nameFinished = true;
          break;
        }

        if (label > 63 || pos + label > responseLength) {
          cacheLog(domain, "REJEITADO: NAME ANSWER MALFORMADO");
          return;
        }

        pos += label;
      }

      if (!nameFinished) {
        cacheLog(domain, "REJEITADO: NAME ANSWER INCOMPLETO");
        return;
      }
    }

    // TYPE + CLASS + TTL + RDLENGTH
    if (pos + 10 > responseLength) {
      cacheLog(domain, "REJEITADO: CABECALHO ANSWER INCOMPLETO");
      return;
    }

    pos += 4; // TYPE + CLASS

    uint32_t ttl =
      ((uint32_t)response[pos] << 24) |
      ((uint32_t)response[pos + 1] << 16) |
      ((uint32_t)response[pos + 2] << 8) |
      response[pos + 3];

    pos += 4;

    uint16_t dataLength =
      ((uint16_t)response[pos] << 8) |
      response[pos + 1];

    pos += 2;

    if (pos + dataLength > responseLength) {
      cacheLog(domain, "REJEITADO: RDATA INCOMPLETO");
      return;
    }

    if (ttl < minTTL) {
      minTTL = ttl;
    }

    pos += dataLength;
  }

  // ========================================
  // VALIDAR TTL
  // ========================================

  if (minTTL == 0 || minTTL == 0xFFFFFFFF) {
    cacheLog(domain, "REJEITADO: TTL INVALIDO OU ZERO");
    return;
  }

  unsigned long ttlMilliseconds =
    (unsigned long)minTTL * 1000UL;

  // Limite maximo de 24 horas
  if (ttlMilliseconds > 86400000UL) {
    ttlMilliseconds = 86400000UL;
  }

  // ========================================
  // ESCOLHER POSICAO NO CACHE
  // ========================================

  int selected = -1;

  for (int i = 0; i < DNS_CACHE_SIZE; i++) {

    if (!cache[i].valid) {
      selected = i;
      break;
    }
  }

  // Cache cheio: substituir entrada mais antiga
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
  // GUARDAR RESPOSTA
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

  cache[selected].expiresAt =
    millis() + ttlMilliseconds;

  cache[selected].valid = true;

  // ========================================
  // CONFIRMACAO
  // ========================================

  Serial.print("[DNS CACHE] ");
  Serial.print(domain);
  Serial.print(" -> ARMAZENADO | TTL: ");
  Serial.print(ttlMilliseconds / 1000UL);
  Serial.println(" segundos");
}
