
#include "DNSFilter.h"
#include <string.h>

// ===== BLACKLIST =====
const char* blacklist[] = {
  "ads.example.test",
  "tracker.example.test",
  "malware.example.test"
};

const int BLACKLIST_SIZE =
  sizeof(blacklist) / sizeof(blacklist[0]);

// ===== WHITELIST =====
const char* whitelist[] = {
  "safe.example.test"
};

const int WHITELIST_SIZE =
  sizeof(whitelist) / sizeof(whitelist[0]);

// Comparacao sem distinguir maiusculas/minusculas
bool equalsIgnoreCase(const char* a, const char* b) {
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

// Verifica dominio exato ou subdominio
bool matchesDomain(const char* domain, const char* rule) {
  size_t domainLen = strlen(domain);
  size_t ruleLen = strlen(rule);

  if (equalsIgnoreCase(domain, rule)) {
    return true;
  }

  if (domainLen <= ruleLen) {
    return false;
  }

  size_t offset = domainLen - ruleLen;

  if (domain[offset - 1] != '.') {
    return false;
  }

  return equalsIgnoreCase(domain + offset, rule);
}

// Decide se o dominio deve ser bloqueado
bool shouldBlockDomain(const char* domain) {

  // Whitelist tem prioridade
  for (int i = 0; i < WHITELIST_SIZE; i++) {
    if (matchesDomain(domain, whitelist[i])) {
      return false;
    }
  }

  // Consultar blacklist
  for (int i = 0; i < BLACKLIST_SIZE; i++) {
    if (matchesDomain(domain, blacklist[i])) {
      return true;
    }
  }

  return false;
}
