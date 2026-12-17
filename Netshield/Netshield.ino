
#include <WiFi.h>
#include <WiFiUdp.h>
#include <string.h>
#include <HTTPClient.h>

#include "secrets.h"
#include "DNSFilter.h"
#include "DNSCache.h"

// ===== CONFIGURACAO DNS =====

IPAddress DNS_UPSTREAM(1, 1, 1, 1);


const int API_PORT = 8000;
const char* API_ENDPOINT = "/api/stats";


const uint16_t DNS_PORT = 53;

WiFiUDP dnsUDP;
WiFiUDP upstreamUDP;

byte dnsBuffer[1500];
byte responseBuffer[1500];

// ===== CONFIGURACAO UPSTREAM =====

const unsigned long DNS_TIMEOUT = 2500;
const unsigned long WIFI_RECONNECT_INTERVAL = 5000;

unsigned long lastWiFiReconnectAttempt = 0;

// ===== ESTATISTICAS =====

unsigned long totalQueries = 0;
unsigned long successfulQueries = 0;
unsigned long failedQueries = 0;
unsigned long blockedQueries = 0;

unsigned long cacheHits = 0;
unsigned long cacheMisses = 0;

// ===== ESTATISTICAS API =====

unsigned long lastSentTotalQueries = 0;
unsigned long lastSentBlockedQueries = 0;
unsigned long lastSentCacheHits = 0;
unsigned long lastSentCacheMisses = 0;

const unsigned long API_INTERVAL = 60000;

// ===== TIPOS DNS =====

const char* getDnsType(uint16_t type) {
  switch (type) {
    case 1:  return "A";
    case 2:  return "NS";
    case 5:  return "CNAME";
    case 6:  return "SOA";
    case 12: return "PTR";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    case 255: return "ANY";
    default: return "OUTRO";
  }
}

// ===== PARSER DNS =====

bool parseDNSQuery(
  byte* packet,
  int length,
  char* domain,
  size_t domainSize,
  uint16_t* queryType,
  int* questionEnd
) {
  if (
    packet == NULL ||
    domain == NULL ||
    queryType == NULL ||
    questionEnd == NULL ||
    length < 17 ||
    domainSize < 2
  ) {
    return false;
  }

  // Confirmar que e um pedido DNS
  if (packet[2] & 0x80) return false;

  // Apenas um pedido DNS
  uint16_t questionCount =
    ((uint16_t)packet[4] << 8) | packet[5];

  if (questionCount != 1) return false;

  int pos = 12;
  size_t domainLength = 0;
  int expandedLength = 1;
  bool nameTerminated = false;

  while (pos < length) {

    byte labelLength = packet[pos++];

    if (labelLength == 0) {
      nameTerminated = true;
      break;
    }

    // Rejeitar compression pointers
    if ((labelLength & 0xC0) != 0) {
      return false;
    }

    if (
      labelLength > 63 ||
      pos + labelLength > length
    ) {
      return false;
    }

    expandedLength += 1 + labelLength;

    if (expandedLength > 255) {
      return false;
    }

    if (domainLength > 0) {
      if (domainLength + 1 >= domainSize) {
        return false;
      }

      domain[domainLength++] = '.';
    }

    if (domainLength + labelLength >= domainSize) {
      return false;
    }

    for (int i = 0; i < labelLength; i++) {
      domain[domainLength++] = (char)packet[pos++];
    }
  }

  if (!nameTerminated || domainLength == 0) {
    return false;
  }

  domain[domainLength] = '\0';

  if (pos + 4 > length) {
    return false;
  }

  *queryType =
    ((uint16_t)packet[pos] << 8) |
    packet[pos + 1];

  uint16_t queryClass =
    ((uint16_t)packet[pos + 2] << 8) |
    packet[pos + 3];

  // Apenas classe IN
  if (queryClass != 1) {
    return false;
  }

  *questionEnd = pos + 4;

  return true;
}

// ===== RESPOSTA NXDOMAIN =====

bool sendNXDOMAIN(
  IPAddress clientIP,
  uint16_t clientPort,
  byte* query,
  int questionEnd
) {
  byte response[1500];

  if (
    questionEnd < 17 ||
    questionEnd > sizeof(response)
  ) {
    return false;
  }

  memcpy(response, query, questionEnd);

  uint16_t queryFlags =
    ((uint16_t)query[2] << 8) | query[3];

  uint16_t responseFlags =
    0x8000 |
    (queryFlags & 0x7900) |
    0x0080 |
    0x0003;

  response[2] = responseFlags >> 8;
  response[3] = responseFlags & 0xFF;

  // Limpar contadores de respostas
  response[6] = 0;
  response[7] = 0;
  response[8] = 0;
  response[9] = 0;
  response[10] = 0;
  response[11] = 0;

  if (!dnsUDP.beginPacket(clientIP, clientPort)) {
    return false;
  }

  dnsUDP.write(response, questionEnd);

  return dnsUDP.endPacket() == 1;
}

// ===== PERCORRER NOME DNS =====

bool skipDNSName(
  byte* packet,
  int packetLength,
  int* position
) {
  int pos = *position;
  int nextPosition = -1;

  int expandedLength = 1;
  int steps = 0;

  while (true) {

    if (pos < 0 || pos >= packetLength) {
      return false;
    }

    if (++steps > 128) {
      return false;
    }

    byte labelLength = packet[pos];

    // Fim do nome
    if (labelLength == 0) {

      if (nextPosition == -1) {
        nextPosition = pos + 1;
      }

      *position = nextPosition;

      return true;
    }

    // Compression pointer
    if ((labelLength & 0xC0) == 0xC0) {

      if (pos + 1 >= packetLength) {
        return false;
      }

      uint16_t pointer =
        ((labelLength & 0x3F) << 8) |
        packet[pos + 1];

      // Ponteiro para posicao anterior
      if (
        pointer < 12 ||
        pointer >= pos ||
        pointer >= packetLength
      ) {
        return false;
      }

      if (nextPosition == -1) {
        nextPosition = pos + 2;
      }

      pos = pointer;

      continue;
    }

    // Bits superiores invalidos
    if (labelLength & 0xC0) {
      return false;
    }

    if (labelLength > 63) {
      return false;
    }

    if (pos + 1 + labelLength > packetLength) {
      return false;
    }

    expandedLength += 1 + labelLength;

    if (expandedLength > 255) {
      return false;
    }

    pos += 1 + labelLength;
  }
}

// ===== VALIDAR CONTEUDO RDATA =====

bool validateDNSRData(
  byte* packet,
  int packetLength,
  uint16_t recordType,
  int dataStart,
  uint16_t dataLength
) {
  if (
    packet == NULL ||
    dataStart < 0 ||
    dataStart > packetLength ||
    dataLength > packetLength - dataStart
  ) {
    return false;
  }

  int dataEnd = dataStart + dataLength;
  int pos = dataStart;

  switch (recordType) {

    // A - IPv4: 4 bytes
    case 1:
      return dataLength == 4;

    // AAAA - IPv6: 16 bytes
    case 28:
      return dataLength == 16;

    // NS, CNAME e PTR - nome DNS
    case 2:
    case 5:
    case 12:

      if (!skipDNSName(packet, dataEnd, &pos)) {
        return false;
      }

      return pos == dataEnd;

    // MX - Preference + Exchange
    case 15:

      if (dataLength < 3) return false;

      pos += 2;

      if (!skipDNSName(packet, dataEnd, &pos)) {
        return false;
      }

      return pos == dataEnd;

    // SOA - dois nomes + cinco campos de 32 bits
    case 6:

      if (!skipDNSName(packet, dataEnd, &pos)) {
        return false;
      }

      if (!skipDNSName(packet, dataEnd, &pos)) {
        return false;
      }

      return pos <= dataEnd && dataEnd - pos == 20;

    // TXT - sequencia de strings
    case 16:

      if (dataLength == 0) return false;

      while (pos < dataEnd) {

        byte stringLength = packet[pos++];

        if (stringLength > dataEnd - pos) {
          return false;
        }

        pos += stringLength;
      }

      return pos == dataEnd;

    // SRV - Priority + Weight + Port + Target
    case 33:

      if (dataLength < 7) return false;

      pos += 6;

      if (!skipDNSName(packet, dataEnd, &pos)) {
        return false;
      }

      return pos == dataEnd;

    // OPT - opcoes EDNS
    case 41:

      while (pos < dataEnd) {

        if (dataEnd - pos < 4) {
          return false;
        }

        uint16_t optionLength =
          ((uint16_t)packet[pos + 2] << 8) |
          packet[pos + 3];

        pos += 4;

        if (optionLength > dataEnd - pos) {
          return false;
        }

        pos += optionLength;
      }

      return pos == dataEnd;

    // Tipos ainda nao suportados:
    // validar apenas os limites gerais.
    default:
      return true;
  }
}

// ===== VALIDAR ESTRUTURA DOS REGISTOS DNS =====

bool validateDNSRecords(
  byte* response,
  int responseLength,
  int questionEnd
) {
  if (
    response == NULL ||
    responseLength < 12 ||
    questionEnd < 17 ||
    questionEnd > responseLength
  ) {
    return false;
  }

  uint16_t answerCount =
    ((uint16_t)response[6] << 8) | response[7];

  uint16_t authorityCount =
    ((uint16_t)response[8] << 8) | response[9];

  uint16_t additionalCount =
    ((uint16_t)response[10] << 8) | response[11];

  uint32_t totalRecords =
    (uint32_t)answerCount +
    (uint32_t)authorityCount +
    (uint32_t)additionalCount;

  int pos = questionEnd;

  // Cada RR ocupa no minimo 11 bytes
  if (
    totalRecords >
    (uint32_t)(responseLength - pos) / 11
  ) {
    return false;
  }

  // Percorrer todos os registos
  for (uint32_t i = 0; i < totalRecords; i++) {

    // Validar nome do registo
    if (!skipDNSName(response, responseLength, &pos)) {
      return false;
    }

    // TYPE + CLASS + TTL + RDLENGTH
    // Total: 10 bytes
    if (pos > responseLength - 10) {
      return false;
    }

    uint16_t recordType =
      ((uint16_t)response[pos] << 8) |
      response[pos + 1];

    uint16_t dataLength =
      ((uint16_t)response[pos + 8] << 8) |
      response[pos + 9];

    pos += 10;

    // Confirmar limites do RDATA
    if (dataLength > responseLength - pos) {
      return false;
    }

    // Validar conteudo do RDATA
    if (!validateDNSRData(
      response,
      responseLength,
      recordType,
      pos,
      dataLength
    )) {
      return false;
    }

    pos += dataLength;
  }

  // Nao aceitar bytes extra no final
  return pos == responseLength;
}

// ===== VALIDAR RESPOSTA DNS =====

bool validateDNSResponse(
  byte* query,
  int queryLength,
  byte* response,
  int responseLength,
  int questionEnd
) {
  if (
    query == NULL ||
    response == NULL ||
    queryLength < 12 ||
    responseLength < 12
  ) {
    return false;
  }

  if (
    questionEnd < 17 ||
    questionEnd > queryLength ||
    questionEnd > responseLength
  ) {
    return false;
  }

  // O pedido original nao pode ser uma resposta
  if (query[2] & 0x80) return false;

  uint16_t queryCount =
    ((uint16_t)query[4] << 8) | query[5];

  if (queryCount != 1) return false;

  // QR tem de estar ativo
  if (!(response[2] & 0x80)) return false;

  // Rejeitar respostas truncadas
  if (response[2] & 0x02) return false;

  // O bit reservado Z tem de estar a zero
  if (response[3] & 0x40) return false;

  // Comparar Opcode
  if ((response[2] & 0x78) != (query[2] & 0x78)) {
    return false;
  }

  // A resposta tem de conter uma pergunta
  uint16_t responseCount =
    ((uint16_t)response[4] << 8) | response[5];

  if (responseCount != 1) return false;

  // Comparar Transaction ID
  if (
    response[0] != query[0] ||
    response[1] != query[1]
  ) {
    return false;
  }

  // Comparar QNAME + QTYPE + QCLASS
  if (
    memcmp(
      response + 12,
      query + 12,
      questionEnd - 12
    ) != 0
  ) {
    return false;
  }

  return true;
}

// ===== WIFI =====

void connectWiFi() {
  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  Serial.print("A ligar ao Wi-Fi");

  unsigned long startAttempt = millis();

  while (
    WiFi.status() != WL_CONNECTED &&
    millis() - startAttempt < 15000
  ) {
    delay(500);
    Serial.print(".");
  }

  if (WiFi.status() == WL_CONNECTED) {

    Serial.println("\nWi-Fi ligado!");

    Serial.print("IP ESP32: ");
    Serial.println(WiFi.localIP());

    Serial.print("Gateway: ");
    Serial.println(WiFi.gatewayIP());

  } else {

    Serial.println("\nWi-Fi indisponivel.");
    Serial.println("O ESP32 continuara a tentar reconectar.");
  }
}
// ===== ESTATISTICAS =====

void printStatistics() {
  Serial.printf(
    "Sucessos: %lu | Falhas: %lu | Bloqueados: %lu\n",
    successfulQueries,
    failedQueries,
    blockedQueries
  );

  Serial.printf(
    "Cache Hits: %lu | Cache Misses: %lu\n",
    cacheHits,
    cacheMisses
  );
}


void sendStatsToAPI() {

  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("API: Wi-Fi desligado. Envio cancelado.");
    return;
  }

  // Capturar valores atuais
  unsigned long currentTotal = totalQueries;
  unsigned long currentBlocked = blockedQueries;
  unsigned long currentCacheHits = cacheHits;
  unsigned long currentCacheMisses = cacheMisses;

  // Calcular diferenças desde o último envio
  unsigned long deltaTotal = currentTotal - lastSentTotalQueries;
  unsigned long deltaBlocked = currentBlocked - lastSentBlockedQueries;
  unsigned long deltaCacheHits = currentCacheHits - lastSentCacheHits;
  unsigned long deltaCacheMisses = currentCacheMisses - lastSentCacheMisses;

  // Não enviar se não existirem novos dados
  if (deltaTotal == 0 &&
      deltaCacheHits == 0 &&
      deltaCacheMisses == 0) {
    return;
  }

  HTTPClient http;

  String url = "http://" + String(API_HOST) +
               ":" + String(API_PORT) +
               String(API_ENDPOINT);

  http.begin(url);
  http.addHeader("Content-Type", "application/json");

  String json = "{";
  json += "\"device_id\":\"esp32-netshield\",";
  json += "\"total_queries\":" + String(deltaTotal) + ",";
  json += "\"allowed_queries\":" + String(deltaTotal - deltaBlocked) + ",";
  json += "\"blocked_queries\":" + String(deltaBlocked) + ",";
  json += "\"cache_hits\":" + String(deltaCacheHits) + ",";
  json += "\"cache_misses\":" + String(deltaCacheMisses);
  json += "}";

  int httpCode = http.POST(json);

  if (httpCode >= 200 && httpCode < 300) {

    // Atualizar snapshots apenas após envio bem-sucedido
    lastSentTotalQueries = currentTotal;
    lastSentBlockedQueries = currentBlocked;
    lastSentCacheHits = currentCacheHits;
    lastSentCacheMisses = currentCacheMisses;

    Serial.printf("API: Estatisticas enviadas. HTTP %d\n", httpCode);

  } else {

    Serial.printf("API: Falha no envio. HTTP %d\n", httpCode);

  }

  http.end();
}



void apiStatsTask(void* parameter) {

  while (true) {

    vTaskDelay(pdMS_TO_TICKS(API_INTERVAL));

    if (WiFi.status() == WL_CONNECTED) {
      sendStatsToAPI();
    }

  }

}




// ===== SETUP =====

void setup() {
  Serial.begin(115200);
  delay(1000);

  Serial.println("\n=== NETSHIELD DNS v0.6 ===");

  connectWiFi();

  if (!dnsUDP.begin(DNS_PORT)) {
    Serial.println("Erro ao iniciar servidor DNS!");

    while (true) {
      delay(1000);
    }
  }

  upstreamUDP.begin(0);

  initDNSCache();

  Serial.println("Servidor DNS iniciado!");
  Serial.println("Upstream DNS: 1.1.1.1");
  Serial.println("DNS Filter ativo!");
  Serial.println("DNS Cache ativa!");
  Serial.println("Validacao DNS e RDATA ativa!");
  Serial.println("A aguardar pedidos...");

  xTaskCreate(
    apiStatsTask,
    "API Stats Task",
    8192,
    NULL,
    1,
    NULL
  );
  
}

// ===== PROCESSAR DNS =====

void processDNS() {
  int packetSize = dnsUDP.parsePacket();

  if (packetSize <= 0) return;

  if (packetSize > sizeof(dnsBuffer)) {
    failedQueries++;
    return;
  }

  IPAddress clientIP = dnsUDP.remoteIP();
  uint16_t clientPort = dnsUDP.remotePort();

  int len = dnsUDP.read(dnsBuffer, sizeof(dnsBuffer));

  if (len < 12 || (dnsBuffer[2] & 0x80)) {
    failedQueries++;
    return;
  }

  // ===== INTERPRETAR PEDIDO =====

  char domain[254];

  uint16_t queryType = 0;
  int questionEnd = 0;

  bool validQuery = parseDNSQuery(
    dnsBuffer,
    len,
    domain,
    sizeof(domain),
    &queryType,
    &questionEnd
  );

  if (!validQuery) {
    failedQueries++;

    Serial.println("DNS: Pedido nao suportado ou invalido");

    return;
  }

  totalQueries++;

  Serial.printf("\n=== PEDIDO DNS #%lu ===\n", totalQueries);

  Serial.print("Cliente: ");
  Serial.println(clientIP);

  Serial.print("Dominio: ");
  Serial.println(domain);

  Serial.print("Tipo: ");
  Serial.println(getDnsType(queryType));

  // ===== MOTOR DE FILTRAGEM =====

  if (shouldBlockDomain(domain)) {
    Serial.println("Acao: BLOQUEAR");

    if (
      sendNXDOMAIN(
        clientIP,
        clientPort,
        dnsBuffer,
        questionEnd
      )
    ) {
      blockedQueries++;
      successfulQueries++;

      Serial.println("DNS: NXDOMAIN ENVIADO");

    } else {
      failedQueries++;

      Serial.println("DNS: Erro ao enviar NXDOMAIN");
    }

    printStatistics();

    return;
  }

  // ===== DOMINIO PERMITIDO =====

  Serial.println("Acao: PERMITIR");

  // ===== CONSULTAR CACHE =====

  uint16_t cachedResponseLength = 0;

  if (
    getCachedResponse(
      domain,
      queryType,
      responseBuffer,
      &cachedResponseLength
    )
  ) {

    // Atualizar Transaction ID
    responseBuffer[0] = dnsBuffer[0];
    responseBuffer[1] = dnsBuffer[1];

// Atualizar flags para corresponder ao pedido atual
  uint16_t queryFlags =
  ((uint16_t)dnsBuffer[2] << 8) | dnsBuffer[3];

  uint16_t cachedFlags =
  ((uint16_t)responseBuffer[2] << 8) | responseBuffer[3];

  uint16_t responseFlags =
  0x8000 |
  (queryFlags & 0x7910) |
  (cachedFlags & 0x04AF);

responseBuffer[2] = responseFlags >> 8;
responseBuffer[3] = responseFlags & 0xFF;

    // Atualizar pergunta original
    memcpy(
      responseBuffer + 12,
      dnsBuffer + 12,
      questionEnd - 12
    );

    if (dnsUDP.beginPacket(clientIP, clientPort)) {

      dnsUDP.write(responseBuffer, cachedResponseLength);

      if (dnsUDP.endPacket()) {
        successfulQueries++;
        cacheHits++;

        Serial.println("DNS: CACHE HIT - RESPOSTA ENVIADA");

      } else {
        failedQueries++;

        Serial.println("DNS: Erro ao enviar resposta da cache");
      }

    } else {
      failedQueries++;

      Serial.println("DNS: Erro ao iniciar resposta da cache");
    }

    printStatistics();

    return;
  }

  cacheMisses++;

  Serial.println("DNS: CACHE MISS - CONSULTAR UPSTREAM");

  // ===== LIMPAR RESPOSTAS ANTIGAS =====

  while (upstreamUDP.parsePacket() > 0) {
    while (upstreamUDP.available()) {
      upstreamUDP.read();
    }
  }

  // ===== ENVIAR PARA CLOUDFLARE =====

  if (!upstreamUDP.beginPacket(DNS_UPSTREAM, DNS_PORT)) {
    failedQueries++;

    Serial.println("DNS: Erro ao iniciar envio");

    printStatistics();

    return;
  }

  upstreamUDP.write(dnsBuffer, len);

  if (!upstreamUDP.endPacket()) {
    failedQueries++;

    Serial.println("DNS: Erro no envio");

    printStatistics();

    return;
  }

  // ===== AGUARDAR RESPOSTA =====

  unsigned long startTime = millis();

  int responseSize = 0;

  while (millis() - startTime < DNS_TIMEOUT) {

    int available = upstreamUDP.parsePacket();

    if (available <= 0) {
      delay(1);
      continue;
    }

    IPAddress responseIP = upstreamUDP.remoteIP();
    uint16_t responsePort = upstreamUDP.remotePort();

    if (available > sizeof(responseBuffer)) {
      while (upstreamUDP.available()) {
        upstreamUDP.read();
      }

      continue;
    }

    int received = upstreamUDP.read(
      responseBuffer,
      sizeof(responseBuffer)
    );

    // ===== VALIDAR ORIGEM =====

    if (
      responseIP != DNS_UPSTREAM ||
      responsePort != DNS_PORT ||
      received < 12
    ) {
      continue;
    }

    // ===== VALIDAR CABECALHO E PERGUNTA =====

    if (
      !validateDNSResponse(
        dnsBuffer,
        len,
        responseBuffer,
        received,
        questionEnd
      )
    ) {
      Serial.println("DNS: Cabecalho ou pergunta invalida");

      continue;
    }

    // ===== VALIDAR ESTRUTURA DOS REGISTOS =====

    if (
      !validateDNSRecords(
        responseBuffer,
        received,
        questionEnd
      )
    ) {
      Serial.println("DNS: Estrutura dos registos invalida");

      continue;
    }

    responseSize = received;

    break;
  }



  // ===== DEVOLVER RESPOSTA =====

  if (responseSize > 0) {

    // Tentar guardar resposta na cache
    addCachedResponse(
      domain,
      queryType,
      responseBuffer,
      responseSize
    );

    if (dnsUDP.beginPacket(clientIP, clientPort)) {

      dnsUDP.write(responseBuffer, responseSize);

      if (dnsUDP.endPacket()) {
        successfulQueries++;

        Serial.println("DNS: RESPOSTA VALIDADA E ENVIADA");

      } else {
        failedQueries++;

        Serial.println("DNS: Erro ao devolver resposta");
      }

    } else {
      failedQueries++;

      Serial.println("DNS: Erro ao iniciar resposta");
    }

  } else {
    failedQueries++;

    Serial.println("DNS: TIMEOUT OU RESPOSTA INVALIDA");
  }

  printStatistics();

  
}

// ===== LOOP =====

void loop() {

    if (WiFi.status() != WL_CONNECTED) {
    return;
  }

  processDNS();
}
