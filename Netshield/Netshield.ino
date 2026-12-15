
#include <WiFi.h>
#include <WiFiUdp.h>
#include <string.h>

#include "secrets.h"
#include "DNSFilter.h"
#include "DNSCache.h"

// ===== CONFIGURACAO DNS =====

IPAddress DNS_UPSTREAM(1, 1, 1, 1);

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
  // Validar tamanho mínimo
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

  // Confirmar que é um pedido DNS
  if (packet[2] & 0x80) return false;

  // Apenas um pedido DNS
  uint16_t questionCount =
    (packet[4] << 8) | packet[5];

  if (questionCount != 1) return false;

  int pos = 12;
  size_t domainLength = 0;
  int expandedLength = 1;
  bool nameTerminated = false;

  while (pos < length) {

    byte labelLength = packet[pos++];

    // Fim do nome DNS
    if (labelLength == 0) {
      nameTerminated = true;
      break;
    }

    // Rejeitar compression pointers
    if ((labelLength & 0xC0) != 0) {
      return false;
    }

    // Validar comprimento da label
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

    // Separador entre labels
    if (domainLength > 0) {
      if (domainLength + 1 >= domainSize) {
        return false;
      }

      domain[domainLength++] = '.';
    }

    // Validar espaço disponível
    if (domainLength + labelLength >= domainSize) {
      return false;
    }

    // Copiar label
    for (int i = 0; i < labelLength; i++) {
      domain[domainLength++] =
        (char)packet[pos++];
    }
  }

  // Exigir terminador e domínio válido
  if (
    !nameTerminated ||
    domainLength == 0
  ) {
    return false;
  }

  domain[domainLength] = '\0';

  // Verificar se existem QTYPE e QCLASS
  if (pos + 4 > length) {
    return false;
  }

  *queryType =
    ((uint16_t)packet[pos] << 8) |
    packet[pos + 1];

  uint16_t queryClass =
    ((uint16_t)packet[pos + 2] << 8) |
    packet[pos + 3];

  // Apenas classe IN (Internet)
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
    (query[2] << 8) | query[3];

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

      // Guardar posicao depois do ponteiro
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

    // Verificar limites do label
    if (pos + 1 + labelLength > packetLength) {
      return false;
    }

    expandedLength += 1 + labelLength;

    // Nome DNS maximo: 255 bytes
    if (expandedLength > 255) {
      return false;
    }

    pos += 1 + labelLength;
  }
}

// ===== VALIDAR ESTRUTURA DOS REGISTOS DNS =====

bool validateDNSRecords(
  byte* response,
  int responseLength,
  int questionEnd
) {
  if (
    responseLength < 12 ||
    questionEnd < 17 ||
    questionEnd > responseLength
  ) {
    return false;
  }

  // Ler quantidade de registos

  uint16_t answerCount =
    (response[6] << 8) | response[7];

  uint16_t authorityCount =
    (response[8] << 8) | response[9];

  uint16_t additionalCount =
    (response[10] << 8) | response[11];

  uint32_t totalRecords =
    (uint32_t)answerCount +
    (uint32_t)authorityCount +
    (uint32_t)additionalCount;

  int pos = questionEnd;

  // Cada registo precisa de pelo menos:
  // 1 byte de nome + 10 bytes de campos fixos

  if (
    totalRecords >
    (uint32_t)(responseLength - pos) / 11
  ) {
    return false;
  }

  // Percorrer todos os registos

  for (uint32_t i = 0; i < totalRecords; i++) {

    // Validar nome do registo

    if (
      !skipDNSName(
        response,
        responseLength,
        &pos
      )
    ) {
      return false;
    }

    // TYPE + CLASS + TTL + RDLENGTH
    // Total: 10 bytes

    if (pos > responseLength - 10) {
      return false;
    }

    // Ler RDLENGTH

    uint16_t dataLength =
      (response[pos + 8] << 8) |
      response[pos + 9];

    pos += 10;

    // Confirmar que RDATA cabe no pacote

    if (
      dataLength >
      responseLength - pos
    ) {
      return false;
    }

    pos += dataLength;
  }

  // O pacote deve terminar depois do ultimo registo

  if (pos != responseLength) {
    return false;
  }

  return true;
}

// ===== VALIDAR RESPOSTA DNS =====

bool validateDNSResponse(
  byte* query,
  int queryLength,
  byte* response,
  int responseLength,
  int questionEnd
) {
  // Validar tamanhos
  if (queryLength < 12 || responseLength < 12) {
    return false;
  }

  // Verificar limites da pergunta
  if (
    questionEnd < 17 ||
    questionEnd > queryLength ||
    questionEnd > responseLength
  ) {
    return false;
  }

  // O pedido original nao pode ser uma resposta
  if (query[2] & 0x80) return false;

  // O pedido original tem de conter uma pergunta
  uint16_t queryCount =
    (query[4] << 8) | query[5];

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

  // A resposta tem de conter exatamente uma pergunta
  uint16_t responseCount =
    (response[4] << 8) | response[5];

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

  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  Serial.print("A ligar ao Wi-Fi");

  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }

  Serial.println("\nWi-Fi ligado!");

  Serial.print("IP ESP32: ");
  Serial.println(WiFi.localIP());

  Serial.print("Gateway: ");
  Serial.println(WiFi.gatewayIP());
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

// ===== SETUP =====

void setup() {
  Serial.begin(115200);
  delay(1000);

  Serial.println("\n=== NETSHIELD DNS v0.5 ===");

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
  Serial.println("Validacao DNS ativa!");
  Serial.println("A aguardar pedidos...");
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

    if (
      millis() - lastWiFiReconnectAttempt >=
      WIFI_RECONNECT_INTERVAL
    ) {

      lastWiFiReconnectAttempt = millis();

      Serial.println("Wi-Fi desligado. A tentar reconectar...");

      WiFi.disconnect();
      WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
    }

    return;
  }

  processDNS();
}
