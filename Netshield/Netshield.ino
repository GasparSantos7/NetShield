
#include <WiFi.h>
#include <WiFiUdp.h>
#include <string.h>
#include "secrets.h"
#include "DNSFilter.h"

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
  if (length < 17) return false;

  uint16_t questionCount =
    (packet[4] << 8) | packet[5];

  // Nesta versao suportamos uma pergunta por pedido
  if (questionCount != 1) return false;

  int pos = 12;
  size_t domainLength = 0;

  while (pos < length) {
    byte labelLength = packet[pos++];

    if (labelLength == 0) break;

    // Nao suportamos compressao no nome da pergunta
    if ((labelLength & 0xC0) != 0) return false;

    if (labelLength > 63 || pos + labelLength > length) {
      return false;
    }

    if (domainLength > 0) {
      if (domainLength + 1 >= domainSize) return false;
      domain[domainLength++] = '.';
    }

    if (domainLength + labelLength >= domainSize) {
      return false;
    }

    for (int i = 0; i < labelLength; i++) {
      domain[domainLength++] = (char)packet[pos++];
    }
  }

  if (pos + 4 > length || domainLength == 0) {
    return false;
  }

  domain[domainLength] = '\0';

  *queryType = (packet[pos] << 8) | packet[pos + 1];

  // Guardar o fim da pergunta DNS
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

  if (questionEnd < 17 || questionEnd > sizeof(response)) {
    return false;
  }

  // Copiar cabecalho e pergunta original
  memcpy(response, query, questionEnd);

  // Ler flags originais
  uint16_t queryFlags =
    (query[2] << 8) | query[3];

  // QR + opcode original + RD original + RA + NXDOMAIN
  uint16_t responseFlags =
    0x8000 |
    (queryFlags & 0x7900) |
    0x0080 |
    0x0003;

  response[2] = responseFlags >> 8;
  response[3] = responseFlags & 0xFF;

  // Sem respostas, autoridade ou informacao adicional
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

// ===== SETUP =====
void setup() {
  Serial.begin(115200);
  delay(1000);

  Serial.println("\n=== NETSHIELD DNS v0.4 ===");

  connectWiFi();

  if (!dnsUDP.begin(DNS_PORT)) {
    Serial.println("Erro ao iniciar servidor DNS!");
    while (true) delay(1000);
  }

  upstreamUDP.begin(0);

  Serial.println("Servidor DNS iniciado!");
  Serial.println("Upstream DNS: 1.1.1.1");
  Serial.println("DNS Filter ativo!");
  Serial.println("A aguardar pedidos...");
}

bool validateDNSResponse(
  byte* query,
  int queryLength,
  byte* response,
  int responseLength,
  int questionEnd
) {
  // Tamanho minimo
  if (responseLength < 12) return false;

  // Tem de ser uma resposta DNS
  if (!(response[2] & 0x80)) return false;

  // O opcode tem de corresponder ao pedido
  if ((response[2] & 0x78) != (query[2] & 0x78)) {
    return false;
  }

  // Tem de existir exatamente uma pergunta
  uint16_t questionCount =
    (response[4] << 8) | response[5];

  if (questionCount != 1) return false;

  // O identificador da transacao tem de corresponder
  if (response[0] != query[0] ||
      response[1] != query[1]) {
    return false;
  }

  // A resposta tem de conter a pergunta original
  if (responseLength < questionEnd) return false;

  // Comparar nome, tipo e classe da pergunta
  if (memcmp(
    response + 12,
    query + 12,
    questionEnd - 12
  ) != 0) {
    return false;
  }

  return true;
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

    if (sendNXDOMAIN(
      clientIP,
      clientPort,
      dnsBuffer,
      questionEnd
    )) {
      blockedQueries++;
      successfulQueries++;

      Serial.println("DNS: NXDOMAIN ENVIADO");

    } else {
      failedQueries++;

      Serial.println("DNS: Erro ao enviar NXDOMAIN");
    }

    Serial.printf(
      "Sucessos: %lu | Falhas: %lu | Bloqueados: %lu\n",
      successfulQueries,
      failedQueries,
      blockedQueries
    );

    return;
  }

  // ===== DOMINIO PERMITIDO =====
  Serial.println("Acao: PERMITIR");

  // Limpar respostas antigas
  while (upstreamUDP.parsePacket() > 0) {
    while (upstreamUDP.available()) {
      upstreamUDP.read();
    }
  }

  // Enviar pedido para Cloudflare
  if (!upstreamUDP.beginPacket(DNS_UPSTREAM, DNS_PORT)) {
    failedQueries++;
    Serial.println("DNS: Erro ao iniciar envio");
    return;
  }

  upstreamUDP.write(dnsBuffer, len);

  if (!upstreamUDP.endPacket()) {
    failedQueries++;
    Serial.println("DNS: Erro no envio");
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

    // Validar origem e porta
    if (responseIP != DNS_UPSTREAM ||
        responsePort != DNS_PORT ||
        received < 12) {
      continue;
    }

    // Validar identificador da transacao
    if (!validateDNSResponse(
    dnsBuffer,
    len,
    responseBuffer,
    received,
    questionEnd
    )) {
  Serial.println("DNS: Resposta recebida, mas invalida");
  continue;
}

responseSize = received;
break;
  }

  // ===== DEVOLVER RESPOSTA =====
  if (responseSize > 0) {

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

  // ===== ESTATISTICAS =====
  Serial.printf(
    "Sucessos: %lu | Falhas: %lu | Bloqueados: %lu\n",
    successfulQueries,
    failedQueries,
    blockedQueries
  );
}

// ===== LOOP =====
void loop() {

  if (WiFi.status() != WL_CONNECTED) {

    if (millis() - lastWiFiReconnectAttempt >=
        WIFI_RECONNECT_INTERVAL) {

      lastWiFiReconnectAttempt = millis();

      Serial.println("Wi-Fi desligado. A tentar reconectar...");

      WiFi.disconnect();
      WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
    }

    return;
  }

  processDNS();
}
